'use strict';

/**
 * NEXUS-BOUNTY :: suite runner
 * ---------------------------------------------------------------------------
 * A suite is an ordered set of checks that share one authenticated session and
 * one request budget. Each check must end in an explicit status:
 *
 *   proven          — the class was demonstrated, evidence attached
 *   blocked         — the payload never reached the app (edge filter)
 *   not-vulnerable  — the app answered and the primitive did not land
 *   skipped         — precondition missing (no login, no form, no --confirm)
 *   error           — transport/timeout; the check did not complete
 *   inconclusive    — answered, but the signal cannot separate the cases
 *
 * The distinction between `blocked` and `not-vulnerable` is the whole point: a
 * target that reports "clean" because a WAF ate every quote is a false negative,
 * and the report says so in one line instead of quietly scoring zero.
 */

const fs = require('node:fs');
const path = require('node:path');
const { Session } = require('../session');
const { checkTarget } = require('../guard');

const STATUSES = new Set(['proven', 'blocked', 'not-vulnerable', 'skipped', 'error', 'inconclusive']);
const DEFAULT_CHECK_TIMEOUT_MS = 120_000;

const SEVERITY_ORDER = { Critical: 0, High: 1, Med: 2, Low: 3, Info: 4 };

function nowIso() {
  return new Date().toISOString();
}

function createContext({ suite, check, session, options, emit, stateRef }) {
  const evidence = [];
  const notes = [];
  let result = null;

  const ctx = {
    suite,
    check,
    session,
    options,
    state: stateRef,
    target: session.base.toString(),
    base: session.base,
    get: (url, opts) => session.get(url, opts),
    postForm: (url, form, opts) => session.postForm(url, form, opts),
    request: (url, opts) => session.request(url, opts),
    url: (pathOrUrl, query) => session.url(pathOrUrl, query),
    budget: session.budget,
    waf: session.waf,
    log(message) {
      const line = String(message ?? '').slice(0, 1000);
      notes.push(line);
      emit({ type: 'log', check: check.id, line });
    },
    evidence(label, value) {
      evidence.push({ label: String(label).slice(0, 160), value });
      return value;
    },
    report(value = {}) {
      const status = STATUSES.has(value.status) ? value.status : 'inconclusive';
      result = {
        id: check.id,
        title: String(value.title || check.title),
        severity: value.severity || check.severity || 'Info',
        status,
        confidence: value.confidence || (status === 'proven' ? 'confirmed' : 'heuristic'),
        endpoint: value.endpoint ? String(value.endpoint) : '',
        param: value.param ? String(value.param) : '',
        payload: value.payload ? String(value.payload).slice(0, 600) : '',
        note: value.note ? String(value.note).slice(0, 2000) : '',
        chain: Array.isArray(value.chain) ? value.chain.map(String) : [],
        evidence: value.evidence !== undefined ? value.evidence : evidence,
        logs: notes.slice(-40),
        at: nowIso(),
      };
      return result;
    },
    /** Convenience: blocked result with the filter that ate the payload. */
    blocked(title, note = '') {
      return ctx.report({
        status: 'blocked',
        title,
        note: note || `edge filter answered with ${session.waf.vendor || 'a block page'} (${session.waf.signature || 'signature unknown'})`,
      });
    },
    marker(prefix = 'nx') {
      return `${prefix}${Math.random().toString(16).slice(2, 10)}`;
    },
    sleep: (ms) => session.sleep(ms),
  };
  return { ctx, getResult: () => result };
}

async function runCheck({ suite, check, session, options, emit, stateRef }) {
  const { ctx, getResult } = createContext({ suite, check, session, options, emit, stateRef });
  emit({ type: 'check.start', check: check.id, title: check.title });
  const startedAt = Date.now();
  const timeoutMs = Math.max(1000, Math.min(600_000, Number(check.timeoutMs) || Number(options.checkTimeoutMs) || DEFAULT_CHECK_TIMEOUT_MS));
  let timer;
  try {
    await Promise.race([
      Promise.resolve(check.run(ctx)),
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          const err = new Error(`check timed out after ${Math.round(timeoutMs / 1000)}s`);
          err.code = 'TIMEOUT';
          reject(err);
        }, timeoutMs);
        timer.unref?.();
      }),
    ]);
  } catch (err) {
    if (!getResult()) {
      ctx.report({
        status: 'error',
        title: check.title,
        severity: check.severity || 'Info',
        note: err.code === 'BUDGET' ? 'request budget exhausted mid-check' : String(err.message || err),
      });
    }
  } finally {
    if (timer) clearTimeout(timer);
  }
  const result = getResult() || {
    id: check.id,
    title: check.title,
    severity: check.severity || 'Info',
    status: 'inconclusive',
    confidence: 'heuristic',
    endpoint: '',
    param: '',
    payload: '',
    note: 'check returned without reporting a status',
    chain: [],
    evidence: [],
    logs: [],
    at: nowIso(),
  };
  result.durationMs = Date.now() - startedAt;
  result.requests = session.budget.used;
  emit({ type: 'check.end', check: check.id, status: result.status });
  return result;
}

function summarize(results) {
  const summary = { total: results.length, proven: 0, blocked: 0, notVulnerable: 0, skipped: 0, error: 0, inconclusive: 0, bySeverity: {} };
  for (const result of results) {
    if (result.status === 'not-vulnerable') summary.notVulnerable += 1;
    else summary[result.status] = (summary[result.status] || 0) + 1;
    if (result.status === 'proven') {
      summary.bySeverity[result.severity] = (summary.bySeverity[result.severity] || 0) + 1;
    }
  }
  return summary;
}

function riskScore(summary) {
  return Object.entries(summary.bySeverity).reduce((total, [severity, count]) => {
    const weight = { Critical: 40, High: 20, Med: 8, Low: 2, Info: 0 }[severity] ?? 0;
    return total + weight * count;
  }, 0);
}

async function runSuite(suite, input = {}) {
  const options = {
    maxRequests: input.maxRequests,
    checkTimeoutMs: input.checkTimeoutMs,
    timeoutMs: input.timeoutMs,
    delayMs: input.delayMs,
    cookie: input.cookie,
    userAgent: input.userAgent,
    insecure: input.insecure,
    confirm: Boolean(input.confirm),
    only: Array.isArray(input.only) ? input.only : null,
    skip: Array.isArray(input.skip) ? input.skip : [],
    ...(input.options || {}),
  };

  const guard = await checkTarget(input.target, { rules: input.rules });
  if (!guard.ok) {
    const err = new Error(`scope rejected: ${guard.code} — ${guard.reason}`);
    err.code = guard.code;
    throw err;
  }

  const events = [];
  const emit = (event) => {
    events.push(event);
    if (typeof input.onEvent === 'function') {
      try { input.onEvent(event); } catch (_) { /* a dead UI must not kill the run */ }
    }
  };

  const session = new Session({
    target: guard.url,
    cookie: options.cookie || suite.cookie,
    maxRequests: options.maxRequests || suite.maxRequests || 400,
    timeoutMs: options.timeoutMs,
    delayMs: options.delayMs,
    userAgent: options.userAgent,
    insecure: options.insecure,
    proxy: options.proxy,
    onEvent: emit,
  });

  const startedAt = Date.now();
  const startedIso = nowIso();
  const preflight = {};

  /* Suite preflight (login, security level, session bootstrap) runs once and
     its output is available to every check via ctx.preflight. */
  if (typeof suite.preflight === 'function') {
    emit({ type: 'suite.preflight' });
    try {
      const out = await suite.preflight({ session, options, target: guard.url, log: (line) => emit({ type: 'log', line }) });
      Object.assign(preflight, out || {}, { ok: out?.ok !== false });
    } catch (err) {
      preflight.ok = false;
      preflight.error = String(err.message || err);
      emit({ type: 'log', line: `preflight failed: ${preflight.error}` });
    }
    if (preflight.ok === false) {
      emit({ type: 'log', line: 'preflight failed; every check that needs it will be skipped' });
    }
  }

  const results = [];
  const state = { decisions: [] };
  for (const check of suite.checks) {
    if (options.only && !options.only.includes(check.id)) {
      results.push({
        id: check.id, title: check.title, severity: check.severity || 'Info', status: 'skipped',
        confidence: 'heuristic', note: 'not selected (--only)', evidence: [], logs: [], chain: [], at: nowIso(), durationMs: 0,
      });
      continue;
    }
    if (options.skip.includes(check.id)) {
      results.push({
        id: check.id, title: check.title, severity: check.severity || 'Info', status: 'skipped',
        confidence: 'heuristic', note: 'skipped by operator (--skip)', evidence: [], logs: [], chain: [], at: nowIso(), durationMs: 0,
      });
      continue;
    }
    if (check.intrusive && !options.confirm) {
      results.push({
        id: check.id, title: check.title, severity: check.severity || 'Info', status: 'skipped',
        confidence: 'heuristic', note: 'intrusive: re-run with --confirm', evidence: [], logs: [], chain: [], at: nowIso(), durationMs: 0,
      });
      continue;
    }
    if (Array.isArray(check.requires) && check.requires.some((key) => preflight[key] === false || preflight[key] === undefined)) {
      results.push({
        id: check.id, title: check.title, severity: check.severity || 'Info', status: 'skipped',
        confidence: 'heuristic', note: `precondition missing: ${check.requires.filter((key) => !preflight[key]).join(', ')}`,
        evidence: [], logs: [], chain: [], at: nowIso(), durationMs: 0,
      });
      continue;
    }

    const runCtx = { preflight };
    results.push(await runCheck({
      suite: { ...suite, preflightData: preflight, runCtx },
      check: { ...check, run: (ctx) => check.run(Object.assign(ctx, { preflight })) },
      session,
      options,
      emit,
      stateRef: state,
    }));
  }

  const summary = summarize(results);
  const chains = [];
  if (typeof suite.chains === 'function') {
    try {
      chains.push(...(suite.chains(results, { session, preflight }) || []));
    } catch (_) { /* a broken chain rule must not lose the findings */ }
  }

  return {
    ok: true,
    suite: { id: suite.id, name: suite.name, version: suite.version || '1.0.0' },
    target: guard.url,
    host: guard.host,
    startedAt: startedIso,
    finishedAt: nowIso(),
    durationMs: Date.now() - startedAt,
    requests: session.budget.used,
    budget: session.budget,
    waf: {
      detected: session.waf.detected,
      vendor: session.waf.vendor,
      signature: session.waf.signature,
      blocks: session.waf.blocks,
      passes: session.waf.passes,
      learned: session.waf.learned,
      samples: session.waf.samples,
    },
    preflight,
    results,
    summary,
    riskScore: riskScore(summary),
    chains,
    events,
  };
}

function markdown(report) {
  const lines = [];
  const s = report.summary;
  lines.push(`# ${report.suite.name} — ${report.host}`);
  lines.push('');
  lines.push(`- Target: \`${report.target}\``);
  lines.push(`- Started: ${report.startedAt}`);
  lines.push(`- Duration: ${(report.durationMs / 1000).toFixed(1)}s · ${report.requests} requests`);
  lines.push(`- Result: **${s.proven} proven**, ${s.blocked} blocked, ${s.notVulnerable} not vulnerable, ${s.skipped} skipped, ${s.error} error`);
  if (report.waf.detected) {
    lines.push(`- Edge filter: **${report.waf.vendor}** (${report.waf.signature}) — ${report.waf.blocks} blocked responses`);
  }
  lines.push('');
  lines.push('## Checks');
  lines.push('');
  lines.push('| Check | Severity | Status | Detail |');
  lines.push('| --- | --- | --- | --- |');
  for (const r of report.results) {
    const detail = (r.note || '').replace(/\|/g, '\\|').slice(0, 120);
    lines.push(`| ${r.title} | ${r.severity} | **${r.status}** | ${detail} |`);
  }
  lines.push('');
  const proven = report.results.filter((r) => r.status === 'proven');
  if (proven.length) {
    lines.push('## Proven findings');
    lines.push('');
    for (const r of proven) {
      lines.push(`### [${r.severity}] ${r.title}`);
      lines.push('');
      if (r.endpoint) lines.push(`- Endpoint: \`${r.endpoint}\``);
      if (r.param) lines.push(`- Parameter: \`${r.param}\``);
      if (r.payload) lines.push(`- Payload: \`${r.payload.replace(/`/g, '\\`')}\``);
      lines.push(`- Confidence: ${r.confidence}`);
      if (r.note) lines.push(`- Note: ${r.note}`);
      lines.push('');
      if (Array.isArray(r.evidence) && r.evidence.length) {
        lines.push('```');
        for (const item of r.evidence.slice(0, 8)) {
          lines.push(`${item.label}: ${typeof item.value === 'string' ? item.value.slice(0, 400) : JSON.stringify(item.value).slice(0, 400)}`);
        }
        lines.push('```');
        lines.push('');
      }
    }
  }
  const blocked = report.results.filter((r) => r.status === 'blocked');
  if (blocked.length) {
    lines.push('## Blocked by the edge (not a negative result)');
    lines.push('');
    lines.push('These checks never reached the application. Re-test from an allowlisted source or through another vector before calling the target clean.');
    lines.push('');
    for (const r of blocked) lines.push(`- ${r.title} — ${r.note}`);
    lines.push('');
  }
  if (report.chains.length) {
    lines.push('## Chains');
    lines.push('');
    for (const chain of report.chains) {
      lines.push(`- **${chain.name}** (${chain.impact}): ${chain.steps.join(' → ')}`);
    }
    lines.push('');
  }
  lines.push('---');
  lines.push('Generated by NexusBountyAgent suite runner.');
  return `${lines.join('\n')}\n`;
}

function writeReport(report, options = {}) {
  const dir = options.dir || path.join(__dirname, '..', '..', 'security-reports');
  fs.mkdirSync(dir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\..+/, '').replace('T', '-');
  const safeHost = String(report.host || 'target').replace(/[^a-z0-9.-]/gi, '_');
  const base = `${report.suite.id}-${safeHost}-${stamp}`;
  const jsonPath = path.join(dir, `${base}.json`);
  const mdPath = path.join(dir, `${base}.md`);
  fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2));
  fs.writeFileSync(mdPath, markdown(report));
  return { jsonPath, mdPath, markdown: markdown(report) };
}

module.exports = { runSuite, writeReport, markdown, summarize, SEVERITY_ORDER, STATUSES };