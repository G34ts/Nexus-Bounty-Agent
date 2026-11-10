#!/usr/bin/env node
'use strict';

/**
 * NEXUS-BOUNTY :: advanced bug-bounty runner
 * ---------------------------------------------------------------------------
 * Runs the second-generation template set — the classes that are not a single
 * quote in a DVWA box: OAuth redirect_uri chains, cache deception, mass
 * assignment, JWT kid traversal, GraphQL BOLA, upload stored XSS, reset
 * poisoning, Next.js middleware bypass, price manipulation and protocol-level
 * smuggling.
 *
 *   node scripts/run-advanced.js --list
 *   node scripts/run-advanced.js --target https://target.example --confirm
 *   node scripts/run-advanced.js --target http://192.168.3.2 --only jwt-kid,oauth-redirect
 *
 * Scope is checked once through lib/scripts/guard.js before the first request.
 * Intrusive templates (upload, reset mail, race-like writes) require --confirm.
 */

const fs = require('node:fs');
const path = require('node:path');
const registry = require('../lib/scripts/registry');
const { runScript } = require('../lib/scripts/engine');
const { checkTarget } = require('../lib/scripts/guard');

const ADVANCED = [
  'oauth-redirect',
  'cache-deception',
  'mass-assignment',
  'jwt-kid',
  'graphql-bola',
  'upload-stored-xss',
  'reset-poisoning',
  'nextjs-middleware-bypass',
  'price-manipulation',
  'request-smuggling',
];

const SEVERITY_ORDER = { Critical: 0, High: 1, Med: 2, Low: 3 };

function usage() {
  console.log(`NEXUS advanced runner

  node scripts/run-advanced.js --target <url> [options]

Options:
  --target <url>        target base URL (required)
  --only <id,id>        run only these advanced ids
  --skip <id,id>        skip these ids
  --param <key=value>   template parameter applied to every run (repeatable)
  --max <n>             request budget per template (default 60)
  --timeout <seconds>   per-request timeout (default 12)
  --confirm             allow intrusive templates (upload, reset mail, writes)
  --cookie <value>      Cookie header for authenticated runs
  --header <name:value> extra header (repeatable)
  --json                print the full report as JSON
  --no-report           do not write security-reports/advanced-<host>.json
  --list                list the advanced set

Set:
  ${ADVANCED.join(', ')}`);
}

function parseArgs(argv) {
  const out = { params: {}, headers: {}, only: [], skip: [], json: false, confirm: false, report: true, list: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--list') out.list = true;
    else if (arg === '--json') out.json = true;
    else if (arg === '--confirm') out.confirm = true;
    else if (arg === '--no-report') out.report = false;
    else if (arg === '--target') out.target = argv[++i];
    else if (arg === '--only') out.only = String(argv[++i] || '').split(',').map((s) => s.trim()).filter(Boolean);
    else if (arg === '--skip') out.skip = String(argv[++i] || '').split(',').map((s) => s.trim()).filter(Boolean);
    else if (arg === '--max') out.max = Number(argv[++i]);
    else if (arg === '--timeout') out.timeout = Number(argv[++i]);
    else if (arg === '--cookie') out.cookie = argv[++i];
    else if (arg === '--param') {
      const pair = String(argv[++i] || '');
      const at = pair.indexOf('=');
      if (at > 0) out.params[pair.slice(0, at)] = pair.slice(at + 1);
    } else if (arg === '--header') {
      const pair = String(argv[++i] || '');
      const at = pair.indexOf(':');
      if (at > 0) out.headers[pair.slice(0, at).trim()] = pair.slice(at + 1).trim();
    } else if (arg === '-h' || arg === '--help') out.help = true;
  }
  return out;
}

function selected(args) {
  let ids = args.only.length ? args.only.filter((id) => ADVANCED.includes(id)) : ADVANCED.slice();
  ids = ids.filter((id) => !args.skip.includes(id));
  return ids;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) return usage();
  if (args.list) {
    for (const id of ADVANCED) {
      const t = registry.get(id);
      if (!t) continue;
      console.log(`${id.padEnd(26)} ${t.severity.padEnd(8)} ${t.name}${t.intrusive ? ' [intrusive]' : ''}`);
    }
    return;
  }
  if (!args.target) { console.error('--target is required (or --list)'); process.exitCode = 2; return; }

  const guard = await checkTarget(args.target);
  if (!guard.ok) {
    console.error(`scope rejected: ${guard.code} — ${guard.reason}`);
    process.exitCode = 3;
    return;
  }

  const ids = selected(args);
  if (!ids.length) { console.error('nothing selected'); process.exitCode = 2; return; }

  const startedAt = new Date().toISOString();
  const results = [];
  for (const id of ids) {
    const template = registry.get(id);
    if (!template) continue;
    if (template.intrusive && !args.confirm) {
      results.push({ id, title: template.name, severity: template.severity, status: 'skipped', findings: 0, requests: 0, durationMs: 0, note: 'intrusive; re-run with --confirm' });
      continue;
    }
    const run = await runScript(id, {
      target: guard.url,
      params: args.params,
      maxRequests: args.max,
      timeoutMs: args.timeout ? args.timeout * 1000 : undefined,
      cookie: args.cookie,
      headers: args.headers,
    });
    results.push({
      id,
      title: template.name,
      severity: template.severity,
      status: run.ok ? (run.findings.length ? 'proven' : 'no-signal') : 'error',
      findings: run.findings.length,
      requests: run.requests,
      durationMs: run.durationMs,
      note: run.error || '',
      hits: run.findings.map((f) => ({ title: f.title, endpoint: f.endpoint, confidence: f.confidence, evidence: f.evidence })),
      logs: run.logs.slice(-10),
    });
  }

  const report = {
    suite: { id: 'advanced', name: 'NEXUS advanced set', version: '1.0.0' },
    target: guard.url,
    startedAt,
    finishedAt: new Date().toISOString(),
    results,
    summary: {
      total: results.length,
      proven: results.filter((r) => r.status === 'proven').length,
      noSignal: results.filter((r) => r.status === 'no-signal').length,
      errors: results.filter((r) => r.status === 'error').length,
      skipped: results.filter((r) => r.status === 'skipped').length,
      findings: results.reduce((n, r) => n + r.findings, 0),
      requests: results.reduce((n, r) => n + r.requests, 0),
    },
  };

  if (args.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`\nNEXUS advanced set · ${report.target}`);
    console.log(`${'id'.padEnd(26)} ${'severity'.padEnd(8)} ${'status'.padEnd(10)} findings requests ms`);
    for (const row of results) {
      console.log(`${row.id.padEnd(26)} ${row.severity.padEnd(8)} ${row.status.padEnd(10)} ${String(row.findings).padEnd(8)} ${String(row.requests).padEnd(8)} ${row.durationMs}`);
      for (const hit of row.hits || []) console.log(`  HIT ${hit.title}`);
      if (row.status === 'error') console.log(`  ERR ${row.note}`);
      if (row.status === 'skipped') console.log(`  -- ${row.note}`);
    }
    const s = report.summary;
    console.log(`\n${s.findings} finding(s) · ${s.proven} proven · ${s.noSignal} no-signal · ${s.skipped} skipped · ${s.errors} error(s) · ${s.requests} request(s)`);
  }

  if (args.report) {
    const dir = path.join(__dirname, '..', 'security-reports');
    fs.mkdirSync(dir, { recursive: true });
    const host = new URL(guard.url).hostname.replace(/[^a-z0-9.-]/gi, '_');
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const file = path.join(dir, `advanced-${host}-${stamp}.json`);
    fs.writeFileSync(file, JSON.stringify(report, null, 2));
    if (!args.json) console.log(`report ${file}`);
  }

  process.exitCode = report.summary.errors ? 1 : 0;
}

main().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});