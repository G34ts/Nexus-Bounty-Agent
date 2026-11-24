'use strict';

const triage = require('./triage');
const attackNames = require('./attack-names');

/**
 * NEXUS-BOUNTY :: active-probe stage
 * ---------------------------------------------------------------------------
 * The scan pipeline writes `<scan>.endpoints.txt`, and this stage turns that
 * artifact into a bounded family-script run. It lives outside server.js so the
 * integration can be tested without booting the whole HTTP surface: the stage
 * takes its store, broadcaster and log directory as dependencies instead of
 * reading module globals.
 *
 * The contract:
 *   - no endpoint artifact, or an empty one, is a warning, not a failure;
 *   - a family that the edge blocks is reported as `blocked`, never folded
 *     into "clean";
 *   - every finding is persisted with `templateId: family:<id>` so it enters the
 *     normal lifecycle/diff/report path;
 *   - one family throwing does not abort the scan: runProbe contains per-script
 *     errors, and a total failure returns `{ ok:false }` for the caller to log.
 */

const fs = require('node:fs');
const path = require('node:path');

function parseEndpointArtifact(text) {
  const seen = new Set();
  const targets = [];
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    let url;
    try { url = new URL(line); } catch (_) { continue; }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') continue;
    const key = `${url.host}${url.pathname}|${[...url.searchParams.keys()].sort().join(',')}`;
    if (seen.has(key)) continue;
    seen.add(key);
    targets.push(url.toString());
  }
  return targets;
}

async function runProbeStage({
  scan,
  target,
  options = {},
  logDir,
  store,
  broadcast,
  runProbe,
  familiesForTags,
  allFamilies,
  meta,
  budget,
  targets: providedTargets,
  families: requestedFamilies,
  label = 'probe',
  stageName = label,
  surface = null,
}) {
  const say = (text, warn = false) => {
    const line = `[${label}] ${text}`;
    try {
      if (typeof broadcast === 'function') {
        broadcast(scan.id, {
          type: warn ? 'warn' : 'log',
          scanId: scan.id,
          stage: stageName,
          raw: false,
          data: line,
          ts: new Date().toISOString(),
        });
      }
    } catch (_) { /* a dead socket must not kill the run */ }
    try {
      store.addEvents(scan.id, stageName, [{ stream: warn ? 'stderr' : 'operator', line }]);
    } catch (_) { /* history is best effort */ }
  };

  const hasProvided = Array.isArray(providedTargets);
  let targets = [];
  if (hasProvided) {
    targets = parseEndpointArtifact(providedTargets.join('\n'));
    if (!targets.length) {
      say('no endpoint to probe, skipping', true);
      return { ok: false, reason: 'empty-endpoints', endpoints: 0, findings: 0, persisted: 0, requests: 0, scripts: [], counts: null };
    }
  } else {
    const file = path.join(logDir, `${scan.id}.endpoints.txt`);
    if (!fs.existsSync(file)) {
      say('no endpoint artifact, skipping', true);
      return { ok: false, reason: 'no-endpoints', endpoints: 0, findings: 0, persisted: 0, requests: 0, scripts: [], counts: null };
    }
    targets = parseEndpointArtifact(fs.readFileSync(file, 'utf8'));
    if (!targets.length) {
      say('endpoint artifact is empty, skipping', true);
      return { ok: false, reason: 'empty-endpoints', endpoints: 0, findings: 0, persisted: 0, requests: 0, scripts: [], counts: null };
    }
  }

  const headers = {};
  for (const line of options.headers || []) {
    const at = String(line).indexOf(':');
    if (at > 0) headers[String(line).slice(0, at).trim()] = String(line).slice(at + 1).trim();
  }

  let families = Array.isArray(requestedFamilies) && requestedFamilies.length
    ? requestedFamilies.slice()
    : (typeof familiesForTags === 'function' ? familiesForTags(options.includeTags) : []);
  if (!families.length) families = Array.from(allFamilies || []);

  /* A proxy that cannot be parsed is a hard stop: falling back to a direct
     connection would put the host IP back in the target WAF log. SOCKS5 is
     supported now (lib/socks5.js) - the old check skipped the whole stage. */
  if (options.proxy) {
    const parsed = require('./socks5').parseProxy(options.proxy);
    if (!parsed) {
      say('active probe skipped · proxy must be http(s):// or socks5://host:port', true);
      return { ok: false, reason: 'invalid-proxy', endpoints: targets.length, findings: 0, persisted: 0, requests: 0, scripts: [], counts: null };
    }
  }
  const maxRequests = Number.isFinite(Number(budget))
    ? Math.max(1, Math.min(20000, Number(budget)))
    : Math.min(2000, Math.max(20, Number(process.env.NEXUS_PROBE_MAX || 300)));
  say(`active probe · ${targets.length} endpoint(s) · ${families.length} famil${families.length === 1 ? 'y' : 'ies'} · ${maxRequests} request budget`);

  /* P4: shadow ordering. The scan keeps its own order so a wrong ranking costs
     budget, never coverage; the recommendation and its reasons are recorded so
     a later run can compare what would have happened.

     P5: when the operator opts into adaptive ordering and the label gate is
     open, learned weights replace the history plan. Until then the P4 order
     stands - a model trained on too few labels is a guess with a confidence
     problem, and the gate says what is missing. */
  try {
    const ranking = require('./ranking');
    const rows = store.raw.prepare('SELECT * FROM experiments WHERE target_id = ? ORDER BY id ASC').all(target.id);
    const corpus = typeof store.learningCorpus === 'function' ? store.learningCorpus() : { reviews: [], experiments: [] };
    const training = ranking.labels(corpus);
    const model = ranking.calibrate(training);
    /* The context this run is actually in: labels earned through a proxy are a
       different bucket from direct ones, and that bucket's weight is the one
       that applies. */
    const context = options.proxy ? 'proxy' : 'direct';
    const order = ranking.rank(families, rows, options.adaptiveRanking === true ? model : null, context);
    const delta = ranking.shadow(families, order);
    if (options.adaptiveRanking === true) {
      /* Bounded: only the order changes. Coverage is intact - every family is
         still present - and untested classes are already at the front, so a
         learned preference cannot turn into a permanent blind spot. */
      families = order.map((entry) => entry.id);
      const basis = model.ok
        ? `learned ${training.length} label(s) · global ${model.globalRate}`
        : `P4 only · ${model.gate.missing.join(', ')}`;
      say(`adaptive order · ${families.slice(0, 5).join(' > ')} · ${delta.changed} moved · ${basis}`);
      store.audit('scan.adaptive_ranking', {
        scanId: scan.id,
        changed: delta.changed,
        order: families.slice(0, 12),
        model: model.ok
          ? {
            labels: model.gate.labels,
            classes: model.gate.classes,
            contexts: model.gate.contexts,
            hosts: model.gate.hosts,
            globalRate: model.globalRate,
          }
          : { gate: model.gate },
      });
    } else if (delta.changed) {
      say(`shadow order · ${delta.changed} of ${families.length} moved · ${order.slice(0, 4).map((entry) => `${entry.id}:${entry.score}`).join(' · ')}`);
      store.audit('scan.shadow_ranking', {
        scanId: scan.id,
        changed: delta.changed,
        improved: delta.improved,
        order: order.slice(0, 8),
      });
    }
  } catch (err) {
    say(`shadow ranking skipped · ${String(err.message || err).slice(0, 120)}`, true);
  }

  /* Bring up the out-of-band listener for the duration of the stage. It is the
     only way a blind SSRF/XXE/CMDI/JNDI can be proven, so it starts before the
     probe and stops in `finally` - a leaked listener would hold a port for the
     life of the server process. An already-running listener (started by the
     operator with a public host) is reused, never restarted. */
  const oob = require('./oob');
  let startedHere = false;
  if (!oob.address() && options.oob !== false) {
    try {
      const listenHost = options.oobHost || '0.0.0.0';
      const addr = await oob.start({ host: listenHost, port: Number(options.oobPort) || 0, publicHost: options.oobDomain || '' });
      startedHere = true;
      say(`out-of-band listener · ${addr.hostname}:${addr.port} · blind classes can now be proven`);
      if (!options.oobDomain) {
        say('out-of-band listener is bound to an address the target cannot name: pass a public hostname so callbacks arrive', true);
      }
    } catch (err) {
      say(`out-of-band listener failed to start · ${String(err.message || err).slice(0, 160)} · blind classes stay unproven`, true);
    }
  } else if (oob.address()) {
    const a = oob.address();
    say(`out-of-band listener · reusing ${a.hostname}:${a.port}`);
  }

  /* ---- hidden parameter discovery ----
   * Before the families run, find which parameter names the application
   * actually reacts to on the endpoints that have none. Without this, an
   * endpoint that only keys on ?redirect_uri= stays invisible to every family
   * because the seeded name comes from a table rather than from the app.
   *
   * Bounded hard: a few endpoints and 30 candidates each. This pass costs
   * requests, so it runs only when the operator turned it on. */
  /* Explicit paramMine is the deep pass. Auto is the cheap rescue for the case
     the ledger exposed: a ranked list with no parameterised endpoint, where every
     family would otherwise test the root URL. It is bounded to two endpoints and
     ten candidates, and it is skipped on a proxied scan because this discovery
     client speaks from the host egress - turning it on by default there would
     leak the operator's address.

     The discovery itself lives in lib/param-mine.surface() and is also run by the
     endpoint-ranking path, which is where it now matters: this stage only
     executes when `activeProbe` is on, so before that change a default scan
     mined nothing. Delegating keeps one implementation instead of two that can
     drift. */
  const hasParameterised = targets.some((value) => String(value).includes('?'));
  const autoMine = options.paramMine !== true
    && options.paramMineAuto !== false
    && !hasParameterised
    && !options.proxy
    && targets.length > 0;
  if ((options.paramMine === true || autoMine) && targets.length) {
    try {
      const paramMine = require('./param-mine');
      const explicit = options.paramMine === true;
      if (autoMine) say('parameter discovery · auto · the ranked list has no parameterised endpoint');
      const mined = await paramMine.surface({
        urls: targets,
        targets: explicit ? Math.min(6, Number(options.paramMineTargets) || 4) : 2,
        max: explicit ? Math.min(30, Number(options.paramMineMax) || 20) : 10,
        http: async (url) => {
          try {
            const res = await fetch(url, {
              redirect: 'manual',
              signal: AbortSignal.timeout(8000),
              headers: { ...headers, 'User-Agent': headers['User-Agent'] || 'nexus-bounty-param-mine/1.0' },
            });
            return { ok: true, status: res.status, location: res.headers.get('location') || '', body: (await res.text()).slice(0, 200000) };
          } catch (err) {
            return { error: String(err.message || err) };
          }
        },
        log: (line) => say(line),
      });
      for (const row of mined.found) {
        const line = `parameter discovery · ${row.endpoint} · keyed on ${row.names.join(', ')}`;
        say(line);
        try {
          store.addEvents(scan.id, stageName, [{ stream: 'operator', line: `[${label}] ${line}` }]);
        } catch (_) { /* history is best effort */ }
      }
      /* Feed every discovered name back, not just the first: a family's payload
         replaces the value, not the name, so dropping the rest loses the
         id-shaped surface to a redirect-shaped one. */
      for (const url of mined.additive) {
        if (!targets.includes(url)) targets.push(url);
      }
      if (mined.found.length) {
        const names = mined.found.reduce((n, r) => n + r.names.length, 0);
        say(`parameter discovery · ${mined.found.length} endpoint(s) keyed on a hidden parameter · ${names} name(s)`);
      }
    } catch (err) {
      say(`parameter discovery skipped · ${String(err.message || err).slice(0, 160)}`, true);
    }
  }

  let result;
  try {
    /* Fold mined injectable surface (JSON bodies, forms, GraphQL variables,
       path IDs) into the probe target list so scripted families actually see
       SPA/API endpoints discovered by net-harvest instead of staying untested. */
    const surfaceTargets = [];
    const seenUrls = new Set(targets);
    const surf = surface || (options && options.surface) || null;
    if (surf && Array.isArray(surf.points)) {
      for (const p of surf.points) {
        if (!p || !p.url) continue;
        const kind = String(p.in || '');
        if (kind === 'body-json' || kind === 'body-form' || kind === 'graphql-variables' || kind === 'graphql') {
          const adapter = require('./body-inject').adapterFor(p, surf.points);
          surfaceTargets.push({
            url: p.url,
            method: (adapter && adapter.method) || String(p.method || 'POST').toUpperCase(),
            headers: {
              ...headers,
              ...(adapter && adapter.contentType ? { 'Content-Type': adapter.contentType } : {}),
            },
            body: adapter ? (typeof adapter.body === 'string' ? adapter.body : JSON.stringify(adapter.body)) : undefined,
            param: p.param,
            surfacePoint: p,
          });
        } else if (!seenUrls.has(p.url)) {
          seenUrls.add(p.url);
          targets.push(p.url);
        }
      }
    }

    const probeTargets = [
      ...targets.map((url) => ({ url, headers })),
      ...surfaceTargets.slice(0, 40),
    ];

    result = await runProbe({
      targets: probeTargets,
      families,
      maxRequests,
      rateLimit: Math.min(150, Math.max(1, Number(options.rateLimit) || 10)),
      timeoutMs: 8000,
      proxy: options.proxy || '',
      /* Named identities, when the operator supplied them. Cross-account
         families (graphql BOLA, idor) need two real sessions; without this the
         stage could only ever run one identity and those checks stayed blind. */
      roles: options.roles,
      /* Four payloads per parameter and up to twenty fitting endpoints per family:
         the family quota in runProbe turns that into breadth instead of letting
         the first family eat the whole stage. */
      perFamily: 4,
            maxTargets: Math.min(150, targets.length),
            targetsPerFamily: 20,
            /* A parameterless crawl is normal; seed family-shaped parameters on the
               best GET endpoints instead of reporting "not applicable". */
            seedParams: true,
            seedTargets: Math.min(12, Math.max(4, Math.ceil(targets.length / 4))),
      /* Blind-probe callback window. Kept short relative to the stage: the wait
         costs wall-clock, not requests, but a 20s wait per payload would starve
         the rest of the family list. */
      oobWaitMs: Math.max(1000, Math.min(15000, Number(options.oobWaitMs) || 6000)),
      shouldStop: () => scan.killed || scan.timedOut,
      log: (line) => say(line),
    });
  } catch (err) {
    /* A dead egress must not look like a clean stage. */
    const reason = String(err.message || err).slice(0, 300);
    say(`active probe failed · ${reason}`, true);
    return { ok: false, reason: 'probe-failed', error: reason, endpoints: targets.length, findings: 0, persisted: 0, requests: 0, scripts: [], counts: null };
  } finally {
    /* Only stop what this stage started. A listener the operator launched with a
       real public host outlives one scan on purpose. */
    if (startedHere) {
      const seen = oob.all();
      if (seen.length) {
        say(`out-of-band · ${seen.length} interaction(s) recorded from ${new Set(seen.map((r) => r.remote)).size} remote address(es)`);
      }
      try { await oob.stop(); } catch (_) { /* already gone */ }
    }
  }

  let persisted = 0;
  /* The probe stage used to store every family hit with no confidence and no
     triage, so a `likely` guess was indistinguishable from a confirmed
     differential in the table. Both are now carried through. */
  const triaged = triage.triageAll(result.findings || [], {
    templateId: 'probe-stage',
    targetId: target.id,
  });

  /* ---- rendered proof for XSS ----
   * "The payload is in the body" is the most-closed report class in bounty work,
   * because a triager opens the URL and sees the script rendered as text. When
   * the operator opted in, load each reflected-XSS hit in a real browser: if the
   * marker fires, the finding becomes confirmed and carries a screenshot; if it
   * does not, the finding is downgraded instead of shipped. Opt-in because a
   * browser launch per scan is expensive. */
  if (options.xssProof === true) {
    const xssProof = require('./xss-proof');
    for (const hit of [...triaged.kept]) {
      if (hit.family !== 'xss') continue;
      try {
        const proof = await xssProof.prove({
          url: hit.endpoint,
          marker: (hit.evidence && hit.evidence.marker) || '',
          evidenceDir: path.join(logDir, 'evidence', scan.id),
          label: `${scan.id}-${hit.param || 'xss'}`,
        });
        if (!proof.ok) {
          say(`xss proof · ${hit.param || 'xss'} · ${proof.error}`, true);
          continue;
        }
        hit.evidence = { ...(hit.evidence || {}), rendered: proof };
        if (proof.executed) {
          hit.confidence = 'confirmed';
          hit.severity = hit.severity === 'Low' ? 'Med' : hit.severity;
          say(`xss · ${hit.param || 'xss'} · EXECUTED in a real browser${proof.screenshot ? ' · screenshot saved' : ''}`);
        } else {
          /* Failed reproduction is inconclusive, not refuted: a victim-browser
             CSP, a different engine, or a payload that needs a stored value all
             look exactly like this. The finding stays visible as a review
             candidate (queries hide only closed:*), capped, with the reason. */
          hit.confidence = 'inconclusive';
          hit.triage = 'review:inconclusive';
          hit.severity = hit.severity === 'Critical' || hit.severity === 'High' ? 'Med' : hit.severity;
          say(`xss · ${hit.param || 'xss'} · reflected but NOT executed - kept as review:inconclusive`, true);
        }
      } catch (err) {
        say(`xss proof failed · ${String(err.message || err).slice(0, 160)}`, true);
      }
    }
  }
  if (triaged.summary.closed) {
    say(`active probe · ${triaged.summary.closed} closed pre-report · ${triaged.summary.closedClasses.join(', ')}`);
  }
  const findingByFamily = new Map();
  const findingsByFamily = new Map();
  const hitByFamily = new Map();
  for (const hit of [...triaged.kept, ...triaged.closed]) {
    if (hit && hit.family && !hitByFamily.has(hit.family)) hitByFamily.set(hit.family, hit);
  }
  for (const hit of [...triaged.kept, ...triaged.closed]) {
    /* The human name leads; the detector id stays as a suffix so a finding can
       still be traced back to the family that produced it. */
    const title = `${(meta && meta[hit.family] && meta[hit.family].title) || attackNames.nameOf(`family:${hit.family}`)} · ${hit.family}`;
    try {
      const stored = store.addFinding({
        targetId: target.id,
        scanId: scan.id,
        severity: hit.severity,
        title,
        endpoint: hit.endpoint,
        rawProof: JSON.stringify({ source: 'family-script', script: hit.script, ...hit }),
        templateId: `family:${hit.family}`,
        attackName: attackNames.nameOf(`family:${hit.family}`),
        attackSeverity: attackNames.severityOf(`family:${hit.family}`) || hit.severity,
        tags: hit.family,
        matcher: `${hit.family}:${hit.param || ''}`,
        confidence: hit.confidence,
        triage: hit.triage,
      });
      if (stored && stored.id) {
        if (!findingByFamily.has(hit.family)) findingByFamily.set(hit.family, stored.id);
        if (!findingsByFamily.has(hit.family)) findingsByFamily.set(hit.family, []);
        const famList = findingsByFamily.get(hit.family);
        if (!famList.includes(stored.id)) famList.push(stored.id);
      }
      persisted += 1;
      /* Persisting is not the same as showing it: without this event the panel
         only learns about probe findings when the scan ends, so a finding that
         fires at minute 3 looks like it never fired. */
      try {
        broadcast(scan.id, {
          type: 'finding',
          scanId: scan.id,
          data: {
            severity: hit.severity,
            title,
            endpoint: hit.endpoint,
            templateId: `family:${hit.family}`,
            attackName: attackNames.nameOf(`family:${hit.family}`),
            families: hit.family ? [hit.family] : [],
          },
          ts: new Date().toISOString(),
        });
      } catch (_) { /* live update is best effort, the row is already stored */ }
    } catch (err) {
      say(`could not persist ${hit.family} finding: ${err.message}`, true);
    }
  }

  /* P2: one versioned row per family attempt, whatever the outcome. A clean
     miss and a skip are different facts and both are worth keeping: the next
     reviewer can see what was tried in this context without re-running it. */
  const detectorVersion = `nexus/${require('../package.json').version}`;
  /* The probe engine already uses the record vocabulary for two of its states:
     `no-signal` (app answered, nothing seen) and `not-applicable` (wrong endpoint
     shape, no request sent). Mapping only the older names turned 236 real rows
     into `inconclusive`, which inflated claims and hid zero-request runs. */
  const outcomeFor = (status) => ({
    proven: 'proven',
    blocked: 'filtered',
    clean: 'no-signal',
    'no-signal': 'no-signal',
    skipped: 'untested',
    'not-applicable': 'untested',
    error: 'inconclusive',
  }[status] || 'inconclusive');
  try {
    for (const row of result.scripts || []) {
      store.addExperiment({
        scanId: scan.id,
        targetId: target.id,
        findingId: findingByFamily.get(row.id) || null,
        findingIds: findingsByFamily.get(row.id) || [],
        stage: 'family',
        detector: String(row.id).startsWith('family-') ? row.id : `family-${row.id}`,
        detectorVersion,
        endpoint: (row.endpoints && row.endpoints[0]) || targets[0] || null,
        egress: options.proxy ? 'proxy' : 'direct',
        identity: row._identity || null,
        contentType: row._contentType || null,
        timingMs: row._timingMs || null,
        timeoutMs: 8000,
        responseClass: row.bypass ? 'bypass' : (row.status === 'blocked' ? 'filter' : (row.status === 'proven' || row.status === 'clean' || row.status === 'no-signal') ? 'app' : null),
        outcome: outcomeFor(row.status),
        reason: row.note || row.status,
        baselineRef: `baseline:${String((row.endpoints && row.endpoints[0]) || targets[0] || '').slice(0, 200)}`,
        testRef: findingByFamily.has(row.id) ? `finding:${findingByFamily.get(row.id)}` : null,
        /* A control reference only exists when the detector actually ran one:
           the boolean pair's benign half, or the OOB control token. Claiming one
           that was never sent is the kind of completeness a reviewer cannot see
           through. */
        controlRef: (() => {
          const hit = hitByFamily.get(row.id);
          const ev = hit && hit.evidence ? hit.evidence : null;
          if (!ev) return null;
          if (ev.oob && ev.oob.token) return `oob-control:${String(ev.oob.token).slice(0, 40)}`;
          if (ev.control) return 'control:boolean-pair';
          return null;
        })(),
        evidence: {
          status: row.status,
          findings: row.findings,
          targets: row.targets,
          bypass: row.bypass || null,
          note: row.note || null,
          endpoints: (row.endpoints || []).slice(0, 5),
        },
        budget: { requests: row.requests, quota: row._quota },
      });
    }
  } catch (err) {
    say(`experiment records not written · ${String(err.message || err).slice(0, 160)}`, true);
  }

  for (const row of result.scripts || []) {
    say(`script ${row.id} · ${row.status}${row.bypass ? ` · via ${row.bypass}` : ''}${row.note ? ` · ${row.note}` : ''}`, row.status === 'blocked');
  }
  const byStatus = (result.counts && result.counts.byStatus) || {};
  say(`active probe done · ${(result.findings || []).length} finding(s) · ${Object.entries(byStatus).map(([k, v]) => `${v} ${k}`).join(' · ') || 'no scripts'} · ${result.requests} request(s)`);

  try {
    store.audit('scan.active_probe', {
      scanId: scan.id,
      target: target.apex_domain,
      requests: result.requests,
      findings: (result.findings || []).length,
      persisted,
      families: families.length,
      byStatus,
    });
  } catch (_) { /* audit is best effort */ }

  return {
    ok: true,
    endpoints: targets.length,
    families: families.length,
    findings: (result.findings || []).length,
    persisted,
    requests: result.requests,
    scripts: result.scripts || [],
    counts: result.counts || null,
  };
}

module.exports = { runProbeStage, parseEndpointArtifact };