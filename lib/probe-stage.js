'use strict';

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

  /* The Node probe speaks HTTP through undici; it cannot dial a SOCKS5 proxy.
     Failing the stage is honest and, more importantly, fail-closed: running it
     direct would put the host IP back in the target's WAF log. */
  if (options.proxy && /^socks/i.test(String(options.proxy))) {
    say('active probe skipped · SOCKS5 proxy is not supported by the Node probe; use an http(s) proxy', true);
    return { ok: false, reason: 'socks-proxy-unsupported', endpoints: targets.length, findings: 0, persisted: 0, requests: 0, scripts: [], counts: null };
  }
  const maxRequests = Number.isFinite(Number(budget))
    ? Math.max(1, Math.min(20000, Number(budget)))
    : Math.min(2000, Math.max(20, Number(process.env.NEXUS_PROBE_MAX || 300)));
  say(`active probe · ${targets.length} endpoint(s) · ${families.length} famil${families.length === 1 ? 'y' : 'ies'} · ${maxRequests} request budget`);

  const result = await runProbe({
      targets: targets.map((url) => ({ url, headers })),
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
      shouldStop: () => scan.killed || scan.timedOut,
      log: (line) => say(line),
    });

  let persisted = 0;
  for (const hit of result.findings || []) {
    try {
      store.addFinding({
        targetId: target.id,
        scanId: scan.id,
        severity: hit.severity,
        title: `${(meta && meta[hit.family] && meta[hit.family].title) || hit.family} · ${hit.family}`,
        endpoint: hit.endpoint,
        rawProof: JSON.stringify({ source: 'family-script', script: hit.script, ...hit }),
        templateId: `family:${hit.family}`,
        tags: hit.family,
        matcher: `${hit.family}:${hit.param || ''}`,
      });
      persisted += 1;
    } catch (err) {
      say(`could not persist ${hit.family} finding: ${err.message}`, true);
    }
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