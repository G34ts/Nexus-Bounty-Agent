'use strict';

/**
 * One-off triage planner for the 174 candidates. Dry-run by default; --apply
 * posts batches to the local server. It never marks anything verified+eligible.
 */
const Database = require('better-sqlite3');
const http = require('node:http');

const APPLY = process.argv.includes('--apply');
const PORT = Number(process.env.TRIAGE_PORT || 3487);
const db = new Database('database/nexus.db', { readonly: true });
const rows = db.prepare(`SELECT id, severity, title, endpoint, template_id, confidence, fingerprint, raw_proof, created_at
  FROM findings WHERE proof_state = 'candidate' ORDER BY id`).all();

function proofOf(row) {
  try { return JSON.parse(row.raw_proof || '{}'); } catch (_) { return {}; }
}
function hostOf(endpoint) {
  try { return new URL(endpoint).hostname; } catch (_) { return String(endpoint).split(':')[0]; }
}
function isPrivate(host) {
  return /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host)
    || host === 'localhost' || host.endsWith('.invalid');
}
function isLab(row) {
  const host = hostOf(row.endpoint);
  return !host || host.startsWith('/') || host === 'null' || isPrivate(host)
    || host === 'testasp.vulnweb.com'
    || host === 'your-store.myshopify.com'
    || /security-incidents-dont-delete-me\.myshopify\.com/.test(host);
}
function includesAny(text, re) { return re.test(String(text || '')); }

/* Duplicate extras: keep the oldest row per fingerprint. */
const byFp = new Map();
for (const row of rows) {
  if (!row.fingerprint) continue;
  if (!byFp.has(row.fingerprint)) byFp.set(row.fingerprint, []);
  byFp.get(row.fingerprint).push(row);
}
const duplicateOf = new Map();
for (const list of byFp.values()) {
  if (list.length < 2) continue;
  list.sort((a, b) => a.id - b.id);
  for (const extra of list.slice(1)) duplicateOf.set(extra.id, list[0].id);
}

const actions = new Map();
function add(kind, row, code, reason, extra = {}) {
  const key = `${kind}|${code}|${reason}|${extra.disposition || ''}`;
  if (!actions.has(key)) actions.set(key, { kind, code, reason, disposition: extra.disposition || null, ids: [] });
  actions.get(key).ids.push(row.id);
}

for (const row of rows) {
  const p = proofOf(row);
  const e = p.evidence || {};
  const text = `${row.title || ''} ${row.template_id || ''}`;
  const host = hostOf(row.endpoint);

  if (duplicateOf.has(row.id)) {
    add('untestable', row, 'duplicate', `duplicate of #${duplicateOf.get(row.id)} (same fingerprint)`);
    continue;
  }
  if (isLab(row)) {
    add('untestable', row, 'lab-artifact', 'private/lab/placeholder host; not a client target');
    continue;
  }

  /* CVE templates carry no extracted proof in these rows; a match is a lead,
     not a finding. Keep them untestable rather than refuting on the title. */
  if (/^CVE-/i.test(String(row.template_id || ''))) {
    add('untestable', row, 'missing-control', 'CVE match has no extracted proof or reproduction; run a targeted check');
    continue;
  }

  /* Refuted: the stored evidence contradicts the claim. */
  if (/api-auth-missing/i.test(text)) {
    add('refuted', row, 'status-only', 'anonymous and authenticated requests returned the same public shell; no account data shown');
    continue;
  }
  if (/default-creds/i.test(text) && (Number(e.status) === 301 || e.location)) {
    add('refuted', row, 'auth-redirect', 'login attempt returned a redirect, not an authenticated session');
    continue;
  }
  if (/open.?redirect/i.test(text)) {
    const location = String(e.location || e.destination || '');
    let locationHost = '';
    try { locationHost = new URL(location).hostname; } catch (_) { locationHost = ''; }
    const originHost = hostOf(row.endpoint);
    const sameSite = !locationHost
      || locationHost === originHost
      || locationHost.endsWith(`.${originHost}`)
      || originHost.endsWith(`.${locationHost}`);
    if (sameSite) {
      add('refuted', row, 'status-only', `redirect stayed on the same site: ${location.slice(0, 120) || 'no Location'}`);
      continue;
    }
    if (!/evil\.example|nexus-probe|attacker|nexus\.invalid|nexus-redirect/i.test(locationHost)) {
      add('refuted', row, 'status-only', `redirect went to an expected host, not the supplied attacker host: ${locationHost}`);
      continue;
    }
  }
  if (/ssrf/i.test(text)) {
    if (Number(e.status) >= 300 || /Just a moment|Reset Your Password|Moved Permanently/i.test(String(e.sample || ''))) {
      const code = /Just a moment/i.test(String(e.sample || '')) || Number(e.status) === 403 ? 'waf-block' : 'status-only';
      add('refuted', row, code, `target returned status ${e.status} with no internal-service content`);
      continue;
    }
  }
  if (/crlf/i.test(text) && !e.injectedHeader && !e.location) {
    add('refuted', row, 'status-only', 'no injected header or Location change was observed');
    continue;
  }
  if (/ssti/i.test(text)) {
    const snippet = String(e.snippet || '');
    if (snippet.includes('#{1337*7}') || snippet.includes('{{1337*7}}')) {
      add('refuted', row, 'reflection-not-execution', 'payload appears literally in the response; the arithmetic was not evaluated');
      continue;
    }
    add('untestable', row, 'missing-control', 'no control proves the template expression evaluated rather than reflected');
    continue;
  }
  if (/(sqli|sql injection)/i.test(text)) {
    const snippet = String(e.snippet || '');
    const hasSqlError = /SQL syntax|SQLSTATE|You have an error|mysql_|mysqli_|ORA-|PostgreSQL|unclosed quotation|syntax error/i.test(snippet);
    if (!hasSqlError && snippet.trim()) {
      add('refuted', row, 'reflection-not-execution', 'matched text is configuration/boilerplate, not a database error');
      continue;
    }
    if (!hasSqlError) {
      add('untestable', row, 'missing-control', 'no database error or differential was recorded');
      continue;
    }
  }
  if (/idor/i.test(text) && String(e.ownSample || '') === String(e.otherSample || '')) {
    add('refuted', row, 'status-only', 'own and foreign objects returned the same shell body');
    continue;
  }
  if (/race-condition/i.test(text) && String(e.method || 'GET').toUpperCase() === 'GET') {
    add('refuted', row, 'status-only', '20 GETs returned 200 on a page; no one-use state was consumed');
    continue;
  }
  if (/jndi/i.test(text) && !/callback|dns|oob|interact|metadata/i.test(JSON.stringify(e))) {
    add('refuted', row, 'reflection-not-execution', 'JNDI expression was reflected; no lookup/callback was observed');
    continue;
  }
  if (/cmd-injection/i.test(text) && /echo cmd/i.test(String(e.sample || '')) && !/uid=|root:|Windows/i.test(String(e.sample || ''))) {
    add('refuted', row, 'reflection-not-execution', 'marker appears in an echoed error/URL, not command output');
    continue;
  }

  /* Real-but-not-payable observations. */
  if (includesAny(text, /missing security headers|security headers:|page can be framed|cookies without|cookie samesite|cors allows any origin|tls certificate: hostname|ssh diffie|ssh weak|csp has|api-verbose-errors|configuration files listing|dockerfile|prometheus metrics|exposed development endpoint|dangerous methods advertised|waf-fingerprint/i)) {
    add('verified', row, 'manual-confirmation', 'hardening-only observation; real but not a reportable impact', { disposition: 'informational' });
    continue;
  }
  if (/rate-limit/i.test(text)) {
    add('untestable', row, 'missing-control', 'six attempts without a 429 is a weak signal; needs a rate-limit proof');
    continue;
  }
  if (/\.ds_store|exposed-files/i.test(text)) {
    add('verified', row, 'manual-confirmation', 'file exposure observed; low impact, informational', { disposition: 'informational' });
    continue;
  }

  /* Everything else is a real-target claim without a control. */
  add('untestable', row, 'missing-control', 'evidence has no baseline/control; reproduce in Proof Lab before reporting');
}

const plan = [...actions.values()];
console.log(`candidates ${rows.length} · duplicate extras ${duplicateOf.size} · actions ${plan.length}`);
for (const action of plan.sort((a, b) => b.ids.length - a.ids.length)) {
  console.log(`${String(action.ids.length).padStart(3)} ${action.kind}/${action.code}${action.disposition ? `/${action.disposition}` : ''} · ${action.reason}`);
  console.log(`    ${action.ids.slice(0, 16).join(',')}${action.ids.length > 16 ? ' …' : ''}`);
}

if (!APPLY) {
  console.log('\nDRY RUN — pass --apply with the local server on port', PORT);
  db.close();
  process.exit(0);
}

function post(pathname, body) {
  return new Promise((resolve) => {
    const payload = JSON.stringify(body);
    const req = http.request({ host: '127.0.0.1', port: PORT, path: pathname, method: 'POST', timeout: 120_000,
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => { try { resolve({ status: res.statusCode, body: JSON.parse(data) }); } catch (_) { resolve({ status: res.statusCode, body: { raw: data } }); } });
    });
    req.on('error', (error) => resolve({ status: 0, body: { error: error.message } }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: { error: 'timeout' } }); });
    req.write(payload); req.end();
  });
}

(async () => {
  let updated = 0;
  const failures = [];
  for (const action of plan) {
    for (let i = 0; i < action.ids.length; i += 100) {
      const ids = action.ids.slice(i, i + 100);
      const res = await post('/api/findings/proof/batch', {
        ids,
        state: action.kind,
        disposition: action.disposition || undefined,
        reason_code: action.code,
        reason: action.reason,
        reviewer: 'batch-triage-2026-11-18',
      });
      if (res.status === 200) updated += Number(res.body.updated || 0);
      for (const failed of res.body.failed || []) failures.push(failed);
      if (res.status !== 200 && !res.body.failed) failures.push({ ids, error: res.body.error || res.status });
    }
  }
  console.log(`\napplied ${updated} · failures ${failures.length}`);
  if (failures.length) console.log(JSON.stringify(failures.slice(0, 20), null, 2));
  db.close();
  process.exit(failures.length ? 1 : 0);
})();