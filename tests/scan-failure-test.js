'use strict';

/**
 * Scan-failure classification and the retry gate.
 *
 * Two things are being protected here:
 *   1. a failure is classified from EVIDENCE, and `unknown` stays unknown rather
 *      than being forced into the nearest category;
 *   2. a permanent cause is not retried, because a second identical failure
 *      wastes budget and hides the real problem.
 *
 * The API half boots the real server on a throwaway DB so route ordering
 * (/api/scans/failures vs /api/scans/:id) is exercised, not assumed.
 */

const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const { classify, tally } = require('../lib/scan-failure');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* ------------------------------------------------------------------ unit */
const CASES = [
  [{ status: 'failed', error: 'spawn subfinder ENOENT' }, 'missing-tool', false],
  [{ status: 'failed', diagnoses: ['nuclei has no templates installed. Run "nuclei -update-templates"'] }, 'missing-templates', false],
  [{ status: 'failed', diagnoses: ['host refused: NOT_IN_IMPORTED_SCOPE'] }, 'scope', false],
  [{ status: 'failed', diagnoses: ['httpx was blocked by the OS: access is denied'] }, 'os-permission', false],
  [{ status: 'failed', diagnoses: ['httpx hit a TLS certificate error: x509 certificate has expired'] }, 'tls', false],
  [{ status: 'failed', error: 'proxy egress died mid-scan: http://1.2.3.4:3128 (timeout). It passed the start-of-scan check but is now unreachable.' }, 'proxy', true],
  [{ status: 'failed', diagnoses: ['egress pool unavailable: no proven proxies - public list returned zero'] }, 'proxy', true],
  [{ status: 'failed', diagnoses: ['proxy egress check failed: timeout (http://1.2.3.4:3128)'] }, 'proxy', true],
  [{ status: 'failed', diagnoses: ['katana could not reach the target: dial tcp 1.2.3.4:443: i/o timeout'] }, 'network', true],
  [{ status: 'failed', diagnoses: ['nuclei ran out of its 2 minute budget and was stopped'] }, 'timeout', true],
  [{ status: 'failed', timedOut: true, diagnoses: [] }, 'timeout', true],
  [{ status: 'killed', diagnoses: [] }, 'killed', true],
  [{ status: 'failed', diagnoses: ['nuclei exited with code 1 and printed nothing.'] }, 'crash', true],
  [{ status: 'failed', diagnoses: ['something nobody has seen before'] }, 'unknown', false],
  [{ status: 'failed', diagnoses: [] }, 'unknown', false],
  [{ status: 'completed', diagnoses: [] }, 'none', false],
];

for (const [input, wantCode, wantRetry] of CASES) {
  const got = classify(input);
  check(`classify ${wantCode} (${JSON.stringify(input).slice(0, 60)})`,
    got.code === wantCode && got.retryable === wantRetry,
    `got ${got.code}/retryable=${got.retryable}`);
}

check('every reason carries a remedy', [...require('../lib/scan-failure').REASONS].every((r) => r.remedy && r.remedy.length > 10));
check('a classified failure keeps matching evidence',
  classify({ status: 'failed', error: 'spawn subfinder ENOENT' }).evidence.includes('ENOENT'));
check('unknown is not silently retryable', classify({ status: 'failed', diagnoses: ['weird'] }).retryable === false);

const t = tally([
  { status: 'failed', error: 'ENOENT' },
  { status: 'failed', error: 'ENOENT' },
  { status: 'killed' },
  { status: 'failed', diagnoses: ['dial tcp i/o timeout'] },
]);
check('tally counts per reason', t.total === 4 && t.reasons[0].code === 'missing-tool' && t.reasons[0].count === 2, JSON.stringify(t.reasons.map((r) => `${r.code}:${r.count}`)));
check('tally splits retryable from permanent', t.retryable === 2 && t.permanent === 2, `${t.retryable}/${t.permanent}`);

/* ------------------------------------------------------------------- api */
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-scanfail-'));
const PORT = 4300 + Math.floor(Math.random() * 200);
const env = {
  ...process.env,
  PORT: String(PORT),
  NEXUS_PORT: String(PORT),
  BIND: '127.0.0.1',
  NEXUS_DB_PATH: path.join(TMP, 'sf.db'),
  NEXUS_LOG_DIR: path.join(TMP, 'logs'),
  NEXUS_ALLOW_MOCK_TOOLS: '1',
  NEXUS_TICK_MS: '400',
};
const server = spawn(process.execPath, [path.join(ROOT, 'server.js')], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
let bootLog = '';
server.stdout.on('data', (d) => (bootLog += d));
server.stderr.on('data', (d) => (bootLog += d));
const base = `http://127.0.0.1:${PORT}`;

async function req(p, options = {}) {
  const res = await fetch(base + p, {
    method: options.method || 'GET',
    headers: { 'content-type': 'application/json' },
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  let body = null;
  try { body = await res.json(); } catch (_) { body = null; }
  return { status: res.status, body };
}

(async () => {
  let db = null;
  try {
    let up = false;
    for (let i = 0; i < 100; i += 1) {
      try { const r = await req('/api/health'); if (r.status === 200) { up = true; break; } } catch (_) { /* booting */ }
      await new Promise((r) => setTimeout(r, 150));
    }
    check('server boots with the failure routes', up, up ? '' : bootLog.slice(-300));
    if (!up) throw new Error('server did not boot');

    const Database = require('better-sqlite3');
    db = new Database(env.NEXUS_DB_PATH);
    process.on('exit', () => { try { db.close(); } catch (_) {} });

    const target = db.prepare("INSERT INTO targets (apex_domain, wildcard_scope) VALUES ('failures.nexus.test', 0) RETURNING id").get().id;
    const mk = (id, status, when) => db.prepare(
      "INSERT INTO scans (id, target_id, status, stage, started_at, finished_at, options_json) VALUES (?, ?, ?, 'done', ?, ?, '{}')"
    ).run(id, target, status, when, when);
    /* The real writer stores diagnoses on the 'operator' stream — see
       q.operatorDiagnoses in database/db.js. Using 'stdout' here made every
       row invisible to the classifier and the route honestly said "unknown". */
    const diag = (id, line) => db.prepare(
      "INSERT INTO scan_events (scan_id, stage, stream, line) VALUES (?, 'nuclei', 'operator', ?)"
    ).run(id, `[nexus] diagnosis · ${line}`);

    mk('scan_sf_perm', 'failed', '2026-01-01 10:00:00');
    diag('scan_sf_perm', 'subfinder could not start: spawn subfinder ENOENT. Install it or pin its path in config/tools.json.');
    mk('scan_sf_transient', 'failed', '2026-01-01 11:00:00');
    diag('scan_sf_transient', 'katana could not reach the target: dial tcp 10.0.0.1:443: i/o timeout.');
    mk('scan_sf_ok', 'completed', '2026-01-01 12:00:00');

    /* A scan that dies during `init` never reaches reportDiagnosis(), so its only
       explanation is a stderr line. The route read the operator stream alone and
       answered "no diagnosis or stderr recorded" while the cause sat in
       scan_events - measured on this database: 3 of 4 failed scans were init-time
       proxy failures classified as `unknown`. */
    mk('scan_sf_stderr', 'failed', '2026-01-01 13:00:00');
    db.prepare("INSERT INTO scan_events (scan_id, stage, stream, line) VALUES (?, 'nexus', 'stderr', ?)")
      .run('scan_sf_stderr', '[nexus] proxy egress check failed: timeout (http://45.198.8.222:8080)');

    const list = await req('/api/scans/failures');
    check('failures route answers (not shadowed by /api/scans/:id)', list.status === 200 && list.body?.ok === true, `HTTP ${list.status}`);
    check('only failed/killed scans are listed',
      (list.body?.scans || []).length === 3 && !(list.body.scans || []).some((s) => s.scanId === 'scan_sf_ok'),
      (list.body?.scans || []).map((s) => s.scanId).join(','));
    const perm = (list.body?.scans || []).find((s) => s.scanId === 'scan_sf_perm');
    const trans = (list.body?.scans || []).find((s) => s.scanId === 'scan_sf_transient');
    check('the missing-tool failure is classified from its diagnosis', perm?.code === 'missing-tool' && perm?.retryable === false, `${perm?.code}`);
    check('the network failure is classified as retryable', trans?.code === 'network' && trans?.retryable === true, `${trans?.code}`);
    check('the reason table is returned', (list.body?.reasons || []).length === 3, JSON.stringify(list.body?.reasons?.map((r) => r.code)));
    /* The regression: an init-time failure is classified from its stderr line,
       not left as `unknown` because only the operator stream was read. */
    const stderrRow = (list.body?.scans || []).find((s) => s.scanId === 'scan_sf_stderr');
    check('an init-time failure is classified from stderr, not unknown',
      stderrRow?.code === 'proxy' && stderrRow?.retryable === true, `${stderrRow?.code}`);
    check('and its evidence quotes the stderr line',
      /proxy egress check failed/.test(String(stderrRow?.evidence || '')), String(stderrRow?.evidence || '').slice(0, 60));

    /* The retry gate: permanent refused, transient accepted. */
    const refuse = await req('/api/scans/scan_sf_perm/retry', { method: 'POST', body: {} });
    check('a permanent failure is refused with its remedy',
      refuse.status === 409 && refuse.body?.error === 'PERMANENT_FAILURE' && /config\/tools\.json/.test(refuse.body?.remedy || ''),
      `HTTP ${refuse.status} ${refuse.body?.error}`);

    const notFailure = await req('/api/scans/scan_sf_ok/retry', { method: 'POST', body: {} });
    check('a completed scan is not retryable', notFailure.status === 409 && notFailure.body?.error === 'NOT_RETRYABLE', `HTTP ${notFailure.status}`);

    const missing = await req('/api/scans/scan_nope/retry', { method: 'POST', body: {} });
    check('an unknown scan is a JSON 404', missing.status === 404 && missing.body?.error === 'SCAN_NOT_FOUND', `HTTP ${missing.status}`);

    /* force is the explicit override and must be audited. */
    const forced = await req('/api/scans/scan_sf_perm/retry', { method: 'POST', body: { force: true } });
    check('force overrides the permanent-failure gate',
      [202, 409, 429].includes(forced.status) && forced.body?.error !== 'PERMANENT_FAILURE',
      `HTTP ${forced.status} ${forced.body?.error || 'accepted'}`);
    const audit = await req('/api/audit?limit=100');
    check('the retry is audited with its reason',
      (audit.body?.entries || []).some((e) => e.event === 'scan.retry' && /missing-tool/.test(String(e.detail || ''))),
      (audit.body?.entries || []).filter((e) => e.event === 'scan.retry').length + ' retry row(s)');
  } catch (err) {
    failures.push(`harness: ${err.message}`);
    console.log(`  FAIL  harness: ${err.message}`);
  } finally {
    server.kill('SIGTERM');
    await new Promise((r) => setTimeout(r, 400));
    try { server.kill('SIGKILL'); } catch (_) {}
    try { if (db) { db.close(); db = null; } } catch (_) {}
    fs.rmSync(TMP, { recursive: true, force: true });
    console.log(`\n  ${passed} passed, ${failures.length} failed`);
    if (failures.length) process.exit(1);
  }
})();