'use strict';

/**
 * Lifecycle API collision test.
 *
 * The unit suite proves the state machine. This one proves the feature does not
 * collide with the HTTP surface it was bolted onto: the new routes answer, the
 * old routes keep their shape, and a real two-scan run produces a diff that
 * matches what the database says.
 *
 * It boots the real server against a throwaway DB and the mock CLIs, exactly
 * like smoke-test.js, so a route-ordering mistake (e.g. /api/findings/:id
 * swallowing /api/findings/:id/history) fails here rather than in production.
 *
 *   node tests/lifecycle-api-test.js
 */

const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-lifecycle-api-'));
const PORT = 3900 + Math.floor(Math.random() * 90);

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => {
  if (ok) {
    passed += 1;
    console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
  } else {
    failures.push(name);
    console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
  }
};

const env = {
  ...process.env,
  PORT: String(PORT),
  NEXUS_PORT: String(PORT),
  BIND: '127.0.0.1',
  NEXUS_DB_PATH: path.join(TMP, 'api.db'),
  NEXUS_LOG_DIR: path.join(TMP, 'logs'),
  NEXUS_ALLOW_MOCK_TOOLS: '1',
  NEXUS_BIN_SUBFINDER: path.join(__dirname, 'mocks', 'mock-subfinder.js'),
  NEXUS_BIN_DNSX: path.join(__dirname, 'mocks', 'mock-dnsx.js'),
  NEXUS_BIN_HTTPX: path.join(__dirname, 'mocks', 'mock-httpx.js'),
  NEXUS_BIN_KATANA: path.join(__dirname, 'mocks', 'mock-katana.js'),
  NEXUS_BIN_NUCLEI: path.join(__dirname, 'mocks', 'mock-nuclei.js'),
  NEXUS_SCAN_TIMEOUT_MS: '120000',
  NEXUS_MOCK_DELAY_MS: '0',
  NEXUS_TICK_MS: '400',
}

/* A direct handle on the harness database, for assertions that need to set a
   column the API does not expose (triage is written by the library stage, not
   by POST /api/findings). Opened lazily so the server owns the file first. */
let _db = null;
function dbHandle() {
  if (!_db) {
    const Database = require('better-sqlite3');
    _db = new Database(env.NEXUS_DB_PATH);
    /* The harness removes its temp directory at the end. On Windows an open
       SQLite handle keeps a lock on that tree, so rmSync fails with EPERM and
       the suite exits 1 with every assertion passing - a cleanup bug that reads
       like a test failure. */
    process.on('exit', () => {
      try { _db.close(); } catch (_) { /* already closed */ }
    });
  }
  return _db;
};

const server = spawn(process.execPath, [path.join(ROOT, 'server.js')], {
  cwd: ROOT,
  env,
  stdio: ['ignore', 'pipe', 'pipe'],
});

let bootLog = '';
server.stdout.on('data', (d) => (bootLog += d));
server.stderr.on('data', (d) => (bootLog += d));

const base = `http://127.0.0.1:${PORT}`;

async function req(pathname, options = {}) {
  const res = await fetch(base + pathname, {
    method: options.method || 'GET',
    headers: { 'content-type': 'application/json' },
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  let body = null;
  try {
    body = await res.json();
  } catch (_) {
    body = null;
  }
  return { status: res.status, body };
}

async function waitForBoot() {
  for (let i = 0; i < 100; i += 1) {
    try {
      const r = await req('/api/health');
      if (r.status === 200) return r.body;
    } catch (_) {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`server did not boot:\n${bootLog}`);
}

async function waitForScan(scanId) {
  for (let i = 0; i < 200; i += 1) {
    const r = await req(`/api/scans/${scanId}`);
    const status = r.body?.scan?.status;
    if (status && status !== 'running' && status !== 'queued') return r.body;
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`scan ${scanId} never finished`);
}

(async () => {
  try {
    const health = await waitForBoot();
    check('server boots with lifecycle feature', health.ok === true, `v${health.version}`);

    /* An enforced program scope (config/scope-targets.json) refuses any host
       that is not in the imported engagement - including the fake
       `target.nexus.invalid` this harness used to rely on. That is the guard
       working, not a harness bug, so the fixture picks a host from the imported
       scope when one is enforced and only falls back to the fake host when the
       machine has no engagement loaded. */
    const importedScope = (() => {
      try {
        const doc = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'config', 'scope-targets.json'), 'utf8'));
        if (!doc || !doc.enforced) return null;
        const entry = (doc.entries || []).find((row) => row.scannable && row.host && !row.wildcard);
        return entry ? entry.host : null;
      } catch (_) { return null; }
    })();
    const fixtureTarget = importedScope || 'target.nexus.invalid';
    if (importedScope) console.log(`  note  using an in-scope fixture host: ${fixtureTarget}`);

    const target = await req('/api/targets', {
      method: 'POST',
      body: { target: fixtureTarget, wildcardScope: true },
    });
    check('target created', target.status === 201 || target.status === 200, `HTTP ${target.status}`);
    const targetId = target.body?.target?.id;

    /* ---- scan 1 ---- */
    const s1 = await req('/api/scan/start', { method: 'POST', body: { targetId } });
    check('first scan accepted', s1.status === 202, `HTTP ${s1.status}`);
    const scan1 = s1.body?.scanId;
    await waitForScan(scan1);

    const f1 = await req(`/api/findings?targetId=${targetId}`);
    const rows1 = f1.body?.findings || [];
    check('first scan persisted findings', rows1.length >= 2, `${rows1.length} rows`);
    check('every finding carries a fingerprint', rows1.every((r) => /^[0-9a-f]{16}$/.test(r.fingerprint || '')), rows1.map((r) => r.fingerprint).join(','));
    check('first scan findings are new', rows1.every((r) => r.lifecycle === 'new'), rows1.map((r) => r.lifecycle).join(','));

    /* ---- triage-closed rows must not be returned by default ---- */
    const closedTarget = rows1[0];
    const marked = await req('/api/findings', {
      method: 'POST',
      body: { targetId, severity: 'Low', title: 'triage closed fixture', endpoint: 'https://fixture.example/closed', rawProof: 'x' },
    });
    check('closed-row fixture created', marked.status === 200 || marked.status === 201, `HTTP ${marked.status}`);
    /* POST /api/findings has no triage field - stand the row in directly, which
       is what the library stage does when it stores a closed hit. */
    dbHandle().prepare("UPDATE findings SET triage = 'closed:open_redirect' WHERE title = 'triage closed fixture'").run();
    const visible = await req(`/api/findings?targetId=${targetId}`);
    check('a triage-closed row is not returned by default',
      !(visible.body?.findings || []).some((r) => r.title === 'triage closed fixture'),
      (visible.body?.findings || []).map((r) => r.title).join(','));
    const withClosed = await req(`/api/findings?targetId=${targetId}&closed=1`);
    check('?closed=1 returns the closed row',
      (withClosed.body?.findings || []).some((r) => r.title === 'triage closed fixture'));
    check('the response reports how many were closed', (visible.body?.closedCount || 0) >= 1, String(visible.body?.closedCount));
    /* Remove it so the recurring-scan counts below stay unchanged. */
    dbHandle().prepare("DELETE FROM findings WHERE title = 'triage closed fixture'").run();

    /* ---- scan 2: same mocks, same target -> everything recurring ---- */
    const s2 = await req('/api/scan/start', { method: 'POST', body: { targetId } });
    const scan2 = s2.body?.scanId;
    await waitForScan(scan2);

    const f2 = await req(`/api/findings?targetId=${targetId}`);
    const rows2 = f2.body?.findings || [];
    const scan2Rows = rows2.filter((r) => r.scan_id === scan2);
    check('second scan re-reported the same bugs', scan2Rows.length >= 2, `${scan2Rows.length} rows`);
    check('re-reports are recurring, not new', scan2Rows.every((r) => r.lifecycle === 'recurring'), scan2Rows.map((r) => r.lifecycle).join(','));
    check('seen_count increments across scans', scan2Rows.every((r) => r.seen_count >= 2), scan2Rows.map((r) => r.seen_count).join(','));

    /* ---- diff ---- */
    const diff = await req(`/api/scans/${scan2}/diff`);
    check('diff route answers', diff.status === 200, `HTTP ${diff.status}`);
    check('diff names the baseline scan', diff.body?.baselineScanId === scan1, `${diff.body?.baselineScanId}`);
    check('diff reports zero new findings on an unchanged target', diff.body?.counts?.added === 0, JSON.stringify(diff.body?.counts));
    check('diff reports the re-reports as persistent', diff.body?.counts?.persistent >= 2, `${diff.body?.counts?.persistent}`);
    check('diff reports nothing resolved', diff.body?.counts?.resolved === 0, `${diff.body?.counts?.resolved}`);

    /* ---- explicit baseline ---- */
    const against = await req(`/api/scans/${scan2}/diff?against=${scan1}`);
    check('explicit baseline accepted', against.status === 200 && against.body?.baselineScanId === scan1);
    const badBaseline = await req(`/api/scans/${scan2}/diff?against=scan_does_not_exist`);
    check('unknown baseline is a JSON 404', badBaseline.status === 404 && badBaseline.body?.error === 'BASELINE_SCAN_NOT_FOUND');

    /* ---- summary ---- */
    const summary = await req(`/api/lifecycle/summary?targetId=${targetId}`);
    check('summary answers', summary.status === 200);
    check('summary counts once per fingerprint', summary.body?.distinct?.recurring >= 2, JSON.stringify(summary.body?.distinct));
    check('summary keeps raw sighting counts', summary.body?.sightings?.recurring >= 4, JSON.stringify(summary.body?.sightings));

    /* ---- findings by state ---- */
    const recurring = await req('/api/lifecycle/findings?state=recurring');
    check('state filter answers', recurring.status === 200 && recurring.body?.findings?.length >= 2, `${recurring.body?.findings?.length}`);
    const badState = await req('/api/lifecycle/findings?state=banana');
    check('invalid state rejected', badState.status === 400 && badState.body?.error === 'INVALID_LIFECYCLE_STATE');

    /* ---- history route must not be swallowed by /api/findings/:id ---- */
    const sample = scan2Rows[0];
    const history = await req(`/api/findings/${sample.id}/history`);
    check('history route resolves (not shadowed by :id)', history.status === 200, `HTTP ${history.status}`);
    check('history lists both sightings', (history.body?.sightings || []).length >= 2, `${history.body?.sightings?.length}`);
    check('history exposes the normalised endpoint', typeof history.body?.endpoint?.key === 'string' && history.body.endpoint.key.length > 0, history.body?.endpoint?.key);

    /* ---- manual resolve ---- */
    const resolved = await req(`/api/findings/${sample.id}/resolve`, { method: 'POST' });
    check('manual resolve answers', resolved.status === 200 && resolved.body?.finding?.lifecycle === 'resolved');
    const resolvedAgain = await req(`/api/findings/${sample.id}/resolve`, { method: 'POST' });
    check('manual resolve is idempotent', resolvedAgain.status === 200 && resolvedAgain.body?.finding?.lifecycle === 'resolved');

    /* ---- report payload carries the diff ---- */
    const report = await req(`/api/scans/${scan2}/report`);
    check('report still answers', report.status === 200);
    check('report carries lifecycle counts', typeof report.body?.lifecycle === 'object' && report.body.lifecycle !== null, JSON.stringify(report.body?.lifecycle));
    check('report carries the diff', report.body?.diff?.ok === true && report.body.diff.scanId === scan2);
    check('report log tail carries text, not [object Object]', Array.isArray(report.body?.logTail) && report.body.logTail.length > 0 && report.body.logTail.every((l) => !l.includes('[object Object]')), report.body?.logTail?.[0]);
    check('report keeps its original shape', Array.isArray(report.body?.findings) && typeof report.body?.total === 'number');

    /* ---- old routes unchanged ---- */
    const oldFindings = await req(`/api/findings?targetId=${targetId}`);
    check('GET /api/findings unchanged', oldFindings.status === 200 && Array.isArray(oldFindings.body?.findings) && typeof oldFindings.body?.counts === 'object');
    const oldDetail = await req(`/api/findings/${sample.id}`);
    check('GET /api/findings/:id unchanged', oldDetail.status === 200 && oldDetail.body?.proof !== undefined && oldDetail.body?.recommendation !== undefined);
    const oldScans = await req('/api/scans');
    check('GET /api/scans unchanged', oldScans.status === 200 && Array.isArray(oldScans.body?.scans));
    const oldHealth = await req('/api/health');
    check('GET /api/health unchanged', oldHealth.status === 200 && oldHealth.body?.service === 'nexus-bounty-agent');
    const missing = await req('/api/findings/999999/history');
    check('unknown finding history is a JSON 404', missing.status === 404 && missing.body?.error === 'FINDING_NOT_FOUND');

    /* ---- audit trail ---- */
    const audit = await req('/api/audit?limit=200');
    const events = (audit.body?.entries || []).map((e) => e.event);
    check('lifecycle reconcile is audited', events.includes('scan.lifecycle'), events.slice(0, 8).join(','));
    check('manual resolve is audited', events.includes('finding.resolved'));
  } catch (err) {
    failures.push(`harness: ${err.message}`);
    console.log(`  FAIL  harness: ${err.message}`);
  } finally {
    server.kill('SIGTERM');
    await new Promise((r) => setTimeout(r, 400));
    try {
      server.kill('SIGKILL');
    } catch (_) {}
    /* Close our own handle before removing the tree: an open SQLite handle
       keeps a lock on Windows and rmSync fails with EPERM even with force. */
    try { if (_db) { _db.close(); _db = null; } } catch (_) {}
    fs.rmSync(TMP, { recursive: true, force: true });
    console.log(`\n  ${passed} passed, ${failures.length} failed`);
    if (failures.length) process.exit(1);
  }
})();
