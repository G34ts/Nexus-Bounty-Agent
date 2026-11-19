'use strict';

/**
 * Proof Lab regression.
 *
 * A technique run must attach an experiment to the candidate:
 *   - the run returns the baseline/test/control diff;
 *   - the experiment carries the control_ref the template emitted;
 *   - a verified verdict is then accepted without manual-confirmation;
 *   - a candidate with no control experiment is still refused.
 *
 * Run: node tests/proof-lab-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-proof-lab-'));
const DB = path.join(TMP, 'lab.db');
const LOGS = path.join(TMP, 'logs');
fs.mkdirSync(LOGS, { recursive: true });
const LAB_PORT = 8190 + Math.floor(Math.random() * 30);
const PORT = 4470 + Math.floor(Math.random() * 60);

process.env.NEXUS_DB_PATH = DB;
process.env.NEXUS_LOG_DIR = LOGS;
const store = require('../database/db');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

function request(method, pathname, body) {
  return new Promise((resolve) => {
    const payload = body === undefined ? null : JSON.stringify(body);
    const req = http.request({
      host: '127.0.0.1', port: PORT, path: pathname, method, timeout: 120_000,
      headers: payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {},
    }, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        let parsed = {};
        try { parsed = JSON.parse(data); } catch (_) { parsed = { raw: data }; }
        resolve({ status: res.statusCode, body: parsed });
      });
    });
    req.on('error', (error) => resolve({ status: 0, body: { error: error.message } }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: { error: 'timeout' } }); });
    if (payload) req.write(payload);
    req.end();
  });
}

function waitFor(url, tries = 60) {
  return new Promise((resolve) => {
    const attempt = (left) => {
      const req = http.get(url, (res) => { res.resume(); resolve(true); });
      req.on('error', () => (left <= 1 ? resolve(false) : setTimeout(() => attempt(left - 1), 250)));
    };
    attempt(tries);
  });
}

(async () => {
  const target = store.createTarget({ apexDomain: '127.0.0.1' });
  const scan = store.createScan('scan_proof_lab', target.id, {});
  const finding = store.addFinding({
    targetId: target.id,
    scanId: scan.id,
    severity: 'High',
    title: 'Reflected XSS · proof lab fixture',
    endpoint: `http://127.0.0.1:${LAB_PORT}/xss?q=1`,
    templateId: 'script:xss-reflect',
    confidence: 'confirmed',
  });
  const noControl = store.addFinding({
    targetId: target.id,
    scanId: scan.id,
    severity: 'Low',
    title: 'Candidate without a control',
    endpoint: `http://127.0.0.1:${LAB_PORT}/xss?q=2`,
    templateId: 'script:xss-reflect',
  });
  store.close();

  const lab = spawn(process.execPath, [path.join(__dirname, 'lab-server.js'), String(LAB_PORT)], {
    cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'],
  });
  lab.stderr.on('data', () => {}); lab.stdout.on('data', () => {});

  const server = spawn(process.execPath, [path.join(ROOT, 'server.js')], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(PORT), NEXUS_PORT: String(PORT), BIND: '127.0.0.1',
      NEXUS_DB_PATH: DB, NEXUS_LOG_DIR: LOGS,
      NEXUS_PRIVATE_ALLOWLIST: '127.0.0.1/32',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  server.stderr.on('data', (c) => { stderr += c.toString(); });

  try {
    check('the lab is reachable', await waitFor(`http://127.0.0.1:${LAB_PORT}/`), String(LAB_PORT));
    check('the app is reachable', await waitFor(`http://127.0.0.1:${PORT}/api/health`), stderr.slice(0, 160));

    const run = await request('POST', `/api/proof/${finding.id}/run`, {
      templateId: 'xss-reflect',
      params: { path: '/xss', param: 'q' },
      maxRequests: 40,
      runTimeoutMs: 30_000,
    });
    check('the technique run answers', run.status === 200 && run.body.ok === true, `HTTP ${run.status} ${run.body.error || ''}`);
    check('the run returns a baseline and a test response',
      run.body.diff?.baseline && run.body.diff?.test && run.body.diff.findings >= 1,
      JSON.stringify(run.body.diff || {}));
    check('the run carries the control emitted by the template',
      (run.body.diff?.controls || []).includes('control:xss-defanged-payload'),
      JSON.stringify(run.body.diff?.controls || []));
    check('the experiment is linked to the candidate',
      run.body.experiment?.id > 0 && run.body.experiment?.control_ref === 'control:xss-defanged-payload',
      JSON.stringify(run.body.experiment || {}));

    const Database = require('better-sqlite3');
    const db = new Database(DB, { readonly: true });
    const row = db.prepare('SELECT finding_id, control_ref, outcome FROM experiments WHERE finding_id = ? ORDER BY id DESC LIMIT 1').get(finding.id);
    db.close();
    check('the experiment is persisted against the finding',
      row && row.finding_id === finding.id && row.control_ref === 'control:xss-defanged-payload' && row.outcome === 'proven',
      JSON.stringify(row || {}));

    const verified = await request('POST', `/api/findings/${finding.id}/proof`, { state: 'verified' });
    check('a control-linked run permits verified without a manual override',
      verified.status === 200 && verified.body.finding?.proof_state === 'verified',
      `HTTP ${verified.status} ${verified.body.error || ''}`);

    const refused = await request('POST', `/api/findings/${noControl.id}/proof`, { state: 'verified' });
    check('a candidate without control evidence is still refused',
      refused.status === 400 && refused.body.error === 'CONTROL_REQUIRED', `HTTP ${refused.status}`);
  } finally {
    server.kill(); lab.kill();
    await new Promise((resolve) => server.once('exit', resolve));
    await new Promise((resolve) => lab.once('exit', resolve));
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((error) => {
  console.error(error.stack || error.message);
  process.exit(1);
});