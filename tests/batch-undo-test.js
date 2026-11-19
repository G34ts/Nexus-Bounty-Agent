'use strict';

/**
 * Batch undo and keyboard triage.
 *
 * A bulk verdict that cannot be reverted is a one-way door on the operator's
 * labels. These assertions cover the round trip AND the case that matters most:
 * a row reviewed again after the batch must NOT be overwritten by the undo.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-undo-'));
const PORT = 4700 + Math.floor(Math.random() * 200);
const env = {
  ...process.env,
  PORT: String(PORT), NEXUS_PORT: String(PORT), BIND: '127.0.0.1',
  NEXUS_DB_PATH: path.join(TMP, 'undo.db'),
  NEXUS_LOG_DIR: path.join(TMP, 'logs'),
  NEXUS_ALLOW_MOCK_TOOLS: '1', NEXUS_TICK_MS: '400',
};

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* ---- static wiring: the keys and the button must actually be attached ---- */
const appSrc = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
const htmlSrc = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
const cssSrc = fs.readFileSync(path.join(ROOT, 'public', 'app.css'), 'utf8');
check('the keyboard handler is registered', /addEventListener\('keydown', proofKeyboard\)/.test(appSrc));
check('keys are ignored while typing in a field', /\['input', 'textarea', 'select'\]\.includes\(tag\)/.test(appSrc));
check('keys are scoped to the proof view', /const view = \$\('view-reviews'\);[\s\S]{0,80}view\.hidden/.test(appSrc));
check('j/k/x/v/r/u are all handled', ['j', 'k', 'x', 'v', 'r', 'u'].every((k) => appSrc.includes(`key === '${k}'`)));
check('the undo button exists and is wired', /id="proof-undo-btn"/.test(htmlSrc) && /\$\('proof-undo-btn'\)\.addEventListener\('click', undoProofBatch\)/.test(appSrc));
check('the cursor has a visible style', /\.review-row--cursor/.test(cssSrc));
check('the batch id is kept for undo', /state\.reviews\.lastBatch = body\.batchId/.test(appSrc));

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
    check('server boots with the undo route', up, up ? '' : bootLog.slice(-250));
    if (!up) throw new Error('server did not boot');

    const Database = require('better-sqlite3');
    db = new Database(env.NEXUS_DB_PATH);
    process.on('exit', () => { try { db.close(); } catch (_) {} });
    const target = db.prepare("INSERT INTO targets (apex_domain, wildcard_scope) VALUES ('undo.nexus.test', 0) RETURNING id").get().id;
    db.prepare("INSERT INTO scans (id, target_id, status, stage, options_json) VALUES ('scan_undo', ?, 'completed', 'done', '{}')").run(target);
    const add = (title) => db.prepare(
      "INSERT INTO findings (target_id, scan_id, severity, title, endpoint, raw_proof) VALUES (?, 'scan_undo', 'High', ?, 'https://undo.nexus.test/x', 'p') RETURNING id"
    ).get(target, title).id;
    const a = add('UNDO-A');
    const b = add('UNDO-B');

    /* Both start unreviewed. */
    const batch = await req('/api/findings/proof/batch', {
      method: 'POST',
      body: { ids: [a, b], state: 'refuted', reason_code: 'reflection-not-execution', reason: 'bulk triage', reviewer: 'operator' },
    });
    check('the batch returns an id and is undoable',
      batch.status === 200 && /^batch_/.test(batch.body?.batchId || '') && batch.body?.undoable === true,
      `${batch.body?.batchId} undoable=${batch.body?.undoable}`);
    const batchId = batch.body.batchId;

    const afterBatch = await req(`/api/findings/${a}`);
    check('the batch wrote the verdict', afterBatch.body?.finding?.technical_assessment === 'refuted', afterBatch.body?.finding?.technical_assessment);

    /* Re-review B individually AFTER the batch. Undo must not erase this. */
    const reReview = await req(`/api/findings/${b}/proof`, {
      method: 'POST',
      body: { state: 'verified', reason_code: 'manual-confirmation', reason: 'confirmed by hand later', reviewer: 'operator' },
    });
    check('an individual re-review succeeds', reReview.status === 200, `HTTP ${reReview.status} ${reReview.body?.error || ''}`);

    const undo = await req(`/api/findings/proof/batch/${batchId}/undo`, { method: 'POST' });
    check('undo answers', undo.status === 200 && undo.body?.ok === true, `HTTP ${undo.status} ${JSON.stringify(undo.body?.skipped || [])}`);
    check('undo restores the row that still carried the batch verdict', (undo.body?.restored || 0) === 1, `restored=${undo.body?.restored}`);
    check('undo SKIPS the row that was reviewed again',
      (undo.body?.skipped || []).some((s) => Number(s.id) === b && s.reason === 'REVIEWED_AGAIN'),
      JSON.stringify(undo.body?.skipped));

    const aRow = await req(`/api/findings/${a}`);
    const bRow = await req(`/api/findings/${b}`);
    check('A is back to unreviewed', String(aRow.body?.finding?.technical_assessment || 'unreviewed') === 'unreviewed', aRow.body?.finding?.technical_assessment);
    check('B keeps its newer confirmed verdict', bRow.body?.finding?.technical_assessment === 'confirmed', bRow.body?.finding?.technical_assessment);

    const badId = await req('/api/findings/proof/batch/not-a-batch/undo', { method: 'POST' });
    check('a malformed batch id is rejected', badId.status === 400 && badId.body?.error === 'INVALID_BATCH_ID', `HTTP ${badId.status}`);
    const unknown = await req('/api/findings/proof/batch/batch_nope_1/undo', { method: 'POST' });
    check('an unknown batch is a JSON 404', unknown.status === 404 && unknown.body?.error === 'BATCH_NOT_FOUND', `HTTP ${unknown.status}`);

    const audit = await req('/api/audit?limit=60');
    check('the undo is audited', (audit.body?.entries || []).some((e) => e.event === 'finding.proof.batch.undo'));
    check('the batch audit carries the before snapshot',
      (audit.body?.entries || []).some((e) => e.event === 'finding.proof.batch' && /"before"/.test(String(e.detail || ''))));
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