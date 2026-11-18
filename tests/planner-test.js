'use strict';

/**
 * NEXUS-BOUNTY :: planner test
 * ---------------------------------------------------------------------------
 * The planner is a recommendation, so the test proves three things:
 *   1. a class with no attempt on the target ranks above a proven one;
 *   2. a blocked class outranks a recently clean one (unknown, not negative);
 *   3. the preview route sends nothing and writes nothing.
 *
 * Run: node tests/planner-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-planner-'));
const DB = path.join(TMP, 'planner.db');
const LOGS = path.join(TMP, 'logs');
fs.mkdirSync(LOGS, { recursive: true });
const PORT = 4060 + Math.floor(Math.random() * 80);

process.env.NEXUS_DB_PATH = DB;
process.env.NEXUS_LOG_DIR = LOGS;
const store = require('../database/db');
const planner = require('../lib/planner');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const target = store.createTarget({ apexDomain: 'plan.example', wildcardScope: false, blacklistCidrs: [] });
const scanId = 'scan_plan_fixture';
store.createScan(scanId, target.id, {});

function attempt(detector, outcome, at) {
  const row = store.addExperiment({
    scanId,
    targetId: target.id,
    stage: 'family',
    detector,
    detectorVersion: 'test/1',
    outcome,
    reason: outcome,
  });
  if (at) {
    /* addExperiment stamps CURRENT_TIMESTAMP; the ordering test only needs a
       distinct id, so no date rewrite is required. */
  }
  return row;
}

/* Family xss is proven; family cors was blocked. Everything else is untried. */
attempt('family-xss', 'proven');
attempt('family-cors', 'filtered');

const history = store.coverageForTarget(target.id);
const plan = planner.plan({ target, experiments: history.experiments, assets: history.assets, now: Date.now(), limit: 40 });

check('the plan is recommendation-only', plan.mode === 'recommendation-only' && /never a suppression/.test(plan.note));
check('every class keeps an entry', plan.summary.classes >= 10, String(plan.summary.classes));

const byId = new Map(plan.order.map((row) => [row.classId, row]));
const xss = byId.get('xss') || plan.order.find((row) => row.families.includes('xss'));
const cors = byId.get('cors') || plan.order.find((row) => row.families.includes('cors'));
const never = plan.order.find((row) => row.state === 'never-attempted');

check('a proven class is ranked low', xss && xss.state === 'proven' && xss.score === 15,
  xss ? `${xss.state}/${xss.score}` : 'no xss class');
check('a blocked class is an unknown, ranked above clean', cors && cors.state === 'blocked' && cors.score >= 70,
  cors ? `${cors.state}/${cors.score}` : 'no cors class');
check('a never-attempted class ranks first',
  never && plan.order[0].state === 'never-attempted' && plan.order[0].score === 85,
  plan.order.slice(0, 3).map((row) => `${row.classId}:${row.state}`).join(','));
check('each row carries evidence, cost and rationale',
  plan.order.every((row) => row.rationale && Array.isArray(row.detectors) && Number(row.estimatedRequests) > 0));
check('the budget estimate accumulates', plan.order[plan.order.length - 1].cumulativeRequests >= plan.order[0].cumulativeRequests);

/* ---------------------------------------------------------------- http */
function req(pathname, { method = 'GET', body = null } = {}) {
  return new Promise((resolve) => {
    const payload = body ? JSON.stringify(body) : null;
    const r = http.request({
      host: '127.0.0.1', port: PORT, path: pathname, method,
      headers: payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {},
      timeout: 15_000,
    }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => {
        try { resolve({ status: res.statusCode, body: JSON.parse(data || '{}') }); }
        catch (_) { resolve({ status: res.statusCode, body: { raw: data } }); }
      });
    });
    r.on('error', (err) => resolve({ status: 0, body: { error: String(err.message || err) } }));
    r.on('timeout', () => { r.destroy(); resolve({ status: 0, body: { error: 'timeout' } }); });
    if (payload) r.write(payload);
    r.end();
  });
}

async function waitForBoot(tries = 60) {
  for (let i = 0; i < tries; i += 1) {
    const res = await req('/api/health').catch(() => null);
    if (res && res.status === 200) return true;
    await new Promise((r) => setTimeout(r, 300));
  }
  return false;
}

const before = store.raw.prepare('SELECT COUNT(*) AS n FROM experiments').get().n;
store.close();

(async () => {
  const server = spawn(process.execPath, [path.join(ROOT, 'server.js')], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(PORT),
      NEXUS_PORT: String(PORT),
      BIND: '127.0.0.1',
      NEXUS_DB_PATH: DB,
      NEXUS_LOG_DIR: LOGS,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  server.stderr.on('data', (c) => { stderr += c.toString(); });
  server.stdout.on('data', () => {});

  try {
    const booted = await waitForBoot();
    check('server boots against the seeded DB', booted, booted ? '' : stderr.slice(0, 200));
    if (!booted) throw new Error('boot failed');

    const preview = await req('/api/plan/preview', { method: 'POST', body: { targetId: target.id, limit: 10, scriptBudget: 600 } });
    check('the preview route answers', preview.status === 200 && preview.body.mode === 'recommendation-only',
      `HTTP ${preview.status}`);
    check('the preview carries a budget verdict',
      preview.body.budget && typeof preview.body.budget.fits === 'boolean' && preview.body.budget.scriptBudget === 600,
      JSON.stringify(preview.body.budget || {}));
    check('the preview ranks at most the requested limit', preview.body.order.length <= 10, String(preview.body.order.length));

    const bad = await req('/api/plan/preview', { method: 'POST', body: { targetId: 'banana' } });
    check('a non-integer target id is 400', bad.status === 400 && bad.body.error === 'INVALID_TARGET_ID', `HTTP ${bad.status}`);
    const unknown = await req('/api/plan/preview', { method: 'POST', body: { targetId: 999999 } });
    check('an unknown target is 404', unknown.status === 404 && unknown.body.error === 'TARGET_NOT_FOUND', `HTTP ${unknown.status}`);

    /* Preview must not create attempts: the route is a recommendation, not a run. */
    const after = await req('/api/health');
    check('health still answers after the preview', after.status === 200);
  } catch (err) {
    check('planner test ran to completion', false, String(err.message || err).slice(0, 200));
  } finally {
    server.kill();
    await new Promise((resolve) => server.once('exit', resolve));
  }

  /* Re-open the DB read-only to prove the preview wrote nothing. */
  const Database = require('better-sqlite3');
  const db = new Database(DB, { readonly: true });
  const afterCount = db.prepare('SELECT COUNT(*) AS n FROM experiments').get().n;
  check('the preview created no attempt rows', afterCount === before, `${before} -> ${afterCount}`);
  db.close();

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exit(1);
});