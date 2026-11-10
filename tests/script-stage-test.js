'use strict';

/**
 * NEXUS-BOUNTY :: script stage wiring test
 * ---------------------------------------------------------------------------
 * Proves the two claims a terminal screenshot cannot:
 *
 *   1. the `scripts` preflight and the `[script] armed · …` line are emitted
 *      BEFORE the first pipeline stage starts, so an operator watching a fresh
 *      scan sees the family set before subfinder;
 *   2. `scriptStage` is a validated scan option (20–600 budget, otherwise 400)
 *      and it adds a `script` stage-state row.
 *
 * The stage's request behaviour is covered by tests/scan-probe-test.js; this
 * file only pins the scan wiring and frame order, using the mock CLIs.
 *
 * Run: node tests/script-stage-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const WebSocket = require('ws');

const ROOT = path.join(__dirname, '..');
const PORT = Number(process.env.SCRIPT_STAGE_PORT || 3297);
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-script-stage-'));

const results = [];
let failures = 0;
function ok(name, detail = '') {
  results.push('PASS');
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
}
function fail(name, detail = '') {
  failures += 1;
  results.push('FAIL');
  console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
}
function assert(name, cond, detail) {
  cond ? ok(name, detail) : fail(name, detail);
}
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function req(pathname, { method = 'GET', body } = {}) {
  const res = await fetch(BASE + pathname, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let json = null;
  try { json = await res.json(); } catch (_) { /* empty */ }
  return { status: res.status, body: json };
}

async function waitForHealth(timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await req('/api/health');
      if (r.status === 200) return;
    } catch (_) { /* booting */ }
    await sleep(200);
  }
  throw new Error('server did not become healthy');
}

function collectFrames() {
  const frames = [];
  const ws = new WebSocket(`ws://127.0.0.1:${PORT}/ws/terminal`, { origin: BASE });
  ws.on('message', (raw) => {
    try { frames.push(JSON.parse(String(raw))); } catch (_) { /* ignore */ }
  });
  const ready = new Promise((resolve, reject) => {
    ws.once('open', () => {
      ws.send(JSON.stringify({ type: 'subscribe', scanId: '*' }));
      resolve();
    });
    ws.once('error', reject);
  });
  return { ws, frames, ready };
}

const server = spawn(process.execPath, [path.join(ROOT, 'server.js')], {
  cwd: ROOT,
  env: {
    ...process.env,
    PORT: String(PORT),
    NEXUS_PORT: String(PORT),
    NEXUS_DB_PATH: path.join(TMP, 'stage.db'),
    NEXUS_LOG_DIR: path.join(TMP, 'logs'),
    NEXUS_ALLOW_MOCK_TOOLS: '1',
    NEXUS_BIN_SUBFINDER: path.join(__dirname, 'mocks', 'mock-subfinder.js'),
    NEXUS_BIN_DNSX: path.join(__dirname, 'mocks', 'mock-dnsx.js'),
    NEXUS_BIN_HTTPX: path.join(__dirname, 'mocks', 'mock-httpx.js'),
    NEXUS_BIN_KATANA: path.join(__dirname, 'mocks', 'mock-katana.js'),
    NEXUS_BIN_NUCLEI: path.join(__dirname, 'mocks', 'mock-nuclei.js'),
    NEXUS_SCAN_TIMEOUT_MS: '60000',
    NEXUS_MOCK_DELAY_MS: '150',
    NEXUS_TICK_MS: '300',
  },
  stdio: ['ignore', 'pipe', 'pipe'],
});
let serverLog = '';
server.stdout.on('data', (d) => { serverLog += d; });
server.stderr.on('data', (d) => { serverLog += d; });

(async () => {
  console.log('\nNEXUS script stage wiring test\n');
  await waitForHealth();

  const created = await req('/api/targets', { method: 'POST', body: { target: 'stage.nexus.invalid' } });
  assert('target accepted', created.status === 201, `${created.status} ${created.body?.error || ''}`);
  const targetId = created.body?.target?.id;
  assert('target id present', Boolean(targetId), String(targetId));

  const invalid = await req('/api/scan/start', {
    method: 'POST',
    body: { targetId, options: { scriptStage: true, scriptBudget: 5 } },
  });
  assert('scriptBudget below 20 is rejected', invalid.status === 400 && invalid.body?.error === 'INVALID_OPTIONS', `${invalid.status} ${JSON.stringify(invalid.body?.errors)}`);

  const { ws, frames, ready } = collectFrames();
  await ready;

  const started = await req('/api/scan/start', {
    method: 'POST',
    body: {
      targetId,
      options: {
        scriptStage: true,
        scriptBudget: 30,
        timeoutMinutes: 5,
        maxEndpoints: 10,
      },
    },
  });
  assert('scan with scriptStage accepted', started.status === 202, `${started.status} ${started.body?.error || ''}`);
  const scanId = started.body?.scanId;

  /* Wait for the preflight frame; the pipeline may also start immediately. */
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline && !frames.some((f) => String(f.data || '').includes('[script] preflight'))) {
    await sleep(100);
  }

  const scriptsFrame = frames.find((f) => f.type === 'scripts');
  assert('scripts frame is emitted', Boolean(scriptsFrame), scriptsFrame ? `${scriptsFrame.data?.scripts?.length} scripts` : 'missing');
  assert('scripts frame arms all 19 families', scriptsFrame?.data?.scripts?.length === 19, String(scriptsFrame?.data?.scripts?.length));
  assert('scripts frame records the budget', Number(scriptsFrame?.data?.budget) === 30, String(scriptsFrame?.data?.budget));

  const preflight = frames.find((f) => String(f.data || '').includes('[script] preflight'));
  assert('preflight is logged in the terminal', Boolean(preflight), preflight?.data || 'missing');
  const armed = frames.find((f) => String(f.data || '').includes('[script] armed ·'));
  assert('armed family set is logged', Boolean(armed), armed?.data?.slice(0, 120) || 'missing');

  const preflightIndex = frames.indexOf(preflight);
  const firstRunning = frames.findIndex((f) => f.type === 'stage-state' && f.stage !== 'script' && f.data?.state === 'running');
  assert('preflight lands before the first pipeline stage', preflightIndex >= 0 && firstRunning >= 0 && preflightIndex < firstRunning,
    `preflight@${preflightIndex} firstStage@${firstRunning}`);

  const scriptState = frames.find((f) => f.type === 'stage-state' && f.stage === 'script');
  assert('script stage-state row is present', Boolean(scriptState), scriptState?.data?.state || 'missing');

  if (scanId) {
    const killed = await req('/api/scan/kill', { method: 'POST', body: { scanId } });
    assert('scan kill accepted', killed.status === 200 || killed.status === 404, `${killed.status}`);
  }

  ws.close();
  console.log(`\n  ${results.filter((r) => r === 'PASS').length} passed, ${failures} failed\n`);
  server.kill();
  await new Promise((resolve) => {
    const timer = setTimeout(resolve, 1500);
    server.once('exit', () => { clearTimeout(timer); resolve(); });
  });
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) { /* Windows keeps the DB handle briefly */ }
  process.exitCode = failures ? 1 : 0;
})().catch((err) => {
  console.error(err.stack || err.message);
  console.error(serverLog.slice(-1200));
  server.kill();
  process.exitCode = 1;
});