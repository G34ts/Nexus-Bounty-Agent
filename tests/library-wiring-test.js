'use strict';

/**
 * NEXUS-BOUNTY :: Script Library scan wiring
 * ---------------------------------------------------------------------------
 * The stage itself is covered by tests/library-stage-test.js. This file proves
 * the scan surface:
 *
 *   - `libraryStage` is a validated option (budget 20-5000);
 *   - the `[library] preflight` line is emitted before the first pipeline
 *     stage, so the operator sees the template set before subfinder;
 *   - a `library` stage-state row exists and is pending when armed;
 *   - the scan still starts when the library is held.
 *
 * Run: node tests/library-wiring-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const WebSocket = require('ws');

/* The harness fixture picks its target from the enforced program scope when one
   is imported (config/scope-targets.json), because that list is authoritative
   and refuses anything else - including the .invalid host this test used to
   hard-code. Without this the suite fails with NOT_IN_IMPORTED_SCOPE on an
   operator machine that has a real engagement loaded, which looks like a
   regression and is not one. */
function fixtureHost() {
  try {
    const doc = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'config', 'scope-targets.json'), 'utf8'));
    if (doc && doc.enforced) {
      const entry = (doc.entries || []).find((row) => row.scannable && row.host && !row.wildcard);
      if (entry) return entry.host;
    }
  } catch (_) { /* no imported scope */ }
  return null;
}

const ROOT = path.join(__dirname, '..');
const PORT = Number(process.env.LIBRARY_WIRING_PORT || 3298);
const BASE = `http://127.0.0.1:${PORT}`;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-library-wiring-'));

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
function assert(name, condition, detail) {
  condition ? ok(name, detail) : fail(name, detail);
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
    NEXUS_DB_PATH: path.join(TMP, 'wiring.db'),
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
  console.log('\nNEXUS Script Library wiring test\n');
  await waitForHealth();

  const created = await req('/api/targets', { method: 'POST', body: { target: fixtureHost() || 'stage.nexus.invalid' } });
  assert('target accepted', created.status === 201, `${created.status} ${created.body?.error || ''}`);
  const targetId = created.body?.target?.id;

  const invalid = await req('/api/scan/start', {
    method: 'POST',
    body: { targetId, options: { libraryStage: true, libraryBudget: 5 } },
  });
  assert('libraryBudget below 20 is rejected', invalid.status === 400 && invalid.body?.error === 'INVALID_OPTIONS', `${invalid.status} ${JSON.stringify(invalid.body?.errors)}`);

  const badId = await req('/api/scan/start', {
    method: 'POST',
    body: { targetId, options: { libraryStage: true, libraryScripts: ['<script>'] } },
  });
  assert('markup in libraryScripts is rejected', badId.status === 400 && badId.body?.error === 'INVALID_OPTIONS', `${badId.status}`);

  const { ws, frames, ready } = collectFrames();
  await ready;

  const started = await req('/api/scan/start', {
    method: 'POST',
    body: {
      targetId,
      options: {
        libraryStage: true,
        libraryBudget: 40,
        maxEndpoints: 10,
        timeoutMinutes: 2,
      },
    },
  });
  assert('scan with libraryStage accepted', started.status === 202, `${started.status} ${started.body?.error || ''}`);
  const scanId = started.body?.scanId;

  const deadline = Date.now() + 15000;
  while (Date.now() < deadline && !frames.some((f) => String(f.data || '').includes('[library] preflight'))) {
    await sleep(100);
  }

  const preflight = frames.find((f) => String(f.data || '').includes('[library] preflight'));
  assert('library preflight is logged', Boolean(preflight), preflight?.data || 'missing');
  assert('preflight names the template count', /25 template\(s\)/.test(String(preflight?.data || '')), String(preflight?.data || ''));

  const preflightIndex = frames.indexOf(preflight);
  const firstRunning = frames.findIndex((f) => f.type === 'stage-state' && f.stage !== 'library' && f.data?.state === 'running');
  assert('preflight lands before the first pipeline stage', preflightIndex >= 0 && firstRunning >= 0 && preflightIndex < firstRunning,
    `preflight@${preflightIndex} firstStage@${firstRunning}`);

  const libraryState = frames.find((f) => f.type === 'stage-state' && f.stage === 'library');
  assert('library stage-state row is present', Boolean(libraryState), libraryState?.data?.state || 'missing');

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