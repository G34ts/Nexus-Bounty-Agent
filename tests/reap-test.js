'use strict';

/**
 * Boot-reap test.
 *
 * A scan row is written 'running' the moment the pipeline starts and only
 * closed by the finish path. If the process dies first (crash, Ctrl-C on the
 * parent, machine reboot), the row stays 'running' forever: the scans view
 * counts it as active and shows a RUNNING row no process backs. The server
 * already reaps orphaned agent runs on boot; this proves scans get the same
 * treatment.
 *
 *   node tests/reap-test.js
 */

const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-reap-'));
const DB_FILE = path.join(TMP, 'reap.db');
const PORT = 4000 + Math.floor(Math.random() * 90);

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
  NEXUS_DB_PATH: DB_FILE,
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
};

const base = `http://127.0.0.1:${PORT}`;

async function req(pathname) {
  const res = await fetch(base + pathname);
  let body = null;
  try {
    body = await res.json();
  } catch (_) {
    body = null;
  }
  return { status: res.status, body };
}

function boot() {
  const child = spawn(process.execPath, [path.join(ROOT, 'server.js')], {
    cwd: ROOT,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.log = '';
  child.stdout.on('data', (d) => (child.log += d));
  child.stderr.on('data', (d) => (child.log += d));
  return child;
}

async function waitForBoot(child) {
  for (let i = 0; i < 120; i += 1) {
    try {
      const r = await req('/api/health');
      if (r.status === 200) return r.body;
    } catch (_) {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`server did not boot:\n${child.log}`);
}

async function stop(child) {
  child.kill('SIGTERM');
  await new Promise((r) => setTimeout(r, 500));
  try {
    child.kill('SIGKILL');
  } catch (_) {}
}

(async () => {
  let server = null;
  try {
    /* First boot creates the schema. */
    server = boot();
    await waitForBoot(server);
    await stop(server);
    server = null;

    /* Seed the state a crash leaves behind: one running, one queued. */
    const Database = require('better-sqlite3');
    const db = new Database(DB_FILE);
    const targetId = db
      .prepare("INSERT INTO targets (apex_domain) VALUES ('reap.nexus.invalid') RETURNING id")
      .get().id;
    db.prepare("INSERT INTO scans (id, target_id, status, stage) VALUES ('scan_orphan_running', ?, 'running', 'nuclei')").run(targetId);
    db.prepare("INSERT INTO scans (id, target_id, status, stage) VALUES ('scan_orphan_queued', ?, 'queued', 'init')").run(targetId);
    db.close();

    /* Second boot must close both before serving. */
    server = boot();
    await waitForBoot(server);

    check('boot log reports the reaped scans', /\[scans\] closed 2 interrupted scan\(s\)/.test(server.log), server.log.split('\n').find((l) => l.includes('[scans]')) || 'no line');

    const list = await req('/api/scans');
    const rows = list.body?.scans || [];
    const running = rows.find((r) => r.id === 'scan_orphan_running');
    const queued = rows.find((r) => r.id === 'scan_orphan_queued');

    check('orphaned running scan is closed', running?.status === 'failed', running?.status);
    check('orphaned queued scan is closed', queued?.status === 'failed', queued?.status);
    check('reap records who closed it', running?.killed_by === 'restart' && queued?.killed_by === 'restart', `${running?.killed_by}/${queued?.killed_by}`);
    check('reap stamps finished_at', Boolean(running?.finished_at) && Boolean(queued?.finished_at));
    check('no scan is left running', rows.every((r) => r.status !== 'running' && r.status !== 'queued'), rows.map((r) => r.status).join(','));
    check('active list is empty', Array.isArray(list.body?.active) && list.body.active.length === 0, JSON.stringify(list.body?.active));
  } catch (err) {
    failures.push(`harness: ${err.message}`);
    console.log(`  FAIL  harness: ${err.message}`);
  } finally {
    if (server) await stop(server);
    fs.rmSync(TMP, { recursive: true, force: true });
    console.log(`\n  ${passed} passed, ${failures.length} failed`);
    if (failures.length) process.exit(1);
  }
})();
