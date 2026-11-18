'use strict';

/**
 * DATA-02 regression: the server must boot with node:sqlite when the native
 * `better-sqlite3` addon is unavailable. `database/db.js` always had a fallback;
 * `lib/rag.js` used to require the native module at load time and crashed the
 * process before the fallback could be used.
 *
 * Run: node tests/data-fallback-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-fallback-'));
const DB = path.join(TMP, 'fallback.db');
const LOGS = path.join(TMP, 'logs');
fs.mkdirSync(LOGS, { recursive: true });
const PORT = 4300 + Math.floor(Math.random() * 80);

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

function req(pathname) {
  return new Promise((resolve) => {
    const r = http.request({ host: '127.0.0.1', port: PORT, path: pathname, method: 'GET', timeout: 10_000 }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => {
        try { resolve({ status: res.statusCode, body: JSON.parse(data || '{}') }); }
        catch (_) { resolve({ status: res.statusCode, body: { raw: data } }); }
      });
    });
    r.on('error', () => resolve({ status: 0, body: {} }));
    r.on('timeout', () => { r.destroy(); resolve({ status: 0, body: {} }); });
    r.end();
  });
}

(async () => {
  const server = spawn(process.execPath, [
    '--require', path.join(__dirname, 'block-better-sqlite3.js'),
    path.join(ROOT, 'server.js'),
  ], {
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
    let health = null;
    for (let i = 0; i < 60; i += 1) {
      health = await req('/api/health');
      if (health.status === 200) break;
      await new Promise((r) => setTimeout(r, 300));
    }
    check('server boots with the native addon blocked', health && health.status === 200,
      health && health.status ? '' : stderr.slice(0, 240));
    check('the fallback driver is reported', health && health.body.database && health.body.database.driver === 'node:sqlite',
      health && health.body.database ? health.body.database.driver : 'no database block');
    const scans = await req('/api/scans');
    check('a DB-backed route works on the fallback', scans.status === 200 && scans.body.ok !== false,
      `HTTP ${scans.status}`);
  } finally {
    server.kill();
    await new Promise((resolve) => server.once('exit', resolve));
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exit(1);
});