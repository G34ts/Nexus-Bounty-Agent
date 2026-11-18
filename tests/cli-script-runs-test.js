'use strict';

/**
 * CLI-01 regression: a CLI template run must leave a `script_runs` history row,
 * the same as the HTTP API path. Before the fix the CLI printed its finding and
 * vanished; two invocations could not be compared.
 *
 * Run: node tests/cli-script-runs-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn, execFile } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-cli-'));
const DB = path.join(TMP, 'cli.db');
const LOGS = path.join(TMP, 'logs');
fs.mkdirSync(LOGS, { recursive: true });
const LAB_PORT = 4630 + Math.floor(Math.random() * 40);

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

function waitFor(url, tries = 50) {
  return new Promise((resolve) => {
    const attempt = (left) => {
      const r = http.get(url, (res) => { res.resume(); resolve(true); });
      r.on('error', () => (left <= 1 ? resolve(false) : setTimeout(() => attempt(left - 1), 150)));
    };
    attempt(tries);
  });
}

function runCli(args) {
  return new Promise((resolve) => {
    execFile(process.execPath, [path.join(ROOT, 'scripts', 'run-script.js'), ...args], {
      cwd: ROOT,
      env: {
        ...process.env,
        NEXUS_DB_PATH: DB,
        NEXUS_LOG_DIR: LOGS,
        NEXUS_PRIVATE_ALLOWLIST: '127.0.0.1/32',
        NEXUS_OUT_OF_SCOPE: 'example.com,example.net,example.org',
      },
      timeout: 120_000,
    }, (err, stdout, stderr) => {
      resolve({ code: err ? (err.code || 1) : 0, stdout: String(stdout || ''), stderr: String(stderr || '') });
    });
  });
}

(async () => {
  const lab = spawn(process.execPath, [path.join(__dirname, 'lab-server.js'), String(LAB_PORT)], {
    cwd: ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  lab.stderr.on('data', () => {});
  lab.stdout.on('data', () => {});

  try {
    const up = await waitFor(`http://127.0.0.1:${LAB_PORT}/`);
    check('the lab fixture is up', up, String(LAB_PORT));

    const run = await runCli(['family-xss', '--target', `http://127.0.0.1:${LAB_PORT}/xss?q=1`, '--confirm']);
    check('the CLI run completes', run.code === 0, `code=${run.code} ${run.stderr.slice(0, 120)}`);

    const Database = require('better-sqlite3');
    const db = new Database(DB, { readonly: true });
    const rows = db.prepare("SELECT script_id, status, requests FROM script_runs WHERE script_id = 'family-xss'").all();
    db.close();
    check('the CLI wrote a script_runs row', rows.length === 1, `${rows.length} row(s)`);
    check('the row is completed with a request count',
      rows[0] && rows[0].status === 'completed' && Number(rows[0].requests) >= 0,
      JSON.stringify(rows[0] || {}));
  } finally {
    lab.kill();
    await new Promise((resolve) => lab.once('exit', resolve));
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exit(1);
});