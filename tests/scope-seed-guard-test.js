'use strict';

/**
 * NEXUS-BOUNTY :: imported-scope seed guard (SCOPE-12 regression)
 * ---------------------------------------------------------------------------
 * A program CSV with an exact DOMAIN asset authorises that host, not its
 * subdomains. This was bypassable by putting a subdomain in `seedUrls`: the
 * route checked only the apex grammar, and the URL gate ran after httpx had
 * already probed the host.
 *
 * The test loads an enforced DOMAIN-only list, starts a scan whose seed is a
 * sibling subdomain, and requires a 400 NOT_IN_IMPORTED_SCOPE before any scan
 * row exists. It never contacts the target (the rejection happens at intake).
 *
 * Run: node tests/scope-seed-guard-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-seedguard-'));
const DB = path.join(TMP, 'seedguard.db');
const LOGS = path.join(TMP, 'logs');
const SCOPE = path.join(TMP, 'scope-targets.json');
fs.mkdirSync(LOGS, { recursive: true });
const PORT = 4220 + Math.floor(Math.random() * 80);

process.env.NEXUS_SCOPE_TARGETS = SCOPE;
process.env.NEXUS_DB_PATH = DB;
process.env.NEXUS_LOG_DIR = LOGS;

const scope = require('../lib/scope-targets');
const imported = scope.importCsv('identifier,asset_type\nallowed.prog.invalid,DOMAIN\n', {
  source: 'fixture.csv',
  enforced: true,
  replace: true,
});
if (!imported.ok) {
  console.error('could not seed imported scope:', imported);
  process.exit(1);
}

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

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
      NEXUS_SCOPE_TARGETS: SCOPE,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  server.stderr.on('data', (c) => { stderr += c.toString(); });
  server.stdout.on('data', () => {});

  try {
    const guard = require('../lib/scripts/guard');
    const badGrammar = await guard.checkTarget('http://x');
    check('the CLI guard rejects a single-label host', badGrammar.ok === false && badGrammar.code === 'INVALID_TARGET',
      JSON.stringify(badGrammar));
    const userinfo = await guard.checkTarget('http://user:pass@allowed.prog.invalid/');
    check('the CLI guard rejects credentials in a URL', userinfo.ok === false && userinfo.code === 'INVALID_TARGET',
      JSON.stringify(userinfo));

    const booted = await waitForBoot();
    check('server boots with an enforced imported scope', booted, booted ? '' : stderr.slice(0, 200));
    if (!booted) throw new Error('boot failed');

    /* Only the rejected request is sent. It must die at intake, so no scan is
       created and nothing is contacted. */
    const bypass = await req('/api/scan/start', {
      method: 'POST',
      body: {
        target: 'allowed.prog.invalid',
        options: {
          seedUrls: ['https://sub.allowed.prog.invalid/secret'],
          skipStages: ['subfinder'],
        },
      },
    });
    check('a sibling-subdomain seed is refused before any scan',
      bypass.status === 400 && bypass.body.error === 'NOT_IN_IMPORTED_SCOPE',
      `HTTP ${bypass.status} ${bypass.body.error || ''}`);

    const scanList = await req('/api/scans');
    const ids = (scanList.body.scans || []).map((row) => row.id);
    check('the refused seed created no scan row', ids.length === 0, `${ids.length} scan(s)`);
  } catch (err) {
    check('seed-guard test ran to completion', false, String(err.message || err).slice(0, 200));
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