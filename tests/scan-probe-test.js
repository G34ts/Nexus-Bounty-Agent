'use strict';

/**
 * NEXUS-BOUNTY :: scan active-probe stage test
 * ---------------------------------------------------------------------------
 * This is the test the BSOD took: `options.activeProbe` was wired into the
 * scan but nothing exercised the stage. It asserts the integration boundary,
 * not the payloads (tests/inject-test.js and tests/family-scripts-test.js own
 * those):
 *
 *   - a scan endpoint artifact is turned into a bounded family run;
 *   - each family hit is persisted as a finding with `templateId: family:<id>`
 *     and the scan id attached;
 *   - a WAF block yields `blocked` scripts and zero findings, and the stage
 *     still resolves (it must not fail the scan);
 *   - a missing/empty artifact is a skip, not a throw.
 *
 * Run: node tests/scan-probe-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const PORT = Number(process.env.SCAN_PROBE_LAB_PORT || 8165);
const WAF_PORT = PORT + 1;
const LAB = path.join(__dirname, 'lab-server.js');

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

function startLab() {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [LAB, String(PORT)], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`lab did not start: ${output.slice(0, 400)}`));
    }, 8000);
    child.stdout.on('data', (chunk) => {
      output += chunk.toString();
      if (output.includes('lab listening')) {
        clearTimeout(timer);
        resolve(child);
      }
    });
    child.stderr.on('data', (chunk) => { output += chunk.toString(); });
  });
}

function startWaf() {
  const server = http.createServer((req, res) => {
    const q = new URL(req.url, 'http://x').searchParams.get('q');
    if (q === 'test') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end('<html><body><h1>hello</h1><p>baseline</p></body></html>');
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<html><body>This page can\'t be displayed. Contact support for additional information. The incident ID is: 123456.</body></html>');
  });
  return new Promise((resolve) => server.listen(WAF_PORT, '127.0.0.1', () => resolve(server)));
}

(async () => {
  console.log('\nNEXUS scan active-probe stage test\n');

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-scan-probe-'));
  process.env.NEXUS_DB_PATH = path.join(tmp, 'probe.db');
  process.env.NEXUS_LOG_DIR = path.join(tmp, 'logs');
  fs.mkdirSync(process.env.NEXUS_LOG_DIR, { recursive: true });

  const store = require('../database/db');
  const { runProbeStage, parseEndpointArtifact } = require('../lib/probe-stage');
  const { runProbe } = require('../lib/inject');
  const lab = await startLab();
  const waf = await startWaf();

  try {
    const target = store.createTarget({ apexDomain: 'lab.test' });
    const scanId = `scan_probe_${Date.now().toString(36)}`;
    store.createScan(scanId, target.id);
    const scan = { id: scanId, killed: false, timedOut: false };
    const events = [];
    const deps = {
      logDir: process.env.NEXUS_LOG_DIR,
      store,
      broadcast: (_channel, frame) => events.push(frame),
      runProbe,
      familiesForTags: () => ['xss'],
      allFamilies: ['xss'],
      meta: { xss: { title: 'Reflected XSS' } },
      budget: 40,
    };

    /* ---- 1. artifact parsing is bounded and deduped -------------------- */
    const parsed = parseEndpointArtifact([
      `http://127.0.0.1:${PORT}/xss?q=1`,
      `http://127.0.0.1:${PORT}/xss?q=2`,
      'not a url',
      'ftp://example.test/file',
      `http://127.0.0.1:${PORT}/xss?q=1`,
    ].join('\n'));
    assert('endpoint artifact rejects junk and dedupes', parsed.length === 1, `${parsed.length} target(s)`);

    /* ---- 2. a proven family is persisted ------------------------------- */
    fs.writeFileSync(
      path.join(deps.logDir, `${scanId}.endpoints.txt`),
      `http://127.0.0.1:${PORT}/xss?q=1\n`,
      'utf8',
    );
    const good = await runProbeStage({ scan, target, options: { headers: [] }, ...deps });
    assert('stage completes on a live endpoint artifact', good.ok === true, good.reason || 'ok');
    assert('at least one family proved', good.findings >= 1, `${good.findings} finding(s), ${good.requests} request(s)`);
    const xss = (good.scripts || []).find((row) => row.id === 'xss');
    assert('xss script row is proven', xss && xss.status === 'proven', xss ? xss.status : 'missing');

    const rows = store.listFindings(100).filter((row) => row.scan_id === scanId);
    assert('findings are persisted with the scan id', rows.length >= 1, `${rows.length} row(s)`);
    assert('every persisted row is namespaced family:<id>', rows.every((row) => /^family:[a-z0-9_]+$/.test(String(row.template_id || ''))), rows.map((row) => row.template_id).join(','));
    assert('the xss finding is attributed to family:xss', rows.some((row) => row.template_id === 'family:xss'));

    /* ---- 3. a blocked family is not a failure ------------------------- */
    const blockedScanId = `scan_probe_waf_${Date.now().toString(36)}`;
    store.createScan(blockedScanId, target.id);
    const blockedScan = { id: blockedScanId, killed: false, timedOut: false };
    fs.writeFileSync(
      path.join(deps.logDir, `${blockedScanId}.endpoints.txt`),
      `http://127.0.0.1:${WAF_PORT}/xss?q=test\n`,
      'utf8',
    );
    const blocked = await runProbeStage({ scan: blockedScan, target, options: { headers: [] }, ...deps });
    assert('stage resolves when the edge blocks the family', blocked.ok === true, blocked.reason || 'ok');
    assert('blocked family reports zero findings', blocked.findings === 0, `${blocked.findings} finding(s)`);
    const blockedRow = (blocked.scripts || []).find((row) => row.id === 'xss');
    assert('blocked family status is blocked (not a negative)', blockedRow && blockedRow.status === 'blocked', blockedRow ? blockedRow.status : 'missing');
    const blockedRows = store.listFindings(100).filter((row) => row.scan_id === blockedScanId);
    assert('blocked family persists nothing', blockedRows.length === 0, `${blockedRows.length} row(s)`);

    /* ---- 4. no artifact is a skip, not a throw ------------------------ */
    const emptyScan = { id: 'scan_probe_empty', killed: false, timedOut: false };
    const empty = await runProbeStage({ scan: emptyScan, target, options: { headers: [] }, ...deps });
    assert('missing endpoint artifact returns a skip', empty.ok === false && empty.reason === 'no-endpoints', empty.reason);
  } finally {
    lab.kill();
    waf.close();
    store.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  console.log(`\n  ${results.filter((r) => r === 'PASS').length} passed, ${failures} failed\n`);
  process.exitCode = failures ? 1 : 0;
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});