'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.3 New-Deploy JS & Route Diff Watcher tests
 * ---------------------------------------------------------------------------
 * Verifies:
 *   1. lib/surface-diff.js computes added/removed hosts, endpoints & points,
 *      ignoring volatile query-param values so cache-busters don't cause noise.
 *   2. Empty delta & no-baseline cases return honest summaries.
 *   3. GET /api/scans/:id/surface-diff compares against the previous scan for
 *      the same target automatically.
 *   4. GET /api/scans/:id/artex-bundle?focus=new-deploy narrows the handoff
 *      surface & goal strictly to newly deployed endpoints and params.
 *
 * Run: node tests/surface-diff-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-surface-diff-'));
const DB = path.join(TMP, 'diff.db');
const LOGS = path.join(TMP, 'logs');
const SCOPE_FILE = path.join(TMP, 'scope-targets.json');
fs.mkdirSync(LOGS, { recursive: true });

process.env.NEXUS_DB_PATH = DB;
process.env.NEXUS_LOG_DIR = LOGS;
process.env.NEXUS_SCOPE_TARGETS = SCOPE_FILE;

const store = require('../database/db');
const surfaceDiff = require('../lib/surface-diff');
const artexClient = require('../lib/artex-client');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

function reqJson(port, method, pathname, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: pathname, method, headers }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(text); } catch (_) { json = null; }
        resolve({ status: res.statusCode, text, json });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

function waitHealth(port) {
  return new Promise((resolve, reject) => {
    let n = 0;
    const tick = () => {
      n += 1;
      reqJson(port, 'GET', '/api/health').then((r) => {
        if (r.status === 200) return resolve();
        if (n > 60) return reject(new Error('nexus server did not become healthy'));
        setTimeout(tick, 150);
      }).catch(() => {
        if (n > 60) return reject(new Error('nexus server did not become healthy'));
        setTimeout(tick, 150);
      });
    };
    tick();
  });
}

(async () => {
  /* -------------------------------------------- 1. Pure diff unit tests */
  const prev = {
    scanId: 'scan_old',
    liveHosts: ['app.delta.test'],
    endpoints: [
      'https://app.delta.test/api/v1/users?page=1',
      'https://app.delta.test/legacy/removed',
    ],
    points: [
      { url: 'https://app.delta.test/api/v1/users', method: 'GET', in: 'query', param: 'page' },
    ],
  };
  const curr = {
    scanId: 'scan_new',
    liveHosts: ['app.delta.test', 'beta.delta.test'],
    endpoints: [
      'https://app.delta.test/api/v1/users?page=99', // same route & param name, different value -> unchanged!
      'https://beta.delta.test/api/v2/export',
    ],
    points: [
      { url: 'https://app.delta.test/api/v1/users', method: 'GET', in: 'query', param: 'page' },
      { url: 'https://beta.delta.test/api/v2/export', method: 'POST', in: 'bodyJson', param: 'tenantId' },
    ],
  };

  const d = surfaceDiff.diffSurfaces(curr, prev);
  check('ignores query-value churn and detects only newly deployed endpoints, hosts & params',
    d.hasBaseline === true
    && d.hasChanges === true
    && d.addedHosts.length === 1 && d.addedHosts[0] === 'beta.delta.test'
    && d.addedEndpoints.length === 1 && d.addedEndpoints[0] === 'https://beta.delta.test/api/v2/export'
    && d.removedEndpoints.length === 1 && d.removedEndpoints[0] === 'https://app.delta.test/legacy/removed'
    && d.addedPoints.length === 1 && d.addedPoints[0].param === 'tenantId',
    d.summary,
  );

  const emptyDiff = surfaceDiff.diffSurfaces(prev, prev);
  check('empty delta reports hasChanges=false cleanly',
    emptyDiff.hasBaseline === true && emptyDiff.hasChanges === false && emptyDiff.counts.addedEndpoints === 0,
  );

  const noBase = surfaceDiff.diffSurfaces(curr, null);
  check('no-baseline diff reports hasBaseline=false gracefully',
    noBase.hasBaseline === false && noBase.counts.addedEndpoints === 2,
  );

  const unitBundle = artexClient.buildHandoffBundle({
    scan: { id: 'scan_new', target: 'delta.test', status: 'completed' },
    target: { apex_domain: 'delta.test' },
    surface: curr,
    surfaceDelta: d,
    focus: 'new-deploy',
  });
  check('buildHandoffBundle focus=new-deploy narrows surface to ONLY added endpoints & mentions delta in goal',
    unitBundle.focus === 'new-deploy'
    && unitBundle.surface.endpoints.length === 1
    && unitBundle.surface.endpoints[0] === 'https://beta.delta.test/api/v2/export'
    && unitBundle.goal.includes('newly deployed')
    && unitBundle.surfaceDelta?.previousScanId === 'scan_old',
  );

  /* -------------------------------------------- 2. Live HTTP tests */
  const target = store.createTarget({ apexDomain: 'delta.test' });
  store.createScan('scan_delta_1', target.id);
  store.finishScan('scan_delta_1', 'completed', 'done');
  await new Promise((r) => setTimeout(r, 25));
  store.createScan('scan_delta_2', target.id);
  store.finishScan('scan_delta_2', 'completed', 'done');

  fs.writeFileSync(path.join(LOGS, 'scan_delta_1.endpoints.txt'), [
    'https://app.delta.test/api/v1/profile',
    'https://app.delta.test/api/v1/old',
  ].join('\n'), 'utf8');
  fs.writeFileSync(path.join(LOGS, 'scan_delta_1.surface.json'), JSON.stringify({
    points: [{ url: 'https://app.delta.test/api/v1/profile', method: 'GET', in: 'query', param: 'id' }],
  }), 'utf8');

  fs.writeFileSync(path.join(LOGS, 'scan_delta_2.endpoints.txt'), [
    'https://app.delta.test/api/v1/profile',
    'https://app.delta.test/api/v2/invoices',
  ].join('\n'), 'utf8');
  fs.writeFileSync(path.join(LOGS, 'scan_delta_2.surface.json'), JSON.stringify({
    points: [
      { url: 'https://app.delta.test/api/v1/profile', method: 'GET', in: 'query', param: 'id' },
      { url: 'https://app.delta.test/api/v2/invoices', method: 'POST', in: 'bodyJson', param: 'invoiceId' },
    ],
  }), 'utf8');

  const port = 40100 + Math.floor(Math.random() * 400);
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      NEXUS_DB_PATH: DB,
      NEXUS_LOG_DIR: LOGS,
      NEXUS_SCOPE_TARGETS: SCOPE_FILE,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    await waitHealth(port);
    const diffRes = await reqJson(port, 'GET', '/api/scans/scan_delta_2/surface-diff');
    check('GET /api/scans/:id/surface-diff auto-selects previous scan and returns exact delta',
      diffRes.status === 200
      && diffRes.json?.ok === true
      && diffRes.json?.previousScanId === 'scan_delta_1'
      && diffRes.json?.addedEndpoints?.length === 1
      && diffRes.json.addedEndpoints[0] === 'https://app.delta.test/api/v2/invoices'
      && diffRes.json?.addedPoints?.length === 1
      && diffRes.json.addedPoints[0].param === 'invoiceId',
      diffRes.json?.summary || '',
    );

    const bundleRes = await reqJson(port, 'GET', '/api/scans/scan_delta_2/artex-bundle?focus=new-deploy');
    check('GET /api/scans/:id/artex-bundle?focus=new-deploy contains ONLY the newly deployed route',
      bundleRes.status === 200
      && bundleRes.json?.bundle?.focus === 'new-deploy'
      && bundleRes.json?.bundle?.surface?.endpoints?.length === 1
      && bundleRes.json.bundle.surface.endpoints[0] === 'https://app.delta.test/api/v2/invoices',
    );
  } finally {
    try { child.kill(); } catch (_) {}
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
  }

  console.log(`\nNew-deploy surface diff watcher: ${passed} passed, ${failures.length} failed.`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
