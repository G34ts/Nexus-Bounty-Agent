'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX bidirectional integration + security gate test
 * ---------------------------------------------------------------------------
 * Pins:
 *   1. Mutating /api/scope* routes enforce NEXUS_API_TOKEN (401 without token).
 *   2. GET /api/artex/test cleans up its temporary session (0 leaked sessions).
 *   3. POST /mcp rejects malformed JSON with HTTP 400 + JSON-RPC -32700,
 *      enforces per-token rate limit, and supports DELETE /mcp teardown.
 *   4. lib/artex-client.js URL validation, secret redaction, handoff bundle
 *      generation (JSON + Markdown), and finding reconciliation conflict flags.
 *   5. Live Nexus -> fake ARTEX flow: GET /api/scans/:id/artex-bundle,
 *      POST /api/artex/handoff (task create + asset push), GET /api/artex/tasks,
 *      and GET /api/artex/tasks/:id/reconcile (flags ARTEX-open vs Nexus-refuted).
 *
 * Run: node tests/artex-integration-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-artex-int-'));
const DB = path.join(TMP, 'artex.db');
const LOGS = path.join(TMP, 'logs');
const LINKS = path.join(TMP, 'artex-links.json');
const SCOPE_TARGETS = path.join(TMP, 'scope-targets.json');
const PROGRAMS_DIR = path.join(TMP, 'programs');
fs.mkdirSync(LOGS, { recursive: true });
fs.mkdirSync(PROGRAMS_DIR, { recursive: true });

process.env.NEXUS_DB_PATH = DB;
process.env.NEXUS_LOG_DIR = LOGS;
process.env.NEXUS_ARTEX_LINKS = LINKS;
process.env.NEXUS_SCOPE_TARGETS = SCOPE_TARGETS;
process.env.NEXUS_PROGRAMS_DIR = PROGRAMS_DIR;

const store = require('../database/db');
const artexClient = require('../lib/artex-client');
const mcpBridge = require('../lib/mcp-bridge');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

function reqJson(port, method, pathname, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = typeof body === 'string' ? body : (body === undefined ? null : JSON.stringify(body));
    const hdrs = { ...headers };
    if (payload !== null) {
      if (!hdrs['content-type']) hdrs['content-type'] = 'application/json';
      hdrs['content-length'] = Buffer.byteLength(payload);
    }
    const req = http.request({ host: '127.0.0.1', port, path: pathname, method, headers: hdrs }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(text); } catch (_) { json = null; }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (payload !== null) req.write(payload);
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
        if (n > 50) return reject(new Error('nexus server did not become healthy'));
        setTimeout(tick, 150);
      }).catch(() => {
        if (n > 50) return reject(new Error('nexus server did not become healthy'));
        setTimeout(tick, 150);
      });
    };
    tick();
  });
}

(async () => {
  /* ---------------------------------------------------------- unit layer */
  check('URL validation rejects empty string', artexClient.validateBaseUrl('').ok === false);
  check('URL validation rejects non-http scheme', artexClient.validateBaseUrl('file:///etc/passwd').ok === false);
  check('URL validation rejects embedded credentials', artexClient.validateBaseUrl('http://user:pass@127.0.0.1:8787').ok === false);
  check('URL validation normalizes trailing slash', artexClient.validateBaseUrl('http://127.0.0.1:8787/').url === 'http://127.0.0.1:8787');

  const unitReconcile = artexClient.reconcileFindings(
    [{
      id: 10,
      title: 'SQLi on orders',
      template_id: 'family:sqli',
      endpoint: 'https://shop.example/api/orders?id=1',
      technical_assessment: 'refuted',
      reporting_disposition: 'excluded',
      triage: null,
    }],
    [
      { id: 'ax-1', title: 'SQLi in orders endpoint', endpoint: 'https://shop.example/api/orders?id=99', status: 'open', severity: 'High' },
      { id: 'ax-2', title: 'Business logic coupon bypass', endpoint: 'https://shop.example/api/checkout', status: 'open', severity: 'High' },
    ],
  );
  check('reconcile flags ARTEX-open vs Nexus-refuted as conflict',
    unitReconcile.counts.conflicts === 1 && unitReconcile.rows[0].conflict === true,
    JSON.stringify(unitReconcile.counts));
  check('reconcile tracks ARTEX-only findings separately',
    unitReconcile.counts.artexOnly === 1 && unitReconcile.rows[1].relation === 'artex-only');

  /* Two Nexus rows on one identity key is the normal cross-scan case (a row per
     fingerprint per scan), and the verdict must not depend on which came first.
     hits[0] made it order-dependent: the same data reported conflicts 0 with a
     confirmed row first and 1 with a refuted row first, so ARTEX could re-file a
     finding Nexus had already refuted and the screen said "aligned". */
  const twoOnOneKey = [
    { id: 1, title: 'SQLi', template_id: 'family:sqli', endpoint: 'https://s.example/api/orders?id=1', technical_assessment: 'confirmed', reporting_disposition: 'eligible' },
    { id: 2, title: 'SQLi', template_id: 'family:sqli', endpoint: 'https://s.example/api/orders?id=2', technical_assessment: 'refuted', reporting_disposition: 'excluded' },
  ];
  const artexOpen = [{ id: 'ax-9', title: 'SQL injection in orders', endpoint: 'https://s.example/api/orders?id=9', status: 'open' }];
  const forward = artexClient.reconcileFindings(twoOnOneKey, artexOpen);
  const reversed = artexClient.reconcileFindings([...twoOnOneKey].reverse(), artexOpen);
  check('a refuted row behind a confirmed one on the same key still conflicts',
    forward.counts.conflicts === 1 && forward.rows[0].conflict === true,
    JSON.stringify(forward.counts));
  check('and the verdict does not depend on input order',
    reversed.counts.conflicts === forward.counts.conflicts,
    `${forward.counts.conflicts} forward vs ${reversed.counts.conflicts} reversed`);
  check('the conflict note names the refused row, not the reportable one',
    /#2 \(refuted\)/.test(forward.rows[0].note) && /nexus_reconstruct\(2\)/.test(forward.rows[0].note),
    forward.rows[0].note);
  check('every Nexus row on the key is listed for the reviewer',
    Array.isArray(forward.rows[0].nexusIds) && forward.rows[0].nexusIds.length === 2,
    JSON.stringify(forward.rows[0].nexusIds));

  /* Rate limit unit test in mcp-bridge */
  const limited = mcpBridge.create({
    token: 'rl-tok',
    rateLimitPerMin: 2,
    tools: [{ name: 'pinger', handler: async () => ({ ok: true }) }],
  });
  const r1 = await limited.handle({ authorization: 'Bearer rl-tok', body: { jsonrpc: '2.0', id: 1, method: 'initialize' } });
  const r2 = await limited.handle({ authorization: 'Bearer rl-tok', sessionId: r1.sessionId, body: { jsonrpc: '2.0', id: 2, method: 'ping' } });
  const r3 = await limited.handle({ authorization: 'Bearer rl-tok', sessionId: r1.sessionId, body: { jsonrpc: '2.0', id: 3, method: 'ping' } });
  check('MCP bridge enforces per-token rate limit (429)', r1.status === 200 && r2.status === 200 && r3.status === 429);

  /* --------------------------------------------------- fake ARTEX server */
  const ARTEX_TOKEN = 'fake-artex-jwt-secret-999';
  const API_TOKEN = 'nexus-api-secret-777';
  const BRIDGE_TOKEN = 'nexus-bridge-secret-555';
  const createdTasks = [];
  const pushedAssets = [];
  const pushedScopes = [];
  const pushedConstraints = [];

  const fakeArtex = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      const url = new URL(req.url, 'http://127.0.0.1');
      if (url.pathname === '/api/health') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true }));
      }
      if (url.pathname === '/api/ready') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ready: true }));
      }
      if (req.headers.authorization !== `Bearer ${ARTEX_TOKEN}`) {
        res.writeHead(401, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ error: 'unauthorized' }));
      }
      let body = null;
      try { body = raw ? JSON.parse(raw) : null; } catch (_) { body = null; }
      if (req.method === 'POST' && url.pathname === '/api/tasks') {
        const task = { id: 42, status: 'queued', ...(body || {}) };
        createdTasks.push(task);
        res.writeHead(201, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ task }));
      }
      if (req.method === 'GET' && url.pathname === '/api/tasks') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ tasks: createdTasks }));
      }
      if (req.method === 'POST' && url.pathname === '/api/tasks/42/assets') {
        pushedAssets.push(...((body && body.assets) || []));
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, added: pushedAssets.length }));
      }
      if (req.method === 'POST' && url.pathname === '/api/tasks/42/scope') {
        pushedScopes.push(body);
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ id: pushedScopes.length, ...(body || {}) }));
      }
      if (req.method === 'POST' && url.pathname === '/api/tasks/42/constraints') {
        pushedConstraints.push(body);
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ id: String(pushedConstraints.length), ...(body || {}) }));
      }
      if (req.method === 'GET' && url.pathname === '/api/tasks/42/coverage') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ assets: 4, untested: 1 }));
      }
      if (req.method === 'GET' && url.pathname === '/api/exploration/findings') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          findings: [
            { id: 'ax-101', title: 'SQL injection on orders', endpoint: 'https://artex-int.example/api/orders?id=1', status: 'open', severity: 'High' },
            { id: 'ax-102', title: 'Coupon race condition', endpoint: 'https://artex-int.example/api/coupon', status: 'open', severity: 'High' },
          ],
        }));
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: 'not found' }));
    });
  });

  await new Promise((resolve) => fakeArtex.listen(0, '127.0.0.1', resolve));
  const artexPort = fakeArtex.address().port;

  /* Seed Nexus DB + surface/endpoint artifacts */
  const target = store.createTarget({ apexDomain: 'artex-int.example', wildcardScope: false, blacklistCidrs: [] });
  const scanId = 'scan_artex_flow_1';
  store.createScan(scanId, target.id, { scriptStage: true });
  store.addAsset({ targetId: target.id, kind: 'live', value: 'https://artex-int.example', scanId });
  fs.writeFileSync(path.join(LOGS, `${scanId}.endpoints.txt`), 'https://artex-int.example/api/orders?id=1\nhttps://artex-int.example/api/coupon\n');
  fs.writeFileSync(path.join(LOGS, `${scanId}.surface.json`), JSON.stringify({
    scanId,
    counts: { total: 1, bodyJson: 1 },
    points: [{ url: 'https://artex-int.example/api/coupon', method: 'POST', in: 'body-json', param: 'code', contentType: 'application/json' }],
  }));
  const refuted = store.addFinding({
    targetId: target.id,
    scanId,
    severity: 'High',
    title: 'SQL injection on orders',
    endpoint: 'https://artex-int.example/api/orders?id=1',
    templateId: 'family:sqli',
    rawProof: '{"marker":"int"}',
  });
  store.setReview(refuted.id, {
    technical_assessment: 'refuted',
    reporting_disposition: 'excluded',
    reason: 'benign control matched test',
    reason_code: 'status-only',
  });

  const nexusPort = 4820 + Math.floor(Math.random() * 100);
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(nexusPort),
      NEXUS_DB_PATH: DB,
      NEXUS_LOG_DIR: LOGS,
      NEXUS_ARTEX_LINKS: LINKS,
      NEXUS_SCOPE_TARGETS: SCOPE_TARGETS,
      NEXUS_PROGRAMS_DIR: PROGRAMS_DIR,
      NEXUS_API_TOKEN: API_TOKEN,
      ARTEX_BRIDGE_TOKEN: BRIDGE_TOKEN,
      ARTEX_URL: `http://127.0.0.1:${artexPort}`,
      ARTEX_TOKEN,
      ARTEX_LLM_PROFILE_IDS: '34,37',
      ARTEX_LLM_ROTATE: '1',
      NEXUS_ALLOW_MOCK_TOOLS: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    await waitHealth(nexusPort);

    /* 1. Critical security fix: /api/scope* mutations MUST require NEXUS_API_TOKEN */
    const unauthScope = await reqJson(nexusPort, 'DELETE', '/api/scope');
    check('DELETE /api/scope rejects missing X-Nexus-Token with 401', unauthScope.status === 401, `HTTP ${unauthScope.status}`);
    const unauthEnforce = await reqJson(nexusPort, 'POST', '/api/scope/enforce', { enforced: false });
    check('POST /api/scope/enforce rejects missing X-Nexus-Token with 401', unauthEnforce.status === 401, `HTTP ${unauthEnforce.status}`);

    /* 2. /api/artex/test must NOT leak sessions */
    const beforeTest = await reqJson(nexusPort, 'GET', '/api/artex/status');
    const selfTest = await reqJson(nexusPort, 'GET', '/api/artex/test');
    const afterTest = await reqJson(nexusPort, 'GET', '/api/artex/status');
    check('self-test cleans up its temporary session (0 leaked)',
      selfTest.status === 200 && beforeTest.json.sessions === 0 && afterTest.json.sessions === 0,
      `before=${beforeTest.json.sessions} after=${afterTest.json.sessions}`);
    check('status reports upstream rest-ready and never leaks ARTEX_TOKEN',
      afterTest.json.upstream.mode === 'rest-ready' && !afterTest.text.includes(ARTEX_TOKEN) && !afterTest.text.includes(BRIDGE_TOKEN));

    /* 3. Malformed JSON on /mcp returns 400 + JSON-RPC -32700, DELETE /mcp closes session */
    const badJson = await reqJson(nexusPort, 'POST', '/mcp', '{not-json', { authorization: `Bearer ${BRIDGE_TOKEN}` });
    check('malformed JSON on /mcp returns HTTP 400 and JSON-RPC -32700',
      badJson.status === 400 && badJson.json && badJson.json.error && badJson.json.error.code === -32700);
    const init = await reqJson(nexusPort, 'POST', '/mcp', { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } }, { authorization: `Bearer ${BRIDGE_TOKEN}` });
    const sid = init.headers['mcp-session-id'];
    const closed = await reqJson(nexusPort, 'DELETE', '/mcp', undefined, { authorization: `Bearer ${BRIDGE_TOKEN}`, 'mcp-session-id': sid });
    check('DELETE /mcp tears down session cleanly (204)', closed.status === 204);

    /* 4. Handoff bundle (JSON + Markdown) */
    const bundleJson = await reqJson(nexusPort, 'GET', `/api/scans/${scanId}/artex-bundle?focus=business-logic`);
    check('artex-bundle JSON includes surface points and Opus 5.5 goal',
      bundleJson.status === 200 && bundleJson.json.bundle.surface.points.length === 1 && /nexus_scan_surface/.test(bundleJson.json.bundle.goal));
    const bundleMd = await reqJson(nexusPort, 'GET', `/api/scans/${scanId}/artex-bundle?format=markdown`);
    check('artex-bundle markdown renders cleanly without leaking tokens',
      bundleMd.status === 200 && /Opus 5\.5 Task Goal/.test(bundleMd.text) && !bundleMd.text.includes(ARTEX_TOKEN));

    /* 5. POST /api/artex/handoff (requires X-Nexus-Token, creates task + pushes assets) */
    const unauthHandoff = await reqJson(nexusPort, 'POST', '/api/artex/handoff', { scanId });
    check('POST /api/artex/handoff requires X-Nexus-Token', unauthHandoff.status === 401);
    const handoff = await reqJson(nexusPort, 'POST', '/api/artex/handoff', { scanId, focus: 'gaps' }, { 'x-nexus-token': API_TOKEN });
    check('POST /api/artex/handoff creates ARTEX task with multi-LLM rotation and pushes assets',
      handoff.status === 201
        && String(handoff.json.link.taskId) === '42'
        && handoff.json.assetsPushed >= 2
        && Array.isArray(handoff.json.task.llm_profile_ids)
        && handoff.json.task.llm_profile_ids.join(',') === '34,37'
        && handoff.json.task.llm_rotate === true,
      JSON.stringify(handoff.json));

    /* 6. GET /api/artex/tasks and GET /api/artex/tasks/42/reconcile */
    const tasks = await reqJson(nexusPort, 'GET', '/api/artex/tasks');
    check('GET /api/artex/tasks lists created task and persisted link',
      tasks.status === 200 && tasks.json.tasks.length === 1 && tasks.json.links.length === 1);

    const reconcile = await reqJson(nexusPort, 'GET', '/api/artex/tasks/42/reconcile');
    check('GET /api/artex/tasks/42/reconcile flags conflict on Nexus-refuted finding',
      reconcile.status === 200 && reconcile.json.counts.conflicts === 1 && reconcile.json.counts.artexOnly === 1,
      JSON.stringify(reconcile.json.counts));
  } finally {
    try { child.kill(); } catch (_) {}
    await new Promise((r) => fakeArtex.close(() => r()));
    store.close();
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exit(1);
});
