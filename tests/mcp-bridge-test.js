'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX MCP bridge
 * ---------------------------------------------------------------------------
 * Two layers are tested:
 *   1. the protocol module in isolation (auth, initialize, sessions, tools)
 *   2. the real /mcp route on a booted server with a seeded DB
 *
 * The route test is the one that matters: it proves the bridge reads the same
 * ledger the console does, including the attempt-vs-review conflict that the
 * whole evidence model exists to surface.
 *
 * Run: node tests/mcp-bridge-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-mcp-'));
const DB = path.join(TMP, 'mcp.db');
const LOGS = path.join(TMP, 'logs');
fs.mkdirSync(LOGS, { recursive: true });
const PORT = 4700 + Math.floor(Math.random() * 120);
const TOKEN = 'mcp-test-token';

process.env.NEXUS_DB_PATH = DB;
process.env.NEXUS_LOG_DIR = LOGS;

const store = require('../database/db');
const bridge = require('../lib/mcp-bridge');

let passed = 0;
const failures = [];
function check(name, condition, detail = '') {
  if (condition) {
    passed += 1;
    console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
  } else {
    failures.push(name);
    console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
  }
}

function post(pathname, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(body);
    const req = http.request({
      host: '127.0.0.1',
      port: PORT,
      path: pathname,
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(payload),
        accept: 'application/json, text/event-stream',
        ...headers,
      },
    }, (res) => {
      let text = '';
      res.on('data', (chunk) => { text += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(text); } catch (_) { json = null; }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

function get(pathname) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port: PORT, path: pathname, method: 'GET',
    }, (res) => {
      let text = '';
      res.on('data', (chunk) => { text += chunk; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(text); } catch (_) { json = null; }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

function waitHealth() {
  return new Promise((resolve, reject) => {
    let attempts = 0;
    const tick = () => {
      attempts += 1;
      get('/api/health').then((res) => {
        if (res.status === 200) return resolve();
        if (attempts > 40) return reject(new Error('server did not become healthy'));
        setTimeout(tick, 150);
      }).catch(() => {
        if (attempts > 40) return reject(new Error('server did not become healthy'));
        setTimeout(tick, 150);
      });
    };
    tick();
  });
}

(async () => {
  /* ---------------------------------------------------------- unit layer */
  const unit = bridge.create({
    token: 'unit-token',
    version: 'test',
    tools: [{
      name: 'echo',
      description: 'echo one value',
      inputSchema: { type: 'object', properties: { value: { type: 'string' } } },
      handler: async ({ value }) => ({ value }),
    }],
  });

  const initUnit = await unit.handle({
    authorization: 'Bearer unit-token',
    body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } },
  });
  check('initialize returns the requested protocol', initUnit.status === 200
    && initUnit.body.result.protocolVersion === '2024-11-05');
  check('initialize returns a session', Boolean(initUnit.sessionId));

  const listUnit = await unit.handle({
    authorization: 'Bearer unit-token',
    sessionId: initUnit.sessionId,
    body: { jsonrpc: '2.0', id: 2, method: 'tools/list' },
  });
  check('tools/list exposes registered tools only', listUnit.body.result.tools.length === 1
    && listUnit.body.result.tools[0].name === 'echo');

  const callUnit = await unit.handle({
    authorization: 'Bearer unit-token',
    sessionId: initUnit.sessionId,
    body: { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'echo', arguments: { value: 'ok' } } },
  });
  check('tools/call returns text content', callUnit.body.result.content[0].text === '{"value":"ok"}');

  const noSession = await unit.handle({
    authorization: 'Bearer unit-token',
    body: { jsonrpc: '2.0', id: 4, method: 'tools/list' },
  });
  check('a tool call without a session is refused', noSession.status === 400);

  /* ---- the session TTL is enforced on the request path -------------------
     prune() ran on initialize/status alone, so a client that stopped calling
     kept a usable session for ever: an abandoned token stayed live and the TTL
     was decorative. Both directions matter here — an idle session must expire,
     and a session that keeps calling must not be reaped underneath a client. */
  let ttlClock = 1_000_000;
  const ttl = bridge.create({
    token: 'ttl-token',
    now: () => ttlClock,
    tools: [{ name: 'echo', handler: async ({ value }) => ({ value }) }],
  });
  const auth = 'Bearer ttl-token';
  const activeSid = (await ttl.handle({ authorization: auth, body: { jsonrpc: '2.0', id: 1, method: 'initialize' } })).sessionId;
  const idleSid = (await ttl.handle({ authorization: auth, body: { jsonrpc: '2.0', id: 2, method: 'initialize' } })).sessionId;

  /* Keep the active session warm for an hour in 10-minute steps. */
  for (let i = 0; i < 6; i += 1) {
    ttlClock += 10 * 60 * 1000;
    await ttl.handle({ authorization: auth, sessionId: activeSid, body: { jsonrpc: '2.0', id: 10 + i, method: 'tools/list' } });
  }
  const live = await ttl.handle({ authorization: auth, sessionId: activeSid, body: { jsonrpc: '2.0', id: 20, method: 'tools/call', params: { name: 'echo', arguments: { value: 'ok' } } } });
  check('an active session is not reaped underneath its client',
    live.status === 200 && !live.body.error, `HTTP ${live.status}`);
  const stale = await ttl.handle({ authorization: auth, sessionId: idleSid, body: { jsonrpc: '2.0', id: 21, method: 'tools/list' } });
  check('an idle session past the TTL is refused, not accepted',
    stale.status === 400 && /expired|initialize/i.test(String(stale.body?.error?.message || '')),
    `HTTP ${stale.status} ${stale.body?.error?.message || ''}`);
  check('and the expired session is reclaimed rather than held',
    ttl.status().sessions === 1, `${ttl.status().sessions} held`);

  /* The two 202 paths have no id and must not fall through to the TTL check
     below them with a body the client is waiting on. */
  const notifyInit = await ttl.handle({
    authorization: auth,
    sessionId: activeSid,
    body: { jsonrpc: '2.0', method: 'notifications/initialized' },
  });
  check('notifications/initialized answers 202 with no body',
    notifyInit.status === 202 && notifyInit.body === null, `HTTP ${notifyInit.status}`);
  const notifyOther = await ttl.handle({
    authorization: auth,
    sessionId: activeSid,
    body: { jsonrpc: '2.0', method: 'notifications/progress', params: { progress: 1 } },
  });
  check('an unknown notification answers 202 rather than an error',
    notifyOther.status === 202 && notifyOther.body === null, `HTTP ${notifyOther.status}`);
  const notifyNoSession = await ttl.handle({
    authorization: auth,
    body: { jsonrpc: '2.0', method: 'notifications/progress' },
  });
  check('a notification without a session is still refused',
    notifyNoSession.status === 400, `HTTP ${notifyNoSession.status}`);


  const badToken = await unit.handle({
    authorization: 'Bearer wrong',
    body: { jsonrpc: '2.0', id: 5, method: 'initialize' },
  });
  check('a wrong bearer is 401', badToken.status === 401);

  const disabled = bridge.create({ token: null });
  const disabledRes = await disabled.handle({
    authorization: 'Bearer anything',
    body: { jsonrpc: '2.0', id: 6, method: 'initialize' },
  });
  check('no token means 404, not a silent open bridge', disabledRes.status === 404);

  const indexHtml = fs.readFileSync(path.join(ROOT, 'public', 'index.html'), 'utf8');
  const appJs = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');
  check('the sidebar exposes the ARTEX page', /data-view="artex"/.test(indexHtml)
    && /id="view-artex"/.test(indexHtml));
  check('the console registers the ARTEX page', /artex: \{ crumb: 'ARTEX'/.test(appJs));
  const artexDocs = fs.readFileSync(path.join(ROOT, 'public', 'artex.html'), 'utf8');
  check('the operator documentation covers setup and cases', /Nexus setup/.test(artexDocs)
    && /Every case/.test(artexDocs) && /Troubleshooting/.test(artexDocs));

  /* ------------------------------------------------------- seeded store */
  const target = store.createTarget({ apexDomain: 'artex.example', wildcardScope: false, blacklistCidrs: [] });
  const scanId = 'scan_artex_mcp';
  store.createScan(scanId, target.id, { scriptStage: true });
  const endpoint = 'https://artex.example/api/orders?id=1';

  const refuted = store.addFinding({
    targetId: target.id,
    scanId,
    severity: 'High',
    title: 'proven attempt later refuted',
    endpoint,
    templateId: 'family-sqli',
    rawProof: '{"marker":"artex"}',
  });
  store.addExperiment({
    scanId,
    targetId: target.id,
    findingId: refuted.id,
    stage: 'library',
    detector: 'family-sqli',
    detectorVersion: 'family-sqli:proof1',
    endpoint,
    method: 'GET',
    param: 'id',
    outcome: 'proven',
    baselineRef: `baseline:${endpoint}`,
    testRef: `finding:${refuted.id}`,
    controlRef: 'control:artex-pair',
    contentType: 'application/json',
    timingMs: 14,
  });
  store.setReview(refuted.id, {
    technical_assessment: 'refuted',
    reporting_disposition: 'excluded',
    reason: 'control did not reproduce',
    reason_code: 'status-only',
  });

  const confirmed = store.addFinding({
    targetId: target.id,
    scanId,
    severity: 'Med',
    title: 'confirmed and eligible',
    endpoint: 'https://artex.example/api/profile?id=2',
    templateId: 'family-xss',
    rawProof: '{"marker":"artex-2"}',
  });
  store.setReview(confirmed.id, {
    technical_assessment: 'confirmed',
    reporting_disposition: 'eligible',
    reason: 'marker fired in the response',
  });

  const unreviewed = store.addFinding({
    targetId: target.id,
    scanId,
    severity: 'Low',
    title: 'unreviewed candidate',
    endpoint: 'https://artex.example/api/search?q=1',
    templateId: 'family-xss',
    rawProof: '{"marker":"artex-3"}',
  });

  /* --------------------------------------------------------- route layer */
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(PORT),
      NEXUS_DB_PATH: DB,
      NEXUS_LOG_DIR: LOGS,
      NEXUS_SCRIPT_PROPOSALS_PATH: path.join(TMP, 'proposals.json'),
      ARTEX_BRIDGE_TOKEN: TOKEN,
      NEXUS_ALLOW_MOCK_TOOLS: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let serverErr = '';
  child.stderr.on('data', (chunk) => { serverErr += chunk.toString(); });

  try {
    await waitHealth();

    const status = await get('/api/artex/status');
    check('status route answers', status.status === 200 && status.json.ok === true);
    check('status names all twelve tools (eleven read-only + one staged proposal)', status.json.tools.length === 12
      && status.json.tools.filter((tool) => tool.readOnly === true).length === 11
      && status.json.tools.some((tool) => tool.name === 'nexus_script_propose' && tool.readOnly === false));
    check('status never returns the token', !JSON.stringify(status.json).includes(TOKEN));

    const selfTest = await get('/api/artex/test');
    check('the self-test initializes and lists twelve tools', selfTest.status === 200
      && selfTest.json.ok === true && selfTest.json.tools.length === 12);
    check('the self-test never returns the token', !JSON.stringify(selfTest.json).includes(TOKEN));

    const init = await post('/mcp', {
      jsonrpc: '2.0', id: 10, method: 'initialize',
      params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
    }, { authorization: `Bearer ${TOKEN}` });
    check('route initialize succeeds', init.status === 200 && Boolean(init.json.result));
    const session = init.headers['mcp-session-id'];
    check('route returns an MCP session header', Boolean(session));

    const list = await post('/mcp', { jsonrpc: '2.0', id: 11, method: 'tools/list' }, {
      authorization: `Bearer ${TOKEN}`,
      'mcp-session-id': session,
    });
    const names = (list.json.result.tools || []).map((tool) => tool.name).sort();
    check('tools/list exposes all twelve tools (including KEV, script catalog, and staged proposals)', names.join(',') === [
      'nexus_finding_repro', 'nexus_findings', 'nexus_kev_lookup', 'nexus_payload_pack', 'nexus_reconstruct',
      'nexus_scan_candidates', 'nexus_scan_coverage', 'nexus_scan_list', 'nexus_scan_surface',
      'nexus_script_catalog', 'nexus_script_propose', 'nexus_target_profile',
    ].join(','));

    const scanList = await post('/mcp', {
      jsonrpc: '2.0', id: 18, method: 'tools/call',
      params: { name: 'nexus_scan_list', arguments: { limit: 5 } },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    const scanListDoc = JSON.parse(scanList.json.result.content[0].text);
    check('scan list includes the seeded scan and its counts',
      scanListDoc.count >= 1
      && scanListDoc.scans.some((row) => row.id === scanId && row.target === 'artex.example'));

    const findings = await post('/mcp', {
      jsonrpc: '2.0', id: 19, method: 'tools/call',
      params: { name: 'nexus_findings', arguments: { scanId } },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    const findingsDoc = JSON.parse(findings.json.result.content[0].text);
    const refutedFinding = (findingsDoc.findings || []).find((row) => row.id === refuted.id);
    check('findings tool keeps reportability per row',
      findingsDoc.counts.reportable === 1
      && Boolean(refutedFinding) && refutedFinding.reportable === false);

    const coverage = await post('/mcp', {
      jsonrpc: '2.0', id: 12, method: 'tools/call',
      params: { name: 'nexus_scan_coverage', arguments: { scanId } },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    const coverageDoc = JSON.parse(coverage.json.result.content[0].text);
    check('coverage tool returns the real scan', coverageDoc.scan.id === scanId
      && coverageDoc.scan.target === 'artex.example');

    const candidates = await post('/mcp', {
      jsonrpc: '2.0', id: 13, method: 'tools/call',
      params: { name: 'nexus_scan_candidates', arguments: { scanId } },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    const candidatesDoc = JSON.parse(candidates.json.result.content[0].text);
    check('candidates counts reportable and withheld separately', candidatesDoc.counts.reportable === 1
      && candidatesDoc.counts.withheld >= 2, JSON.stringify(candidatesDoc.counts));
    const refutedRow = candidatesDoc.withheld.find((row) => row.id === refuted.id);
    check('a refuted finding with a proven attempt is flagged as a conflict', Boolean(refutedRow && refutedRow.conflict));

    const reconstruct = await post('/mcp', {
      jsonrpc: '2.0', id: 14, method: 'tools/call',
      params: { name: 'nexus_reconstruct', arguments: { findingId: refuted.id } },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    const reconstructDoc = JSON.parse(reconstruct.json.result.content[0].text);
    check('reconstruct keeps observation and review apart',
      reconstructDoc.evidence_summary.conflict === true
      && reconstructDoc.evidence_summary.observation.outcome === 'proven'
      && reconstructDoc.evidence_summary.review.assessment === 'refuted');

    const surface = await post('/mcp', {
      jsonrpc: '2.0', id: 20, method: 'tools/call',
      params: { name: 'nexus_scan_surface', arguments: { scanId, limit: 20 } },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    const surfaceDoc = JSON.parse(surface.json.result.content[0].text);
    check('surface tool returns scan target and counts', surfaceDoc.scan.id === scanId && surfaceDoc.counts != null);

    const profile = await post('/mcp', {
      jsonrpc: '2.0', id: 21, method: 'tools/call',
      params: { name: 'nexus_target_profile', arguments: { scanId } },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    const profileDoc = JSON.parse(profile.json.result.content[0].text);
    check('target profile returns scope and WAF summary', profileDoc.target.apex_domain === 'artex.example' && Array.isArray(profileDoc.scope.outOfScope));

    const repro = await post('/mcp', {
      jsonrpc: '2.0', id: 22, method: 'tools/call',
      params: { name: 'nexus_finding_repro', arguments: { findingId: refuted.id } },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    const reproDoc = JSON.parse(repro.json.result.content[0].text);
    check('finding repro returns curl and markdown', Array.isArray(reproDoc.curls) && reproDoc.curls.length >= 1 && /Reproduction/.test(reproDoc.markdown));

    const pack = await post('/mcp', {
      jsonrpc: '2.0', id: 23, method: 'tools/call',
      params: { name: 'nexus_payload_pack', arguments: { family: 'xss', limit: 5 } },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    const packDoc = JSON.parse(pack.json.result.content[0].text);
    check('payload pack returns verified family payloads', packDoc.family.id === 'xss' && packDoc.payloads.length === 5);

    const kev = await post('/mcp', {
      jsonrpc: '2.0', id: 24, method: 'tools/call',
      params: { name: 'nexus_kev_lookup', arguments: { kevOnly: true, limit: 5 } },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    const kevDoc = JSON.parse(kev.json.result.content[0].text);
    check('kev lookup returns CISA KEV rows', kevDoc.mode === 'search' && Array.isArray(kevDoc.kevRows) && kevDoc.kevRows.length >= 1);

    const cat = await post('/mcp', {
      jsonrpc: '2.0', id: 25, method: 'tools/call',
      params: { name: 'nexus_script_catalog', arguments: { q: 'jwt', limit: 10 } },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    const catDoc = JSON.parse(cat.json.result.content[0].text);
    check('script catalog searches Nexus templates', catDoc.total >= 1 && Array.isArray(catDoc.scripts) && catDoc.scripts.length >= 1);

    const firstTemplateId = catDoc.scripts[0].id;
    const catSrc = await post('/mcp', {
      jsonrpc: '2.0', id: 26, method: 'tools/call',
      params: { name: 'nexus_script_catalog', arguments: { id: firstTemplateId, includeSource: true } },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    const catSrcDoc = JSON.parse(catSrc.json.result.content[0].text);
    check('script catalog returns safe read-only source for an existing template id',
      catSrcDoc.script && catSrcDoc.script.id === firstTemplateId && ['template-file', 'generated'].includes(catSrcDoc.sourceKind));

    const propose = await post('/mcp', {
      jsonrpc: '2.0', id: 27, method: 'tools/call',
      params: {
        name: 'nexus_script_propose',
        arguments: {
          scriptId: firstTemplateId,
          kind: 'false_positive_guard',
          title: 'Ignore echoed JWT in static SSR pages',
          rationale: 'Observed forged JWT tokens echoed verbatim without server-side signature verification.',
          suggestedChange: 'Verify protected endpoint returns user-specific state change before marking weak secret.',
          cves: ['CVE-2024-3094'],
          scanId,
          taskId: '11',
        },
      },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    const propDoc = JSON.parse(propose.json.result.content[0].text);
    check('script propose stages non-executable proposal as pending_review',
      propDoc.ok === true && propDoc.proposal && propDoc.proposal.status === 'pending_review' && propDoc.proposal.scriptId === firstTemplateId);

    const badProp = await post('/mcp', {
      jsonrpc: '2.0', id: 28, method: 'tools/call',
      params: {
        name: 'nexus_script_propose',
        arguments: {
          scriptId: '../../server',
          title: 'Path traversal attempt',
          rationale: 'Should be rejected by strict scriptId regex.',
          suggestedChange: 'Must never pass validation.',
        },
      },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    check('script propose rejects path-traversal scriptId cleanly', badProp.status === 200 && badProp.json.result.isError === true);

    const listedProps = await get('/api/artex/script-proposals');
    check('GET /api/artex/script-proposals lists staged ARTEX proposals',
      listedProps.status === 200 && listedProps.json.ok && listedProps.json.count === 1 && listedProps.json.proposals[0].id === propDoc.proposal.id);

    const missing = await post('/mcp', {
      jsonrpc: '2.0', id: 15, method: 'tools/call',
      params: { name: 'nexus_reconstruct', arguments: { findingId: 999999 } },
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    check('an unknown finding is a tool error, not a crash', missing.status === 200
      && missing.json.result.isError === true);

    const wrong = await post('/mcp', {
      jsonrpc: '2.0', id: 16, method: 'initialize',
    }, { authorization: 'Bearer wrong' });
    check('a wrong bearer on the route is 401', wrong.status === 401);

    const oversized = await post('/mcp', {
      jsonrpc: '2.0', id: 17, method: 'tools/list', pad: 'x'.repeat(300 * 1024),
    }, { authorization: `Bearer ${TOKEN}`, 'mcp-session-id': session });
    check('the route enforces the 256 KB body cap', oversized.status === 413);

    check('nothing in the seeded scan was started by the bridge', (() => {
      const row = store.getScan(scanId);
      return row && row.status !== 'running';
    })());
  } catch (err) {
    check('route test completed', false, String(err.message || err));
    if (serverErr) console.log(serverErr.slice(-2000));
  } finally {
    child.kill();
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exitCode = 1;
})();