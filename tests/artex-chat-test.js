'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX chat terminal, approvals & JWT refresh tests
 * ---------------------------------------------------------------------------
 * Offline verification (local 127.0.0.1 stub servers only, zero external traffic):
 *   1. lib/artex-client.js refreshes an expired JWT once on HTTP 401 when
 *      ARTEX_USER/ARTEX_PASSWORD are set, and does not loop infinitely.
 *   2. Chat message & approval normalization redacts secrets and tolerates
 *      multiple upstream payload shapes.
 *   3. GET /api/artex/context generates redacted gaps, surface & conflict prompts.
 *   4. GET/POST /api/artex/tasks/:id/chat and POST /api/artex/approvals/:id/decision
 *      enforce X-Nexus-Token, proxy cleanly, and degrade gracefully on 404.
 *
 * Run: node tests/artex-chat-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-artex-chat-'));
const DB = path.join(TMP, 'chat.db');
const LOGS = path.join(TMP, 'logs');
const LINKS = path.join(TMP, 'artex-links.json');
fs.mkdirSync(LOGS, { recursive: true });

process.env.NEXUS_DB_PATH = DB;
process.env.NEXUS_LOG_DIR = LOGS;
process.env.NEXUS_ARTEX_LINKS = LINKS;

const store = require('../database/db');
const artexClient = require('../lib/artex-client');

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
  /* ---------------------------------------------- 1. JWT 401 refresh unit */
  let loginCalls = 0;
  let taskCalls = 0;
  const mockFetch = async (url, init) => {
    const u = new URL(url);
    if (u.pathname === '/api/auth/login') {
      loginCalls += 1;
      return { ok: true, status: 200, text: async () => JSON.stringify({ token: `fresh-jwt-${loginCalls}` }) };
    }
    if (u.pathname === '/api/tasks') {
      taskCalls += 1;
      const auth = init && init.headers && init.headers.Authorization;
      if (auth === 'Bearer expired-jwt') {
        return { ok: false, status: 401, text: async () => JSON.stringify({ error: 'token expired' }) };
      }
      if (auth === 'Bearer fresh-jwt-1') {
        return { ok: true, status: 200, text: async () => JSON.stringify({ tasks: [{ id: 7 }] }) };
      }
    }
    return { ok: false, status: 404, text: async () => '{}' };
  };

  const refreshClient = artexClient.createClient({
    url: 'http://127.0.0.1:8787',
    token: 'expired-jwt',
    username: 'op',
    password: 'pw',
    fetchImpl: mockFetch,
  });
  const refreshed = await refreshClient.listTasks();
  check('JWT 401 triggers single re-login and retries request cleanly',
    refreshed.ok === true && loginCalls === 1 && taskCalls === 2 && refreshed.data.tasks[0].id === 7,
    `logins=${loginCalls} taskCalls=${taskCalls}`);

  /* Guard against infinite 401 loop when refreshed token is also rejected */
  let loopLogins = 0;
  const loopClient = artexClient.createClient({
    url: 'http://127.0.0.1:8787',
    token: 'bad-1',
    username: 'op',
    password: 'pw',
    fetchImpl: async (url) => {
      if (url.endsWith('/api/auth/login')) {
        loopLogins += 1;
        return { ok: true, status: 200, text: async () => JSON.stringify({ token: 'still-bad' }) };
      }
      return { ok: false, status: 401, text: async () => JSON.stringify({ error: 'still unauthorized' }) };
    },
  });
  const loopRes = await loopClient.listTasks();
  check('JWT refresh retries at most once on persistent 401 (no loop)',
    loopRes.ok === false && loopRes.status === 401 && loopLogins === 1,
    `loopLogins=${loopLogins}`);

  /* ------------------------------------- 2. Message & snippet normalization */
  const normMsgs = artexClient.normalizeChatMessages({
    messages: [
      { id: '1', role: 'user', content: 'Check gaps with Bearer supersecret1234567890' },
      { id: '2', role: 'tool_call', tool: 'nexus_scan_coverage', content: '{"scanId":"s1"}' },
      { id: '3', role: 'assistant', content: 'Inspecting untested classes.' },
    ],
  });
  check('normalizeChatMessages maps roles and redacts bearer tokens',
    normMsgs.length === 3
      && normMsgs[0].role === 'operator'
      && !normMsgs[0].content.includes('supersecret1234567890')
      && normMsgs[1].role === 'tool'
      && normMsgs[1].tool === 'nexus_scan_coverage'
      && normMsgs[2].role === 'agent');

  /* -------------------------------------------- 3. Fake ARTEX + live Nexus */
  const ARTEX_TOKEN = 'chat-artex-jwt-999';
  const API_TOKEN = 'chat-nexus-api-888';
  const messagesByTask = {
    42: [
      { id: 'm1', role: 'assistant', content: 'Task 42 ready. Waiting for steering.', created_at: '2026-11-24T11:00:00Z' },
    ],
  };
  let approvals = [
    { id: 'apr-1', task_id: '42', status: 'pending', tool: 'http_replay', summary: 'Replay POST /api/checkout with benign test payload' },
  ];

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

      if (req.method === 'GET' && url.pathname === '/api/tasks/42') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ task: { id: '42', status: 'running', name: 'Nexus: chat.example (gaps)' } }));
      }
      if (req.method === 'GET' && url.pathname === '/api/tasks/42/messages') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ messages: messagesByTask[42] }));
      }
      if (req.method === 'POST' && url.pathname === '/api/tasks/42/messages') {
        const userMsg = { id: `u-${Date.now()}`, role: 'user', content: body.content, created_at: new Date().toISOString() };
        const replyMsg = { id: `a-${Date.now()}`, role: 'assistant', content: `Ack: ${String(body.content).slice(0, 60)}`, created_at: new Date().toISOString() };
        messagesByTask[42].push(userMsg, replyMsg);
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ message: replyMsg }));
      }
      if (req.method === 'GET' && url.pathname === '/api/tasks/99') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ task: { id: '99', status: 'queued', name: 'No-chat build' } }));
      }
      if (req.method === 'GET' && url.pathname === '/api/approvals') {
        const task = url.searchParams.get('task');
        const list = approvals.filter((a) => !task || String(a.task_id) === String(task));
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ approvals: list }));
      }
      if (req.method === 'POST' && url.pathname === '/api/approvals/apr-1/decision') {
        approvals = approvals.map((a) => (a.id === 'apr-1' ? { ...a, status: body.decision === 'approve' ? 'approved' : 'denied' } : a));
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, id: 'apr-1', status: approvals[0].status }));
      }
      if (req.method === 'GET' && url.pathname === '/api/exploration/findings') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          findings: [
            { id: 'ax-1', title: 'SQL injection on orders', endpoint: 'https://chat.example/api/orders?id=1', status: 'open', severity: 'High' },
          ],
        }));
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: 'route not implemented' }));
    });
  });

  await new Promise((resolve) => fakeArtex.listen(0, '127.0.0.1', resolve));
  const artexPort = fakeArtex.address().port;

  const target = store.createTarget({ apexDomain: 'chat.example', wildcardScope: false, blacklistCidrs: [] });
  const scanId = 'scan_artex_chat_1';
  store.createScan(scanId, target.id, { scriptStage: true });
  const refuted = store.addFinding({
    targetId: target.id,
    scanId,
    severity: 'High',
    title: 'SQL injection on orders',
    endpoint: 'https://chat.example/api/orders?id=1',
    templateId: 'family:sqli',
    rawProof: '{}',
  });
  store.setReview(refuted.id, {
    technical_assessment: 'refuted',
    reporting_disposition: 'excluded',
    reason: 'control matched',
    reason_code: 'status-only',
  });

  const nexusPort = 4930 + Math.floor(Math.random() * 100);
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(nexusPort),
      NEXUS_DB_PATH: DB,
      NEXUS_LOG_DIR: LOGS,
      NEXUS_ARTEX_LINKS: LINKS,
      NEXUS_API_TOKEN: API_TOKEN,
      ARTEX_BRIDGE_TOKEN: 'chat-bridge-token',
      ARTEX_URL: `http://127.0.0.1:${artexPort}`,
      ARTEX_TOKEN,
      NEXUS_ALLOW_MOCK_TOOLS: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    await waitHealth(nexusPort);

    const ctxGaps = await reqJson(nexusPort, 'GET', `/api/artex/context?kind=gaps&scanId=${scanId}`);
    check('GET /api/artex/context?kind=gaps builds scan snippet',
      ctxGaps.status === 200 && ctxGaps.json.ok && ctxGaps.json.snippet.includes(scanId) && !ctxGaps.text.includes(ARTEX_TOKEN));

    const ctxConflicts = await reqJson(nexusPort, 'GET', `/api/artex/context?kind=conflicts&scanId=${scanId}&taskId=42`);
    check('GET /api/artex/context?kind=conflicts lists real reconciliation conflict',
      ctxConflicts.status === 200 && ctxConflicts.json.conflicts === 1 && /nexus_reconstruct/.test(ctxConflicts.json.snippet));

    const loadRes = await reqJson(nexusPort, 'GET', '/api/artex/tasks/42/chat');
    check('GET /api/artex/tasks/42/chat returns transcript, pending approval and openUrl',
      loadRes.status === 200
        && loadRes.json.ok
        && loadRes.json.messages.length === 1
        && loadRes.json.approvals.length === 1
        && loadRes.json.openUrl === `http://127.0.0.1:${artexPort}/tasks/42`
        && !loadRes.text.includes(ARTEX_TOKEN));

    const unauthSend = await reqJson(nexusPort, 'POST', '/api/artex/tasks/42/chat', { message: 'hello' });
    check('POST /api/artex/tasks/42/chat enforces X-Nexus-Token (401)', unauthSend.status === 401);

    const emptySend = await reqJson(nexusPort, 'POST', '/api/artex/tasks/42/chat', { message: '   ' }, { 'x-nexus-token': API_TOKEN });
    check('POST /api/artex/tasks/42/chat rejects blank message (400)', emptySend.status === 400);

    const sent = await reqJson(nexusPort, 'POST', '/api/artex/tasks/42/chat', { message: 'Focus on untested gaps' }, { 'x-nexus-token': API_TOKEN });
    check('POST /api/artex/tasks/42/chat forwards message and returns agent reply',
      sent.status === 200 && sent.json.ok && sent.json.messages.length === 1 && /Ack: Focus on untested gaps/.test(sent.json.messages[0].content));

    const badDecision = await reqJson(nexusPort, 'POST', '/api/artex/approvals/apr-1/decision', { decision: 'maybe' }, { 'x-nexus-token': API_TOKEN });
    check('POST /api/artex/approvals/:id/decision rejects invalid decision (400)', badDecision.status === 400);

    const okDecision = await reqJson(nexusPort, 'POST', '/api/artex/approvals/apr-1/decision', { decision: 'approve' }, { 'x-nexus-token': API_TOKEN });
    check('POST /api/artex/approvals/apr-1/decision approves pending gate',
      okDecision.status === 200 && okDecision.json.ok && okDecision.json.decision === 'approve');

    const afterApprove = await reqJson(nexusPort, 'GET', '/api/artex/tasks/42/chat');
    check('approved gate no longer appears in pending approvals',
      afterApprove.status === 200 && afterApprove.json.approvals.length === 0 && afterApprove.json.messages.length === 3);

    const unsupported = await reqJson(nexusPort, 'GET', '/api/artex/tasks/99/chat');
    check('unsupported chat route degrades gracefully without breaking task load',
      unsupported.status === 200 && unsupported.json.ok && unsupported.json.chatUnsupported === true && unsupported.json.task.id === '99');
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
