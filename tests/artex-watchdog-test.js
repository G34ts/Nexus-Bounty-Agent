'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.2 ARTEX Burn-Rate & Stall Watchdog tests
 * ---------------------------------------------------------------------------
 * Verifies:
 *   1. lib/artex-watchdog.js computes rolling tokensPerMin accurately.
 *   2. Detects stalled workers after N consecutive tool_use calls without progress
 *      and clears stall state when a finding/fact/result arrives.
 *   3. POST /api/artex/tasks/:id/control enforces X-Nexus-Token (401), rejects
 *      invalid actions (400), and forwards pause/resume/stop cleanly to ARTEX.
 *   4. GET /api/artex/tasks/:id/stream emits `event: watchdog` with tokensPerMin
 *      and stalledWorkers.
 *
 * Run: node tests/artex-watchdog-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-artex-watchdog-'));
const DB = path.join(TMP, 'wd.db');
const LOGS = path.join(TMP, 'logs');
fs.mkdirSync(LOGS, { recursive: true });

const { createWatchdog, buildConcludePrompt } = require('../lib/artex-watchdog');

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

function readSseUntil(port, pathname, headers = {}, stopFn = () => false, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const events = [];
    let buf = '';
    const req = http.request({ host: '127.0.0.1', port, path: pathname, method: 'GET', headers }, (res) => {
      const done = () => {
        try { req.destroy(); } catch (_) {}
        resolve({ status: res.statusCode, events });
      };
      const timer = setTimeout(done, timeoutMs);
      res.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        let idx;
        while ((idx = buf.search(/\r?\n\r?\n/)) !== -1) {
          const frame = buf.slice(0, idx);
          buf = buf.slice(idx + 2).replace(/^\r?\n/, '');
          let ev = 'message';
          let data = '';
          for (const line of frame.split(/\r?\n/)) {
            if (line.startsWith('event:')) ev = line.slice(6).trim();
            else if (line.startsWith('data:')) data += line.slice(5).trim();
          }
          if (!data) continue;
          let parsed = data;
          try { parsed = JSON.parse(data); } catch (_) {}
          events.push({ event: ev, data: parsed });
          if (stopFn(events)) {
            clearTimeout(timer);
            return done();
          }
        }
      });
      res.on('end', () => { clearTimeout(timer); done(); });
    });
    req.on('error', () => resolve({ status: 0, events }));
    req.end();
  });
}

(async () => {
  /* -------------------------------------------- 1. Unit tests */
  const wd = createWatchdog({ stallThreshold: 4, budgetTokens: 100_000 });
  const t0 = 1_700_000_000_000;
  wd.recordUsage({ totalTokens: 10_000 }, t0);
  const s1 = wd.recordUsage({ totalTokens: 25_000 }, t0 + 30_000);
  check('computes rolling tokensPerMin accurately (15k in 30s = 30k/min)',
    s1.tokensPerMin === 30_000 && s1.budgetPct === 25 && s1.status === 'ok',
    `rate=${s1.tokensPerMin} pct=${s1.budgetPct}`,
  );

  for (let i = 0; i < 4; i += 1) {
    wd.recordActivity({ session: 'intent:7', kind: 'tool_use', tool: 'http_get' });
  }
  const s2 = wd.snapshot();
  check('flags stalled worker after threshold consecutive tool_use calls',
    s2.status === 'stalled'
    && s2.recommendedAction === 'conclude'
    && s2.stalledWorkers.length === 1
    && s2.stalledWorkers[0].session === 'intent:7'
    && s2.stalledWorkers[0].toolCalls === 4,
  );

  const sConclude = wd.markConcluding(t0 + 60_000, 90_000);
  const cPrompt = buildConcludePrompt({ stalledWorkers: s2.stalledWorkers, graceSeconds: 90 });
  check('supports Cairn-style 90s conclude grace window & flush prompt',
    sConclude.status === 'concluding'
    && sConclude.concluding === true
    && sConclude.concludeRemainingSec === 90
    && /CONCLUDE \/ FLUSH PHASE/i.test(cPrompt)
    && cPrompt.includes('intent:7'),
  );
  wd.clearConcluding();

  wd.recordActivity({ session: 'intent:7', kind: 'result', content: 'Found BOLA' });
  const s3 = wd.snapshot();
  check('clears stall state when worker emits a result or finding',
    s3.status === 'ok' && s3.stalledWorkers.length === 0,
  );

  for (let i = 0; i < 5; i += 1) {
    wd.recordActivity({ session: 'intent:8', kind: 'tool_result', content: 'HTTP/1.1 401 Unauthorized {"error":"token expired"}' });
  }
  const sAuth = wd.snapshot();
  check('flags auth_expired when workers hit repeated 401 / token expired responses',
    sAuth.status === 'auth_expired' && sAuth.authExpired === true && sAuth.auth401Count === 5 && sAuth.recommendedAction === 'refresh_token',
  );
  wd.clearAuthAlert();

  for (let i = 0; i < 5; i += 1) {
    wd.recordActivity({ session: 'intent:10', kind: 'tool_result', content: '{"errors":[{"extensions":{"code":"UNAUTHENTICATED"}}]}' });
  }
  const sGql = wd.snapshot();
  check('flags auth_expired on repeated GraphQL UNAUTHENTICATED responses',
    sGql.status === 'auth_expired' && sGql.authExpired === true && sGql.auth401Count === 5,
  );
  wd.clearAuthAlert();

  wd.recordActivity({ session: 'intent:11', kind: 'tool_result', content: 'curl: (56) Received HTTP code 502 from proxy after CONNECT' });
  wd.recordActivity({ session: 'intent:11', kind: 'tool_result', content: 'PROXY_502_UPSTREAM_DEAD via 127.0.0.1:8788' });
  const sPx = wd.snapshot();
  check('flags proxy_dead & drop_proxy when upstream recording proxy returns repeated 502',
    sPx.status === 'proxy_dead' && sPx.proxyDead === true && sPx.proxy502Count === 2 && sPx.recommendedAction === 'drop_proxy',
  );
  wd.clearProxyAlert();

  /* -------------------------------------------- 2. Live HTTP + SSE tests */
  const controlCalls = [];
  const intentMsgs = [];
  const chatMsgs = [];
  const fakeArtex = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const u = new URL(req.url, 'http://127.0.0.1');
      if (req.method === 'POST' && u.pathname === '/api/tasks/42/control') {
        let parsed = null;
        try { parsed = JSON.parse(body); } catch (_) {}
        controlCalls.push(parsed);
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, status: parsed?.action === 'pause' ? 'paused' : 'running' }));
      }
      if (req.method === 'GET' && u.pathname === '/api/exploration/intents') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ intents: [{ id: 9, state: 'running', summary: 'test BOLA' }] }));
      }
      if (req.method === 'POST' && u.pathname === '/api/tasks/42/intents/9/messages') {
        let parsed = null;
        try { parsed = JSON.parse(body); } catch (_) {}
        intentMsgs.push(parsed);
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true }));
      }
      if (req.method === 'POST' && (u.pathname === '/api/tasks/42/messages' || u.pathname === '/api/chat')) {
        let parsed = null;
        try { parsed = JSON.parse(body); } catch (_) {}
        chatMsgs.push({ path: u.pathname, body: parsed });
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, messages: [] }));
      }
      if (req.method === 'GET' && u.pathname === '/api/tasks/42') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ id: 42, status: 'running', name: 'Watchdog Test Task' }));
      }
      if (req.method === 'GET' && u.pathname === '/api/tasks/42/outcome') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ status: 'running', tokens: { input_tokens: 5000, output_tokens: 1000, total_tokens: 6000 } }));
      }
      if (req.method === 'GET' && u.pathname === '/api/exploration/activity/stream') {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
        setTimeout(() => {
          for (let i = 1; i <= 4; i += 1) {
            res.write(`event: activity\ndata: ${JSON.stringify({ seq: i, worker: 'intent:9', kind: 'tool_use', tool: 'http_request', summary: 'probing' })}\n\n`);
          }
          res.write(`event: usage\ndata: ${JSON.stringify({ total_tokens: 18000, input_tokens: 15000, output_tokens: 3000 })}\n\n`);
        }, 80);
        setTimeout(() => { try { res.end(); } catch (_) {} }, 1200);
        return;
      }
      if (req.method === 'GET' && u.pathname === '/api/llm/profiles') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify([]));
      }
      if (req.method === 'GET' && u.pathname === '/api/agents') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ agents: [] }));
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'not found' }));
    });
  });

  await new Promise((r) => fakeArtex.listen(0, '127.0.0.1', r));
  const artexPort = fakeArtex.address().port;

  const TOKEN = 'wd-api-token-42';
  const nexusPort = 39900 + Math.floor(Math.random() * 400);
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(nexusPort),
      NEXUS_API_TOKEN: TOKEN,
      NEXUS_DB_PATH: DB,
      NEXUS_LOG_DIR: LOGS,
      ARTEX_URL: `http://127.0.0.1:${artexPort}`,
      ARTEX_TOKEN: 'fake-jwt',
      ARTEX_STALL_THRESHOLD: '4',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    await waitHealth(nexusPort);
    const authHdr = { 'X-Nexus-Token': TOKEN };

    const unauth = await reqJson(nexusPort, 'POST', '/api/artex/tasks/42/control', { action: 'pause' });
    check('POST /api/artex/tasks/:id/control enforces X-Nexus-Token (401)', unauth.status === 401);

    const badAct = await reqJson(nexusPort, 'POST', '/api/artex/tasks/42/control', { action: 'explode' }, authHdr);
    check('POST /api/artex/tasks/:id/control rejects invalid action (400)', badAct.status === 400 && badAct.json?.error === 'INVALID_ACTION');

    const paused = await reqJson(nexusPort, 'POST', '/api/artex/tasks/42/control', { action: 'pause' }, authHdr);
    check('POST /api/artex/tasks/:id/control forwards pause cleanly to ARTEX',
      paused.status === 200 && paused.json?.ok === true && controlCalls.some((c) => c && c.action === 'pause'),
    );

    const concluded = await reqJson(nexusPort, 'POST', '/api/artex/tasks/42/control', { action: 'conclude', graceSeconds: 15, autoPause: false }, authHdr);
    check('POST /api/artex/tasks/:id/control action=conclude flushes active intent before pause',
      concluded.status === 200
      && concluded.json?.ok === true
      && concluded.json?.graceSeconds === 15
      && Array.isArray(concluded.json?.flushedSessions)
      && concluded.json.flushedSessions.includes('intent:9')
      && intentMsgs.some((m) => String(m?.message || '').includes('CONCLUDE / FLUSH PHASE')),
    );

    const unauthHint = await reqJson(nexusPort, 'POST', '/api/artex/tasks/42/hints', { text: 'check order header' });
    check('POST /api/artex/tasks/:id/hints enforces X-Nexus-Token (401)', unauthHint.status === 401);

    const emptyHint = await reqJson(nexusPort, 'POST', '/api/artex/tasks/42/hints', { text: '   ' }, authHdr);
    check('POST /api/artex/tasks/:id/hints rejects empty hint (400)', emptyHint.status === 400 && emptyHint.json?.error === 'EMPTY_HINT');

    const workerHint = await reqJson(nexusPort, 'POST', '/api/artex/tasks/42/hints', { text: 'Test order header without cookie', session: 'intent:9' }, authHdr);
    check('POST /api/artex/tasks/:id/hints delivers targeted hint to active worker intent',
      workerHint.status === 200
      && workerHint.json?.ok === true
      && workerHint.json?.deliveredVia === 'intent:9'
      && intentMsgs.some((m) => String(m?.message || '').includes('[OPERATOR HINT] Test order header without cookie')),
    );

    const boardHint = await reqJson(nexusPort, 'POST', '/api/artex/tasks/42/hints', { text: 'Focus on manager.infomaniak.com/v3/proxy' }, authHdr);
    check('POST /api/artex/tasks/:id/hints delivers board-wide hint via task chat',
      boardHint.status === 200
      && boardHint.json?.ok === true
      && boardHint.json?.deliveredVia === 'board-chat'
      && chatMsgs.some((m) => String(m?.body?.message || '').includes('[OPERATOR HINT] Focus on manager.infomaniak.com/v3/proxy')),
    );

    const sse = await readSseUntil(
      nexusPort,
      '/api/artex/tasks/42/stream',
      authHdr,
      (evs) => evs.some((e) => e.event === 'watchdog' && e.data && e.data.status === 'stalled'),
      3500,
    );
    const wdEvent = sse.events.find((e) => e.event === 'watchdog' && e.data && e.data.status === 'stalled');
    check('SSE stream emits watchdog event detecting stalled worker & burn rate',
      sse.status === 200
      && Boolean(wdEvent)
      && wdEvent.data.stalledWorkers.some((w) => w.session === 'intent:9'),
      wdEvent ? JSON.stringify(wdEvent.data) : `events=${sse.events.map((e) => e.event).join(',')}`,
    );
  } finally {
    try { child.kill(); } catch (_) {}
    try { fakeArtex.close(); } catch (_) {}
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
  }

  console.log(`\nARTEX watchdog & control: ${passed} passed, ${failures.length} failed.`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
