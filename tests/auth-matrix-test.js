'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.5 Visual Role Access Matrix (BOLA/BFLA) tests
 * ---------------------------------------------------------------------------
 * Offline verification against a local 127.0.0.1 mock API:
 *   1. Detects BOLA (`bola_suspect`) when userB gets 200 matching userA's JSON
 *      structure on an object-ID path while anon gets 401.
 *   2. Detects BFLA (`bfla_suspect`) when userA accesses an `/admin/` route
 *      matching admin's 200 response.
 *   3. Classifies clean 403 isolation (`isolated`) without false positives.
 *   4. Refuses `proxyMode: 'auto'` with HTTP 422 `PUBLIC_PROXY_AUTH_BLOCKED`.
 *   5. Redacts all cookies and Authorization tokens from responses/snippets.
 *   6. Enforces X-Nexus-Token (401) and SSRF/scope checks on POST /api/auth-matrix/run.
 *
 * Run: node tests/auth-matrix-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-auth-matrix-'));
const DB = path.join(TMP, 'matrix.db');
const LOGS = path.join(TMP, 'logs');
const SCOPE_FILE = path.join(TMP, 'scope-targets.json');
fs.mkdirSync(LOGS, { recursive: true });

const authMatrix = require('../lib/auth-matrix');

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
        resolve({ status: res.statusCode, text, json });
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

(async () => {
  /* Local mock API simulating BOLA, BFLA, and isolated endpoints */
  const mockApi = http.createServer((req, res) => {
    const cookie = String(req.headers.cookie || '');
    const auth = String(req.headers.authorization || '');
    const isAdmin = auth.includes('ADMIN_TOKEN_SECRET');
    const isUserA = cookie.includes('USER_A_COOKIE_SECRET');
    const isUserB = cookie.includes('USER_B_COOKIE_SECRET');

    if (req.url === '/api/orders/1001') {
      /* Vulnerable BOLA: both userA and userB get 200 with full order JSON; anon gets 401 */
      if (!isUserA && !isUserB && !isAdmin) {
        res.writeHead(401, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ error: 'unauthorized' }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({
        orderId: 1001,
        owner: 'userA',
        total: 420,
        debugHeader: `Authorization: Bearer LEAKED_ECHO_JWT_999`,
      }));
    }

    if (req.url === '/admin/users') {
      /* Vulnerable BFLA: admin AND userA both get 200 */
      if (isAdmin || isUserA) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ users: ['alice', 'bob'], roleCount: 2 }));
      }
      res.writeHead(403, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: 'forbidden' }));
    }

    if (req.url === '/api/private/me') {
      /* Properly isolated: only userA gets 200; userB & anon get 403 */
      if (isUserA) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ email: 'userA@example.test', plan: 'pro' }));
      }
      res.writeHead(403, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ error: 'forbidden' }));
    }

    res.writeHead(404);
    res.end('not found');
  });

  await new Promise((r) => mockApi.listen(0, '127.0.0.1', r));
  const mockPort = mockApi.address().port;
  const base = `http://127.0.0.1:${mockPort}`;

  const ROLES = [
    { name: 'userA', cookie: 'sid=USER_A_COOKIE_SECRET' },
    { name: 'userB', cookie: 'sid=USER_B_COOKIE_SECRET' },
    { name: 'admin', authorization: 'Bearer ADMIN_TOKEN_SECRET' },
  ];

  try {
    /* 1. Direct lib/auth-matrix.js run against local mock API (bypassing SSRF check for unit lab) */
    const res = await authMatrix.runAuthMatrix({
      endpoints: [`${base}/api/orders/1001`, `${base}/admin/users`, `${base}/api/private/me`],
      roles: ROLES,
      proxyMode: 'off',
    });

    const bolaRow = res.rows?.find((r) => r.url.endsWith('/api/orders/1001'));
    const bflaRow = res.rows?.find((r) => r.url.endsWith('/admin/users'));
    const isoRow = res.rows?.find((r) => r.url.endsWith('/api/private/me'));
    const serialized = JSON.stringify(res);

    check('flags BOLA suspect on /api/orders/1001', bolaRow?.verdict === 'bola_suspect', bolaRow?.reason || '');
    check('flags BFLA suspect on /admin/users', bflaRow?.verdict === 'bfla_suspect', bflaRow?.reason || '');
    check('marks /api/private/me cleanly isolated (no false positive)', isoRow?.verdict === 'isolated', isoRow?.reason || '');
    check('redacts cookies and Authorization bearer tokens from output',
      !serialized.includes('USER_A_COOKIE_SECRET')
      && !serialized.includes('USER_B_COOKIE_SECRET')
      && !serialized.includes('ADMIN_TOKEN_SECRET')
      && !serialized.includes('LEAKED_ECHO_JWT_999'),
    );

    /* 2. Public proxy OPSEC refusal */
    const blocked = await authMatrix.runAuthMatrix({
      endpoints: [`${base}/api/orders/1001`],
      roles: ROLES,
      proxyMode: 'auto',
    });
    check('refuses proxyMode=auto with 422 PUBLIC_PROXY_AUTH_BLOCKED',
      !blocked.ok && blocked.status === 422 && blocked.error === 'PUBLIC_PROXY_AUTH_BLOCKED',
    );

    /* 3. Live HTTP route check (auth + OPSEC + SSRF) */
    const TOKEN = 'matrix-token-45';
    const nexusPort = 40300 + Math.floor(Math.random() * 400);
    const child = spawn(process.execPath, ['server.js'], {
      cwd: ROOT,
      env: {
        ...process.env,
        PORT: String(nexusPort),
        NEXUS_API_TOKEN: TOKEN,
        NEXUS_DB_PATH: DB,
        NEXUS_LOG_DIR: LOGS,
        NEXUS_SCOPE_TARGETS: SCOPE_FILE,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    try {
      await waitHealth(nexusPort);
      const authHdr = { 'X-Nexus-Token': TOKEN };

      const unauth = await reqJson(nexusPort, 'POST', '/api/auth-matrix/run', { endpoints: ['https://a.test/x'], roles: ROLES });
      check('POST /api/auth-matrix/run enforces X-Nexus-Token (401)', unauth.status === 401);

      const pubProxy = await reqJson(nexusPort, 'POST', '/api/auth-matrix/run', {
        endpoints: ['https://a.test/x'],
        roles: ROLES,
        proxyMode: 'auto',
      }, authHdr);
      check('POST /api/auth-matrix/run returns 422 PUBLIC_PROXY_AUTH_BLOCKED on proxyMode=auto',
        pubProxy.status === 422 && pubProxy.json?.error === 'PUBLIC_PROXY_AUTH_BLOCKED',
      );

      const ssrfSkip = await reqJson(nexusPort, 'POST', '/api/auth-matrix/run', {
        endpoints: ['http://169.254.169.254/latest/meta-data/'],
        roles: ROLES,
        proxyMode: 'off',
      }, authHdr);
      check('POST /api/auth-matrix/run blocks private/metadata endpoints via SSRF firewall',
        ssrfSkip.status === 200 && ssrfSkip.json?.counts?.tested === 0 && ssrfSkip.json?.counts?.skipped === 1,
      );
    } finally {
      try { child.kill(); } catch (_) {}
    }
  } finally {
    try { mockApi.close(); } catch (_) {}
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
  }

  console.log(`\nRole access matrix: ${passed} passed, ${failures.length} failed.`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
