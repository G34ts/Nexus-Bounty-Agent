'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.6 Correlated OOB Callback Inbox tests
 * ---------------------------------------------------------------------------
 * Verifies:
 *   1. Token issuance generates DNS-safe `nx...` nonces with callbackHost/URL.
 *   2. Incoming callbacks correlate back to exact `(scanId, endpoint, param,
 *      artexTaskId, artexIntentId)` via explicit token, subdomain host, or path.
 *   3. Sensitive headers (Cookie, Authorization) and body tokens are scrubbed
 *      via lib/redact.js before persisting or returning.
 *   4. Unknown/stray callbacks are recorded honestly as `correlated: false`.
 *   5. REST routes enforce X-Nexus-Token on POST /api/oob/tokens and webhook.
 *
 * Run: node tests/oob-inbox-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-oob-inbox-'));
const DB = path.join(TMP, 'oob.db');
const LOGS = path.join(TMP, 'logs');
const OOB_STORE = path.join(TMP, 'oob-events.json');
fs.mkdirSync(LOGS, { recursive: true });

process.env.NEXUS_OOB_STORE = OOB_STORE;
process.env.NEXUS_OOB_DOMAIN = 'oob.hunter.test';

const oobInbox = require('../lib/oob-inbox');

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
  /* -------------------------------------------- 1. Unit tests */
  const issued = oobInbox.issueToken({
    scanId: 'scan_oob_1',
    target: 'target.test',
    endpoint: 'https://api.target.test/webhooks/import',
    param: 'callbackUrl',
    artexTaskId: '14',
    artexIntentId: '69',
  });
  check('issues DNS-safe correlation token with callbackHost & callbackUrl',
    issued.ok
    && /^nx[0-9a-f]{14}$/.test(issued.token)
    && issued.callbackHost === `${issued.token}.oob.hunter.test`
    && issued.callbackUrl === `https://${issued.token}.oob.hunter.test/`,
  );

  const hit = oobInbox.recordCallback({
    protocol: 'http',
    method: 'POST',
    host: `${issued.token}.oob.hunter.test`,
    path: '/ping',
    sourceIp: '203.0.113.44',
    headers: {
      Authorization: 'Bearer SUPER_SECRET_CALLBACK_JWT',
      Cookie: 'sid=COOKIE_SECRET_999',
      'User-Agent': 'TargetWorker/1.0',
    },
    body: '{"token":"Bearer BODY_SECRET_TOKEN_777","status":"ok"}',
  });
  const hitStr = JSON.stringify(hit);
  check('correlates callback via subdomain to exact scan/endpoint/param/ARTEX intent & scrubs secrets',
    hit.ok
    && hit.event.correlated === true
    && hit.event.correlation?.scanId === 'scan_oob_1'
    && hit.event.correlation?.param === 'callbackUrl'
    && hit.event.correlation?.artexTaskId === '14'
    && hit.event.correlation?.artexIntentId === '69'
    && hit.event.headers.authorization === '[redacted]'
    && hit.event.headers.cookie === '[redacted]'
    && !hitStr.includes('SUPER_SECRET_CALLBACK_JWT')
    && !hitStr.includes('COOKIE_SECRET_999')
    && !hitStr.includes('BODY_SECRET_TOKEN_777'),
  );

  const stray = oobInbox.recordCallback({
    protocol: 'dns',
    host: 'random-scanner.oob.hunter.test',
    sourceIp: '198.51.100.7',
  });
  check('records unknown callback cleanly as correlated=false',
    stray.ok && stray.event.correlated === false && stray.event.correlation === null,
  );

  /* -------------------------------------------- 2. Live HTTP route tests */
  const TOKEN = 'oob-api-token-46';
  const port = 40400 + Math.floor(Math.random() * 400);
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      NEXUS_API_TOKEN: TOKEN,
      NEXUS_DB_PATH: DB,
      NEXUS_LOG_DIR: LOGS,
      NEXUS_OOB_STORE: OOB_STORE,
      NEXUS_OOB_DOMAIN: 'oob.hunter.test',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    await waitHealth(port);
    const authHdr = { 'X-Nexus-Token': TOKEN };

    const unauth = await reqJson(port, 'POST', '/api/oob/tokens', { scanId: 'scan_oob_2' });
    check('POST /api/oob/tokens enforces X-Nexus-Token (401)', unauth.status === 401);

    const tokRes = await reqJson(port, 'POST', '/api/oob/tokens', {
      scanId: 'scan_oob_2',
      target: 'api.target.test',
      endpoint: 'https://api.target.test/pdf',
      param: 'html',
      artexTaskId: '14',
    }, authHdr);
    check('POST /api/oob/tokens creates correlated nonce (HTTP 201)',
      tokRes.status === 201 && tokRes.json?.ok === true && Boolean(tokRes.json?.token),
    );

    const whRes = await reqJson(port, 'POST', '/api/oob/webhook', {
      protocol: 'http',
      method: 'GET',
      path: `/${tokRes.json.token}/ssrf`,
      sourceIp: '203.0.113.90',
    }, authHdr);
    check('POST /api/oob/webhook correlates token from URL path (HTTP 201)',
      whRes.status === 201
      && whRes.json?.event?.correlated === true
      && whRes.json?.event?.correlation?.scanId === 'scan_oob_2',
    );

    const listRes = await reqJson(port, 'GET', '/api/oob/events?correlatedOnly=true&scanId=scan_oob_2');
    check('GET /api/oob/events filters by scanId & correlatedOnly',
      listRes.status === 200
      && listRes.json?.ok === true
      && listRes.json?.events?.length === 1
      && listRes.json?.summary?.correlatedEvents === 2,
    );
  } finally {
    try { child.kill(); } catch (_) {}
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
  }

  console.log(`\nCorrelated OOB inbox: ${passed} passed, ${failures.length} failed.`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
