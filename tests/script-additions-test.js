'use strict';

/**
 * Live execution test for the 2026-11-17 template additions.
 *
 * Every template here is run through the real engine against a real HTTP stub,
 * because a template that only validates against the registry proves nothing:
 * the failures this catches are the ones that matter - a ctx API that does not
 * exist, a finding that never fires, a request count that stays at zero.
 *
 * The metering case at the end is the regression test for the 0-request rows:
 * `family-xss` drives its own transport (runProbe), so before ctx.charge() the
 * run reported 0 requests and every export read it as "tested, clean".
 */

const http = require('node:http');
const assert = require('node:assert');

const engine = require('../lib/scripts/engine');
const registry = require('../lib/scripts/registry');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const REVIEW_BODY = '<html><body><h1>Product</h1><div class="review"><img src=x onerror=alert(1)></div></body></html>';

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1');
  const send = (status, body, type = 'text/html', extra = {}) => {
    res.writeHead(status, { 'Content-Type': type, 'Content-Length': Buffer.byteLength(body), ...extra });
    res.end(body);
  };

  if (url.pathname === '/') {
    /* The probe carries the XSS-shaped value; the edge answers it with a soft
       block page (HTTP 200, marker text) the way Imperva does. */
    if (url.searchParams.get('q')) {
      return send(200, '<html><body>Request Rejected: the requested URL was rejected. Support ID 12345</body></html>');
    }
    return send(200, '<html><script src="/app.js"></script><body>home</body></html>');
  }
  if (url.pathname === '/app.js') {
    return send(200, [
      "const q = location.hash.slice(1);",
      "document.getElementById('x').innerHTML = q;",
      "window.addEventListener('message', (e) => { document.body.appendChild(document.createTextNode(e.data)); });",
      "localStorage.setItem('authToken', 'abc.def.ghi');",
    ].join('\n'), 'application/javascript');
  }
  if (url.pathname === '/api/me') return send(200, '{"id":1,"email":"a@b.c","role":"user"}', 'application/json');
  /* A protected endpoint that actually verifies BOTH the signature and the role.
     The previous fixture answered 200 to every request, so an "escalation" test
     against it proved nothing: a token with role=user and one with role=admin
     were indistinguishable. jwt-weak-secret's control now checks what the
     ORIGINAL token gets, and that control is only meaningful against an endpoint
     that enforces the role. */
  if (url.pathname === '/api/admin-only') {
    const auth = String(req.headers.authorization || '');
    const raw = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    const parts = raw.split('.');
    if (parts.length !== 3) return send(401, '{"error":"unauthorized"}', 'application/json');
    let payload = null;
    try { payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')); } catch (_) { payload = null; }
    /* Signature must verify with the guessable secret... */
    const crypto = require('node:crypto');
    const expected = crypto.createHmac('sha256', Buffer.from('secret', 'utf8')).update(`${parts[0]}.${parts[1]}`).digest('base64url');
    if (expected !== parts[2]) return send(401, '{"error":"bad signature"}', 'application/json');
    /* ...and the role must be admin. */
    if (String(payload?.role) !== 'admin') return send(403, '{"error":"forbidden"}', 'application/json');
    return send(200, '{"ok":true,"admin":true}', 'application/json');
  }
  if (url.pathname === '/api/broken') {
    return send(500, 'Error: bad input\n    at handler (/var/www/app/server.js:42:13)', 'text/plain');
  }
  if (url.pathname === '/swagger.json') return send(200, '{"swagger":"2.0","paths":{}}', 'application/json');
  if (url.pathname === '/rest/basket/1') {
    return send(200, '{"data":{"id":1,"total":100,"Products":[{"BasketItemId":7,"quantity":1,"name":"x"}]}}', 'application/json');
  }
  if (url.pathname === '/rest/basket/2') return send(200, '{"data":{"id":2,"total":42,"products":[{"name":"other"}]}}', 'application/json');
  if (url.pathname === '/rest/basket/3') return send(404, '{"error":"not found"}', 'application/json');
  if (/^\/rest\/basket\/\d+\/coupon\//.test(url.pathname) && req.method === 'POST') {
    return send(200, '{"discount":10}', 'application/json');
  }
  if (/^\/api\/BasketItems\/\d+$/.test(url.pathname) && req.method === 'PUT') {
    const id = Number(url.pathname.split('/').pop());
    return send(200, JSON.stringify({ data: { id, quantity: -100 } }), 'application/json');
  }
  if (url.pathname === '/api/Products/1/reviews' && req.method === 'POST') {
    return send(201, '{"status":"ok"}', 'application/json');
  }
  if (url.pathname === '/product-1') return send(200, REVIEW_BODY);
  if (url.pathname === '/admin') return send(403, 'Forbidden');
  if (url.pathname === '//admin') return send(200, `<html>${'admin panel content '.repeat(40)}</html>`);
  if (url.pathname === '/search') {
    return send(200, '<html><body>Request Rejected: the requested URL was rejected. Support ID 12345</body></html>');
  }
  return send(404, 'not found');
});

async function run(id, input = {}) {
  const template = registry.get(id);
  assert.ok(template, `registry has no template ${id}`);
  return engine.runTemplate(template, { maxRequests: 60, timeoutMs: 4000, ...input });
}

(async () => {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  console.log(`\n  stub on ${base}\n`);

  try {
    /* ---------------------------------------------------------- the meter */
    const family = await run('family-xss', { target: `${base}/search?q=1`, params: { maxRequests: 12, perFamily: 2 } });
    check('family-xss charges its probe traffic to the run', family.requests > 0, `${family.requests} request(s)`);

    /* --------------------------------------------------------- api authz */
    const authz = await run('api-auth-missing', { target: base, params: { path: '/api/me' } });
    check('api-auth-missing reports an endpoint that answers anonymously',
      authz.findings.some((f) => /without authentication/i.test(f.title)),
      authz.findings.map((f) => f.title).join(' | ') || 'no finding');

    /* ------------------------------------------------------------- IDOR */
    const idor = await run('basket-idor', { target: base, params: { pathTemplate: '/rest/basket/{id}', id: 1 } });
    check('basket-idor reports differing neighbour bodies',
      idor.findings.some((f) => /different content/i.test(f.title)),
      idor.findings.map((f) => f.title).join(' | ') || 'no finding');

    /* ------------------------------------------------------------ JWT */
    const util = require('../lib/scripts/util');
    const token = util.signHs256({ sub: '1', role: 'user' }, 'secret');
    const jwt = await run('jwt-weak-secret', {
      target: base,
      params: { token, path: '/api/admin-only', claim: 'role', value: 'admin' },
    });
    /* Asserted against an endpoint that verifies signature AND role, so the
       escalation claim is actually testable: /api/me answers 200 to everyone,
       which is why the previous assertion here proved nothing. */
    check('jwt-weak-secret recovers the secret and the forged token escalates',
      jwt.findings.some((f) => /guessable/i.test(f.title) && /accepted/i.test(f.title)),
      jwt.findings.map((f) => f.title).join(' | ') || 'no finding');
    check('jwt-weak-secret proves escalation against the original token',
      jwt.findings.some((f) => f.evidence?.originalTokenAccepted === false && f.evidence?.replayAccepted === true),
      JSON.stringify(jwt.findings[0]?.evidence || {}).slice(0, 160));

    /* ---------------------------------------------------------- exposure */
    const exposed = await run('exposed-debug-endpoints', { target: base });
    check('exposed-debug-endpoints finds the OpenAPI document',
      exposed.findings.some((f) => /swagger\.json/i.test(f.title)),
      exposed.findings.map((f) => f.title).join(' | ') || 'no finding');

    /* ------------------------------------------------------- client side */
    const client = await run('client-side-sink-audit', { target: base });
    check('client-side-sink-audit sees the DOM sink, the listener and the token',
      client.findings.some((f) => /DOM sink/i.test(f.title) && /message listener/i.test(f.title) && /web storage/i.test(f.title)),
      client.findings.map((f) => f.title).join(' | ') || 'no finding');

    /* ---------------------------------------------------------- verbose */
    const verbose = await run('api-verbose-errors', { target: base, params: { path: '/api/broken', param: 'id' } });
    check('api-verbose-errors flags the stack trace',
      verbose.findings.some((f) => /internal detail/i.test(f.title)),
      verbose.findings.map((f) => f.title).join(' | ') || 'no finding');

    /* ------------------------------------------------------- stored XSS */
    const stored = await run('stored-xss-review', {
      target: base,
      params: { postPath: '/api/Products/1/reviews', readPath: '/product-1', field: 'message' },
    });
    check('stored-xss-review reports live markup on the read path',
      stored.findings.some((f) => /Stored XSS/i.test(f.title)),
      stored.findings.map((f) => f.title).join(' | ') || 'no finding');

    /* ------------------------------------------------------ logic bugs */
    const coupon = await run('coupon-abuse', {
      target: base,
      params: { basketPath: '/rest/basket/1', applyPath: '/rest/basket/{id}/coupon/{code}', code: 'NEXUS10' },
    });
    check('coupon-abuse reports the second acceptance',
      coupon.findings.some((f) => /accepted twice/i.test(f.title)),
      coupon.findings.map((f) => f.title).join(' | ') || 'no finding');

    const negative = await run('negative-quantity', {
      target: base,
      params: { basketPath: '/rest/basket/1', itemTemplate: '/api/BasketItems/{id}', quantity: -100 },
    });
    check('negative-quantity reports the accepted negative line',
      negative.findings.some((f) => /negative quantity/i.test(f.title)),
      negative.findings.map((f) => f.title).join(' | ') || 'no finding');

    /* -------------------------------------------------------- WAF layer */
    const fingerprint = await run('waf-fingerprint', { target: base, params: { path: '/', param: 'q' } });
    check('waf-fingerprint records the soft block page',
      fingerprint.findings.some((f) => /Edge blocks a benign XSS probe|Edge fingerprint/i.test(f.title))
        || fingerprint.logs.some((line) => /blocked=true/i.test(line)),
      fingerprint.findings.map((f) => f.title).join(' | ') || 'log only');

    const ladder = await run('waf-bypass-ladder', {
      target: base,
      params: { protectedPath: '/admin', param: 'q', minBody: 50 },
    });
    check('waf-bypass-ladder walks the path ladder and finds the duplicate-slash bypass',
      ladder.requests >= 3 && ladder.logs.some((line) => /duplicate slash/i.test(line)),
      `${ladder.requests} request(s)`);
    check('waf-bypass-ladder never throws on a blocked baseline', Array.isArray(ladder.logs), `${ladder.logs.length} log line(s)`);

    /* --------------------------------------- every template stays loadable */
    check('the registry still loads every template after the additions', registry.list().length >= 93, `${registry.list().length}`);
  } finally {
    server.close();
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})();
