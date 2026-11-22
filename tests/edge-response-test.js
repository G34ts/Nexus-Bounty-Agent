'use strict';

/**
 * NEXUS-BOUNTY :: edge-response regression test
 * ---------------------------------------------------------------------------
 * Offline. Every fixture here is a sanitized copy of a response shape that was
 * recorded in a real run and then triaged by hand (docs/ - triage of the
 * 2026-11-22 scans). No live host is contacted and none of these bodies is a
 * payload: they are the *answers* the scanner had to learn to read.
 *
 * Each case is one way the same failure came back:
 *
 *   - Akamai answers `200` with a "Sorry! Access denied" page. The classifier
 *     missed it, so two denial pages compared as identical content
 *     (api-auth-missing) and an HTML denial read as an accepted coupon.
 *   - The PDF's length-only baseline would suppress a normal page that happens
 *     to be the same size. Size alone is not a block.
 *   - A site-wide off-host bounce (wolt.com /search -> /en/search, 8x8 SSO) is
 *     not an open redirect: the payload host was never in the Location.
 *
 * Both directions are asserted. A gate that suppresses everything passes a
 * one-directional test and is as broken as one that suppresses nothing.
 *
 *   node tests/edge-response-test.js
 */

const http = require('node:http');
const wafBlock = require('../lib/waf-block');
const wafDetect = require('../lib/waf-detect');
const triage = require('../lib/triage');
const engine = require('../lib/scripts/engine');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

/* Recorded shape, sanitized: vendor error template, HTTP 200, ~4.8 KB. */
const EDGE_DENIAL = [
  '<!DOCTYPE html>', '<html lang="en">', '<head>', '    <meta charset="UTF-8">',
  '    <title>Sorry! Access denied</title>', '    <style>', '        body { background-color: #f0f0f0; }',
  '        .error-page { width: 640px; margin: 130px auto 0 }', '    </style>', '</head>',
  '<body><div class="error-page"><div class="contents"><p>Sorry, you do not have permission to access this page.</p></div></div></body>',
  '</html>',
].join('\n');

const APP_PAGE = '<!DOCTYPE html><html><head><title>Dashboard</title></head><body><div class="panel">account overview</div></body></html>';
/* Deliberately the same byte length as the denial page: this is the case the
   PDF's +/-5% length rule would have closed as a block. */
const SAME_SIZE_APP = APP_PAGE.padEnd(EDGE_DENIAL.length, ' ');

function serve(handler) {
  return new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, '127.0.0.1', () => resolve({ server: s, base: `http://127.0.0.1:${s.address().port}` }));
  });
}
const close = (server) => new Promise((r) => { try { server.close(() => r()); } catch (_) { r(); } });

(async () => {
  /* ------------------------------------------------------- classifier */

  console.log('\nclassifier: the recorded edge denial is a block');
  check('the soft-200 denial page is recognised',
    wafBlock.isBlocked({ status: 200, body: EDGE_DENIAL, headers: { 'content-type': 'text/html' } }) === true);
  check('the reason names the denial', /denial page/i.test(wafBlock.blockReason({ status: 200, body: EDGE_DENIAL })),
    wafBlock.blockReason({ status: 200, body: EDGE_DENIAL }));
  const reach = wafDetect.classify({ status: 200, body: EDGE_DENIAL, headers: {} });
  check('the request is not said to have reached the app', reach.reached === false, `${reach.kind}:${reach.id}`);
  check('the triage gate closes a finding measured on it',
    triage.triage({ severity: 'High', confidence: 'confirmed', endpoint: 'https://t.example/rest/basket/1', status: 200, evidence: { sample: EDGE_DENIAL } }, { templateId: 'coupon-abuse' }).triage === 'closed:no-app-response:challenge',
    triage.triage({ severity: 'High', confidence: 'confirmed', endpoint: 'https://t.example/x', status: 200, evidence: { sample: EDGE_DENIAL } }, { templateId: 'coupon-abuse' }).triage);

  console.log('classifier: legitimate answers are not blocks');
  check('an app page the same size as the denial page is not a block',
    wafBlock.isBlocked({ status: 200, body: SAME_SIZE_APP, headers: { 'content-type': 'text/html' } }) === false,
    `${SAME_SIZE_APP.length} B`);
  check('and the app reach classifier agrees', wafDetect.classify({ status: 200, body: SAME_SIZE_APP }).reached === true);
  check('a documentation page that mentions a captcha is not a block',
    wafBlock.isBlocked({ status: 200, body: '<title>Errors</title><p>Some browsers show a captcha during login.</p>', headers: {} }) === false);
  check('a login page that mentions its security policy is not a block',
    wafBlock.isBlocked({ status: 200, body: '<html><form>Sign in. Our security policy applies.</form></html>', headers: {} }) === false);
  check('an application JSON 403 is not a block',
    wafBlock.isBlocked({ status: 403, body: '{"error":"forbidden"}', headers: { 'content-type': 'application/json' } }) === false);
  check('a real interactive captcha wall still blocks',
    wafBlock.isBlocked({ status: 403, body: '<p>Please solve the captcha to continue</p>', headers: {} }) === true);
  check('the Cloudflare interstitial still blocks',
    wafDetect.classify({ status: 503, body: '<html>Just a moment...</html>' }).reached === false);

  /* ------------------------------------------------------ engine paths */

  /* One fixture per scenario, so a failure names the shape that broke. */
  const edge = await serve((req, res) => {
    /* Every route the app has answers with the edge page: this is what a
       soft-200 WAF does to a scanner with no session. */
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(EDGE_DENIAL);
  });
  const real = await serve((req, res) => {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/rest/basket/1') {
      const total = Number(req.headers['x-step'] || 0);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ data: { total: total || 40 } }));
    }
    if (url.pathname.startsWith('/rest/basket/1/coupon/')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end('{"status":"applied"}');
    }
    if (url.pathname === '/api/me') {
      /* A genuinely protected endpoint: the anonymous caller is refused. */
      const anon = !req.headers.cookie && !req.headers.authorization;
      res.writeHead(anon ? 401 : 200, { 'Content-Type': 'application/json' });
      return res.end(anon ? '{"error":"unauthorized"}' : '{"id":1,"email":"a@b.c"}');
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(APP_PAGE);
  });

  const run = (id, input) => engine.runScript(id, { maxRequests: 40, runTimeoutMs: 15000, ...input });

  console.log('\ncoupon-abuse: an HTML denial is not an accepted coupon');
  const edgeCoupon = await run('coupon-abuse', {
    target: edge.base, params: { basketPath: '/rest/basket/1', applyPath: '/rest/basket/{id}/coupon/{code}', code: 'NEXUS10' },
  });
  check('no finding from two denial pages', edgeCoupon.findings.length === 0,
    edgeCoupon.findings.map((f) => f.title).join(' | ') || 'none');
  check('the log says the edge answered', edgeCoupon.logs.some((l) => /edge answered|edge, not the app|blocked by the edge/i.test(l)),
    edgeCoupon.logs.slice(-2).join(' | '));

  const realCoupon = await run('coupon-abuse', {
    target: real.base, params: { basketPath: '/rest/basket/1', applyPath: '/rest/basket/{id}/coupon/{code}', code: 'NEXUS10' },
  });
  check('a real second acceptance with a readable total is still reported',
    realCoupon.findings.some((f) => /accepted twice/i.test(f.title)),
    realCoupon.findings.map((f) => f.title).join(' | ') || 'none');

  console.log('\napi-auth-missing: two identical denials are not "no auth"');
  const edgeAuth = await run('api-auth-missing', { target: edge.base, params: { path: '/api/me' } });
  check('no finding when both requests were answered by the edge', edgeAuth.findings.length === 0,
    edgeAuth.findings.map((f) => f.title).join(' | ') || 'none');
  const realAuth = await run('api-auth-missing', { target: real.base, params: { path: '/api/me' } });
  check('a real anonymous 401 is still the control working', realAuth.findings.length === 0,
    realAuth.findings.map((f) => f.title).join(' | ') || 'none');

  /* An endpoint that genuinely answers anonymously must still be reported:
     the gate is not allowed to become a false-negative machine. */
  const open = await serve((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"id":7,"email":"x@y.z","role":"user","balance":12}');
  });
  const openAuth = await run('api-auth-missing', { target: open.base, params: { path: '/api/me' } });
  check('an endpoint that answers account data anonymously is still reported',
    openAuth.findings.some((f) => /without authentication/i.test(f.title)),
    openAuth.findings.map((f) => f.title).join(' | ') || 'none');

  await close(edge.server); await close(real.server); await close(open.server);

  /* ------------------------------------------------- open-redirect shape */

  /* A site-wide bounce: every path answers 302 to a fixed host, whatever the
     parameter says. This is the recorded wolt.com/8x8 shape. */
  const bounce = await serve((req, res) => {
    res.writeHead(302, { Location: 'https://sso.provider.example/login?continue=%2F' });
    res.end();
  });
  const redirect = require('../lib/scripts/templates/open-redirect');
  const runTemplate = (base, payload) => engine.runTemplate(redirect, {
    target: `${base}/search`, params: { path: '/search', param: 'next', payload }, maxRequests: 20, runTimeoutMs: 15000,
  });
  const offHost = await runTemplate(bounce.base, 'https://nexus-probe.example/landing');
  check('a redirect to a host the payload never named is not an open redirect',
    offHost.findings.length === 0, offHost.findings.map((f) => f.evidence?.destination).join(' | ') || 'none');

  /* The same endpoint, once it honours the parameter: reported, and the
     destination is the payload host. */
  const honoured = await serve((req, res) => {
    const url = new URL(req.url, 'http://x');
    const next = url.searchParams.get('next') || '';
    if (next.startsWith('http')) { res.writeHead(302, { Location: next }); return res.end(); }
    res.writeHead(302, { Location: '/home' });
    res.end();
  });
  const realRedirect = await runTemplate(honoured.base, 'https://nexus-probe.example/landing');
  check('an honoured parameter is still reported',
    realRedirect.findings.some((f) => /Open redirect/i.test(f.title)),
    realRedirect.findings.map((f) => f.title).join(' | ') || 'none');
  check('and it names the payload host as the destination',
    realRedirect.findings.every((f) => String(f.evidence?.destination || '').includes('nexus-probe.example')));

  await close(bounce.server); await close(honoured.server);

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exit(1);
})();