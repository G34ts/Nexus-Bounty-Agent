'use strict';

/**
 * WAF block handling, across every detection path.
 *
 * The live false positive was a boolean SQLi reported because a firewall blocked
 * one half of the comparison. The fix could have been three point-patches. It is
 * instead one shared classifier plus one rule, applied to both code paths that
 * produce findings:
 *
 *   lib/inject.js        the active probe (19 families)
 *   lib/scripts/engine.js the Script Library (49 templates)
 *
 * The rule: **a block is recognised by body or headers, never by status**, and a
 * block on the baseline disqualifies every comparison in that run.
 *
 * The second half of this file is the part that matters most: the same
 * classifier must NOT fire on a legitimate 403, because a 403 is the single most
 * common application answer in this subject matter and a bypass probe exists to
 * change one.
 */

const http = require('node:http');
const wafBlock = require('../lib/waf-block');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

function serve(handler) {
  return new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, '127.0.0.1', () => resolve({ server: s, port: s.address().port }));
  });
}
function close(server) {
  return new Promise((r) => { try { server.close(() => r()); } catch (_) { r(); } });
}

(async () => {
  console.log('\nclassifier - must recognise a block');

  const blocks = [
    ['DataDome JSON', { status: 403, body: '{"response":"block"}', headers: {} }],
    ['JSON blocked', { status: 403, body: '{"response":"blocked"}', headers: {} }],
    ['Cloudflare', { status: 503, body: '<html>Just a moment...</html>', headers: {} }],
    ['Cloudflare attention', { status: 403, body: '<title>Attention Required! | Cloudflare</title>', headers: {} }],
    ['prose block', { status: 403, body: '<p>Your request was blocked by our security policy</p>', headers: {} }],
    ['access denied by', { status: 403, body: 'Access Denied by security policy', headers: {} }],
    ['akamai', { status: 403, body: '<html>Access Denied</html>', headers: { 'x-akamai-transformed': '9-0' } }],
    ['datadome header', { status: 403, body: '<html>nope</html>', headers: { 'x-datadome': 'protected' } }],
    ['cf-mitigated', { status: 403, body: '<html>x</html>', headers: { 'cf-mitigated': 'challenge' } }],
    ['server header', { status: 403, body: '<html>x</html>', headers: { server: 'Web Application Firewall' } }],
  ];
  for (const [label, res] of blocks) {
    check(`recognises ${label}`, wafBlock.isBlocked(res) === true);
  }

  console.log('\nclassifier - must NOT fire on a legitimate answer');

  const clean = [
    ['plain 200', { status: 200, body: '<html>hello</html>', headers: {} }],
    ['app 403', { status: 403, body: '<html>403 Forbidden</html>', headers: {} }],
    ['app 401', { status: 401, body: '{"error":"unauthorized"}', headers: {} }],
    ['app 404', { status: 404, body: 'Not Found', headers: {} }],
    ['app 500', { status: 500, body: 'Internal Server Error', headers: {} }],
    ['json error', { status: 400, body: '{"error":"invalid input"}', headers: {} }],
    /* The JSON authorization denial. `{"error":"forbidden"}` is the single most
       common app answer for a protected route, and it used to be classified as a
       WAF block - which silently suppressed genuine findings whose control
       request got a 403. Measured: jwt-weak-secret's escalation proof was thrown
       away because its 403 control body matched the block signature. */
    ['json 403 forbidden', { status: 403, body: '{"error":"forbidden"}', headers: {} }],
    ['json access_denied', { status: 403, body: '{"error":"access_denied"}', headers: {} }],
    ['login page', { status: 200, body: '<form>sign in</form>', headers: {} }],
  ];
  for (const [label, res] of clean) {
    check(`does not fire on ${label}`, wafBlock.isBlocked(res) === false);
  }

  /* The one that matters: a 403 with a tiny body is an application answer, not a
     block. Treating it as a block made the bypass family skip its own baseline. */
  check('a small 403 is not a block',
    wafBlock.isBlocked({ status: 403, body: 'Forbidden', headers: {} }) === false);

  console.log('\nreason reporting');

  check('a reason names the matched body text',
    /body matched/.test(wafBlock.blockReason({ status: 403, body: '{"response":"block"}', headers: {} })));
  check('a clean response has no reason',
    wafBlock.blockReason({ status: 200, body: 'ok', headers: {} }) === '');

  /* ---------------------------------------------------------------- *
   * both code paths use the same classifier
   * ---------------------------------------------------------------- */
  console.log('\nboth paths share one definition');

  const fs = require('node:fs');
  const path = require('node:path');
  const injectSrc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'inject.js'), 'utf8');
  const engineSrc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'scripts', 'engine.js'), 'utf8');

  check('the probe imports the shared classifier', /require\('\.\/waf-block'\)/.test(injectSrc));
  check('the engine imports the shared classifier', /require\('\.\.\/waf-block'\)/.test(engineSrc));
  check('the probe no longer defines its own signature list',
    !/const WAF_BLOCK = \//.test(injectSrc));
  check('the engine attaches a block verdict to every response',
    /shaped\.blocked = wafBlock\.isBlocked/.test(engineSrc));
  check('the engine taints a run whose baseline was blocked',
    /baselineBlocked/.test(engineSrc));

  /* ---------------------------------------------------------------- *
   * engine behaviour: block-backed findings are refused
   * ---------------------------------------------------------------- */
  console.log('\nScript Library: a blocked baseline disqualifies the run');

  const engine = require('../lib/scripts/engine');

  /* Baseline is a WAF block; a variant route answers 200. The old engine
     reported a 403 bypass of a page that was never protected. */
  const blockedBase = await serve((req, res) => {
    if (req.url === '/admin') {
      res.writeHead(403, { 'Content-Type': 'text/html' });
      return res.end('<html>Access blocked by security policy</html>');
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<html>admin console</html>');
  });
  const tainted = await engine.runScript('403-bypass', {
    target: `http://127.0.0.1:${blockedBase.port}/admin`,
    params: { path: '/admin' }, maxRequests: 40, runTimeoutMs: 15000,
  });
  check('a WAF-blocked baseline produces no bypass finding', tainted.findings.length === 0,
    `${tainted.findings.length} finding(s)`);

  /* A real application 403 that a header bypasses must still be reported. */
  const realBase = await serve((req, res) => {
    if (String(req.headers['x-original-url'] || '') === '/admin') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end('<html>admin console dashboard</html>');
    }
    res.writeHead(403, { 'Content-Type': 'text/html' });
    res.end('<html>403 Forbidden</html>');
  });
  const genuine = await engine.runScript('403-bypass', {
    target: `http://127.0.0.1:${realBase.port}/admin`,
    params: { path: '/admin' }, maxRequests: 40, runTimeoutMs: 15000,
  });
  check('a genuine 403 bypass is still reported', genuine.findings.length === 1,
    genuine.findings.map((f) => f.title).join(',') || 'none');

  await close(blockedBase.server);
  await close(realBase.server);

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exit(1);
})();