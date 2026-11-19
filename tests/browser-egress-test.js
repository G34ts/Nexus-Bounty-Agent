'use strict';

/**
 * Browser egress.
 *
 * The claim is specific: a WAF that fingerprints the CLIENT refuses Node's
 * fetch and accepts a real browser. That is only worth believing if it is
 * demonstrated, so the fixture here blocks on a client signal and the test
 * asserts the SAME url fails directly and succeeds through the browser.
 *
 * Also asserts the limits: no framing headers, no cross-origin, bounded budget.
 */

const http = require('node:http');
const path = require('node:path');
const egress = require('../lib/browser-egress');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* ---- pure header policy ---- */
const { headers, dropped } = egress.allowedHeaders({
  Host: 'evil.test', 'Content-Length': '9', 'Transfer-Encoding': 'chunked',
  Cookie: 'a=1', 'X-Probe': 'yes', 'Sec-Fetch-Mode': 'cors',
});
check('framing headers are dropped', dropped.includes('Host') && dropped.includes('Content-Length') && dropped.includes('Transfer-Encoding'), dropped.join(','));
check('sec- headers are dropped (the browser owns them)', dropped.includes('Sec-Fetch-Mode'));
check('an ordinary probe header survives', headers['X-Probe'] === 'yes');

/* ---- a client that blocks non-browser traffic ---- */
const server = http.createServer((req, res) => {
  const ua = String(req.headers['user-agent'] || '');
  const isBrowser = /Mozilla\/5\.0/.test(ua) && String(req.headers['sec-fetch-mode'] || '') !== '';
  if (req.url === '/blocked' && !isBrowser) {
    res.writeHead(403, { 'content-type': 'text/html' });
    return res.end('<html><title>Just a moment...</title>Checking your browser</html>');
  }
  if (req.url.startsWith('/echo')) {
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, method: req.method, ua: ua.slice(0, 40), probe: req.headers['x-probe'] || null }));
  }
  if (req.url === '/redirect') {
    res.writeHead(302, { location: '/echo' });
    return res.end('');
  }
  res.writeHead(200, { 'content-type': 'text/html' });
  res.end('<html><body><h1>app</h1></body></html>');
});

(async () => {
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const origin = `http://127.0.0.1:${server.address().port}`;
  let session = null;

  try {
    /* Direct Node fetch is refused by the fixture. */
    const direct = await fetch(`${origin}/blocked`, { redirect: 'manual' });
    check('the fixture refuses a direct Node client', direct.status === 403, `HTTP ${direct.status}`);

    const browserMod = require('../lib/browser');
    const launch = browserMod.launch || browserMod.launchBrowser;
    if (typeof launch !== 'function') {
      console.log('  SKIP  no browser launcher; header policy already covered');
    } else {
      session = await egress.open({ launch, origin, waitMs: 600, maxRequests: 12 });
      check('browser egress opens', session.ok, session.error || '');
      if (session.ok) {
        const res = await session.http('/blocked');
        check('the SAME url succeeds through the browser', res.ok && res.status === 200, `HTTP ${res.status} ${String(res.body).slice(0, 40)}`);
        check('the response is labelled as browser egress', res.egress === 'browser');

        const echo = await session.http('/echo', { headers: { 'X-Probe': 'nexus' } });
        let parsed = {};
        try { parsed = JSON.parse(echo.body); } catch (_) { parsed = {}; }
        check('a custom probe header reaches the app', parsed.probe === 'nexus', JSON.stringify(parsed).slice(0, 90));
        check('the browser user-agent is what the app sees', /Mozilla\/5\.0/.test(parsed.ua || ''), parsed.ua);

        const post = await session.http('/echo', { method: 'POST', body: { a: 1 } });
        let pj = {};
        try { pj = JSON.parse(post.body); } catch (_) { pj = {}; }
        check('a JSON POST works through the browser', pj.method === 'POST', post.status);

        const cross = await session.http('https://example.com/x');
        check('a cross-origin probe is refused', !cross.ok && /cross-origin/.test(cross.error || ''), cross.error);

        const redir = await session.http('/redirect');
        check('a manual redirect is reported honestly, not as a fake 200',
          redir.opaque === true || (redir.status >= 300 && redir.status < 400) || redir.status === 0,
          `status=${redir.status} opaque=${redir.opaque}`);

        /* budget */
        for (let i = 0; i < 14; i += 1) await session.http('/echo');
        const over = await session.http('/echo');
        check('the egress budget is enforced', !over.ok && /budget/.test(over.error || ''), over.error);
      }
    }
  } catch (err) {
    check('browser egress harness', false, String(err.message || err).slice(0, 160));
  } finally {
    if (session && session.close) await session.close();
    server.close();
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})();