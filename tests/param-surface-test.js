'use strict';

/**
 * Injectable-surface extraction.
 *
 * The measured problem: 3,329 crawled URLs on a live SPA, 4 with a query
 * parameter. The surface is in POST bodies, forms and GraphQL variables, not
 * in links. These assertions pin the extraction on both sides — it must find
 * the hidden parameters, and it must NOT invent points on a static page.
 */

const path = require('path');
const fs = require('node:fs');
const http = require('node:http');
const S = require('../lib/param-surface');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* ------------------------------------------------------------------ query */
const q = S.fromRequest({ url: 'https://t.test/search?q=abc&page=2', method: 'GET' });
check('query parameters are found', q.length === 2 && q.every((p) => p.in === 'query'), q.map((p) => p.param).join(','));
check('a csrf token is not an injection point',
  S.fromRequest({ url: 'https://t.test/x?_csrf=zz&q=1', method: 'GET' }).map((p) => p.param).join(',') === 'q');

/* -------------------------------------------------------------- json body */
const j = S.fromRequest({
  url: 'https://t.test/api/profile', method: 'POST', contentType: 'application/json',
  postData: JSON.stringify({ name: 'a', address: { city: 'b', zip: '123' }, tags: ['x'], _token: 'no' }),
});
check('nested JSON leaves are flattened with dotted paths',
  j.some((p) => p.param === 'address.city' && p.in === 'body-json'),
  j.map((p) => p.param).join(','));
check('array elements are addressable', j.some((p) => p.param === 'tags[0]'));
check('a token key inside the body is skipped', !j.some((p) => p.param === '_token'));
check('a JSON body on a GET is not treated as a body',
  S.fromRequest({ url: 'https://t.test/x', method: 'GET', postData: '{"a":1}', contentType: 'application/json' }).length === 0);

/* -------------------------------------------------------------- form body */
const f = S.fromRequest({
  url: 'https://t.test/login', method: 'POST', contentType: 'application/x-www-form-urlencoded',
  postData: 'username=alice&password=secret&csrf_token=zz',
});
check('urlencoded fields are found', f.length === 2 && f.every((p) => p.in === 'body-form'), f.map((p) => p.param).join(','));

/* ---------------------------------------------------------------- graphql */
const g = S.fromRequest({
  url: 'https://t.test/graphql', method: 'POST', contentType: 'application/json',
  postData: JSON.stringify({ operationName: 'UpdateUser', variables: { input: { id: 7, email: 'a@b.c' } }, query: 'mutation UpdateUser($input:UserInput!){updateUser(input:$input){id}}' }),
});
check('GraphQL variables are found with their dotted path',
  g.some((p) => p.param === 'input.email' && p.in === 'graphql-variables'), g.map((p) => p.param).join(','));
check('the operation name is preserved', g.every((p) => p.operation === 'UpdateUser'));
const gq = S.fromRequest({
  url: 'https://t.test/graphql', method: 'POST', contentType: 'application/json',
  postData: JSON.stringify({ query: '{ user(id:1){ email } }' }),
});
check('a variable-less GraphQL query still yields a point', gq.some((p) => p.in === 'graphql-query'));

/* --------------------------------------------------------------- path ids */
const pid = S.fromRequest({ url: 'https://t.test/api/orders/12345', method: 'GET' });
check('a numeric path segment is an IDOR point',
  pid.some((p) => p.in === 'numeric-id' && p.param === '/api/orders/{12345}'), JSON.stringify(pid.map((p) => p.param)));
check('a uuid path segment is recognised',
  S.fromRequest({ url: 'https://t.test/api/u/550e8400-e29b-41d4-a716-446655440000', method: 'GET' }).some((p) => p.in === 'uuid'));
check('a plain word segment is not an id',
  S.fromRequest({ url: 'https://t.test/api/orders/list', method: 'GET' }).length === 0);

/* ------------------------------------------------------------------- html */
const html = `<html><body>
<form action="/api/login" method="POST">
  <input name="username" type="text">
  <input name="password" type="password">
  <input name="_csrf" type="hidden" value="zz">
  <input type="submit" value="Go">
</form>
<form action="/search" method="GET"><input name="q" type="search"></form>
</body></html>`;
const hf = S.fromHtml(html, 'https://t.test/sign-in');
check('form fields are found even though the crawl never submitted them',
  hf.some((p) => p.param === 'username' && p.url === 'https://t.test/api/login' && p.method === 'POST'),
  hf.map((p) => `${p.method} ${p.url} ${p.param}`).join(' | '));
check('a GET form field becomes a query point', hf.some((p) => p.param === 'q' && p.in === 'query'));
check('hidden csrf and submit inputs are excluded', !hf.some((p) => ['_csrf', ''].includes(p.param)));
check('a page with no form yields nothing', S.fromHtml('<html><p>hi</p></html>', 'https://t.test/').length === 0);

/* -------------------------------------------------------------- next data */
const nd = S.nextDataRoutes('{"buildId":"abc123"}', 'https://t.test/news/story');
check('a Next.js data route is derived from the buildId',
  nd[0] === 'https://t.test/_next/data/abc123/news/story.json', nd[0]);
check('no buildId means no data route', S.nextDataRoutes('<html></html>', 'https://t.test/').length === 0);

/* ----------------------------------------------------------------- surface */
const built = S.surface({
  requests: [
    { url: 'https://t.test/api/profile', method: 'POST', contentType: 'application/json', postData: '{"name":"a"}' },
    { url: 'https://t.test/search?q=1', method: 'GET' },
    { url: 'https://evil.test/api', method: 'POST', contentType: 'application/json', postData: '{"x":1}' },
  ],
  pages: [{ url: 'https://t.test/sign-in', html }],
  allowUrl: (u) => String(u).includes('t.test'),
});
check('the scope gate drops out-of-scope points', !built.points.some((p) => p.url.includes('evil.test')));
check('surface counts every kind', built.counts.bodyJson >= 1 && built.counts.query >= 1 && built.counts.forms >= 2, JSON.stringify(built.counts));
check('probeable urls are listed', built.urls.length >= 3, built.urls.join(' | '));
check('duplicate points collapse', S.dedupe([...built.points, ...built.points]).length === built.points.length);
check('an empty input produces an empty surface', S.surface({}).points.length === 0);

/* ------------------------------------------------- real browser capture */
(async () => {
  const server = http.createServer((req, res) => {
    if (req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      return res.end(`<html><body>
        <form action="/api/login" method="POST"><input name="user" type="text"><input name="pass" type="password"></form>
        <script>
          fetch('/api/profile', {method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({displayName:'x',prefs:{theme:'dark'}})});
          fetch('/api/items?filter=abc');
        </script></body></html>`);
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;

  try {
    const { harvest } = require('../lib/net-harvest');
    const browserMod = require('../lib/browser');
    const launch = browserMod.launch || browserMod.launchBrowser;
    if (typeof launch !== 'function') {
      console.log('  SKIP  browser launcher unavailable — pure extraction already covered');
    } else {
      const out = await harvest({ urls: [base], launch, allowUrl: (u) => u.startsWith(base), maxPages: 1, waitMs: 1800 });
      check('the harvester returns a mined surface', Boolean(out.surface) && Array.isArray(out.surface.points), `points=${out.surface?.points?.length}`);
      check('a JSON body parameter invisible to a URL crawl is found',
        (out.surface?.points || []).some((p) => p.param === 'prefs.theme' && p.in === 'body-json'),
        (out.surface?.points || []).map((p) => `${p.in}:${p.param}`).join(' | '));
      check('the unsubmitted login form is found',
        (out.surface?.points || []).some((p) => p.param === 'user' && p.source === 'form'));
      check('captured requests carry method and body',
        (out.captured || []).some((r) => r.method === 'POST' && r.postData));
    }
  } catch (err) {
    check('browser harvest runs', false, String(err.message || err).slice(0, 140));
  } finally {
    server.close();
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})();