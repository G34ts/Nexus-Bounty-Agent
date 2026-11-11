'use strict';

/**
 * NEXUS-BOUNTY :: parameter-seeding test
 * ---------------------------------------------------------------------------
 * The real scan that motivated this file had 47 endpoints and two query
 * strings. Fourteen families reported "not applicable" and the operator read
 * it as a clean target. This test proves the fix:
 *
 *   - a parameterless GET endpoint is still tested for XSS and SSRF;
 *   - the seeded parameter is the family-shaped one (`q`, `url`), not a
 *     random string;
 *   - the finding endpoint carries the seeded parameter, so the operator can
 *     reproduce the request;
 *   - a static asset is not seeded.
 *
 * Run: node tests/inject-seed-test.js
 */

const http = require('node:http');
const { runProbe } = require('../lib/inject');
const familyScripts = require('../lib/scripts/family-scripts');

const results = [];
let failures = 0;
function ok(name, detail = '') {
  results.push('PASS');
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
}
function fail(name, detail = '') {
  failures += 1;
  results.push('FAIL');
  console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
}
function assert(name, condition, detail) {
  condition ? ok(name, detail) : fail(name, detail);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/search') {
    const q = url.searchParams.get('q');
    res.writeHead(200, { 'Content-Type': 'text/html' });
    return res.end(`<html><body><h1>search</h1><p>${q === null ? 'no query' : q}</p></body></html>`);
  }
  if (url.pathname === '/fetch') {
    const target = url.searchParams.get('url') || '';
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    if (/127\.0\.0\.1|localhost|2130706433|\[::1\]/i.test(target)) return res.end('[[LOOPBACK-REACHED]]');
    return res.end('fetched: ' + target);
  }
  if (url.pathname === '/app.js') {
    res.writeHead(200, { 'Content-Type': 'application/javascript' });
    return res.end('console.log(1)');
  }
  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end('<html><body>home</body></html>');
});

(async () => {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;

  console.log('\nunit: seed vocabulary');
  assert('xss has a q seed', familyScripts.SEEDS.xss.includes('q'));
  assert('ssrf has a url seed', familyScripts.SEEDS.ssrf.includes('url'));
  assert('a parameterless GET is seedable', familyScripts.seedable({ url: `${base}/news`, method: 'GET' }));
  assert('a static asset is not seedable', familyScripts.seedable({ url: `${base}/_next/static/chunks/a.js`, method: 'GET' }) === false);
  assert('a POST endpoint is not seedable', familyScripts.seedable({ url: `${base}/api`, method: 'POST' }) === false);

  console.log('\ne2e: parameterless endpoints get family-shaped seeds');
  const report = await runProbe({
    targets: [
      { url: `${base}/search`, headers: {} },
      { url: `${base}/fetch`, headers: {} },
      { url: `${base}/app.js`, headers: {} },
    ],
    families: 'xss,ssrf',
    maxRequests: 60,
    rateLimit: 0,
    perFamily: 4,
    seedTargets: 4,
  });

  const xss = report.scripts.find((row) => row.id === 'xss');
  const ssrf = report.scripts.find((row) => row.id === 'ssrf');
  assert('both families report a row', Boolean(xss && ssrf));
  assert('xss proves the parameterless page', xss?.status === 'proven', `${xss?.status} · ${xss?.note || ''}`);
  assert('xss endpoint carries the seeded q parameter', report.findings.some((hit) => hit.family === 'xss' && /[?&]q=/.test(hit.endpoint)), report.findings.find((hit) => hit.family === 'xss')?.endpoint || 'none');
  assert('ssrf proves the parameterless fetch page', ssrf?.status === 'proven', `${ssrf?.status} · ${ssrf?.note || ''}`);
  assert('ssrf endpoint carries the seeded url parameter', report.findings.some((hit) => hit.family === 'ssrf' && /[?&]url=/.test(hit.endpoint)), report.findings.find((hit) => hit.family === 'ssrf')?.endpoint || 'none');
  assert('no finding points at the static asset', report.findings.every((hit) => !hit.endpoint.includes('/app.js')));

  server.close();
  console.log(`\n  ${results.filter((r) => r === 'PASS').length} passed, ${failures} failed\n`);
  process.exitCode = failures ? 1 : 0;
})().catch((err) => {
  console.error(err.stack || err.message);
  server.close();
  process.exitCode = 1;
});