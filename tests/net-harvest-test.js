'use strict';

/**
 * Headless network harvest regression.
 *
 * Pure URL rules always run. The browser pass runs when a browser is available
 * and is skipped otherwise (CI without Chromium still gets the contract tests).
 *
 * Run: node tests/net-harvest-test.js
 */

const http = require('node:http');
const netHarvest = require('../lib/net-harvest');
const browserLauncher = require('../lib/browser');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

check('xhr/fetch/document are captured', netHarvest.captureable('https://x.test/api?a=1', 'xhr')
  && netHarvest.captureable('https://x.test/api?a=1', 'fetch')
  && netHarvest.captureable('https://x.test/page', 'document'));
check('static assets and scripts are not endpoints', !netHarvest.captureable('https://x.test/app.js', 'script')
  && !netHarvest.captureable('https://x.test/style.css', 'stylesheet')
  && !netHarvest.captureable('https://x.test/logo.png', 'image'));
check('challenge paths are dropped', !netHarvest.captureable('https://x.test/cdn-cgi/challenge', 'xhr'));
check('normalize strips the fragment', netHarvest.normalize('https://x.test/api?a=1#frag') === 'https://x.test/api?a=1');

(async () => {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`<!doctype html><html><body><script>
        fetch('/api/items?id=1');
        fetch('/api/users?role=admin');
        fetch('https://outside.invalid/steal');
      </script></body></html>`);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, path: url.pathname }));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}/`;

  try {
    const available = browserLauncher.available ? browserLauncher.available() : true;
    if (!available) {
      console.log('  SKIP  browser harvest (no browser available)');
    } else {
      const result = await netHarvest.harvest({
        urls: [base],
        launch: () => browserLauncher.launch(),
        allowUrl: (url) => { try { return new URL(url).hostname === '127.0.0.1'; } catch (_) { return false; } },
        maxPages: 1,
        maxRequests: 50,
        timeoutMs: 10_000,
        waitMs: 1500,
      });
      check('the browser pass runs', result.ok === true && !result.skipped, result.skipped || `${result.requests} request(s)`);
      check('it captures the XHR endpoints the HTML never links',
        result.endpoints.some((u) => u.includes('/api/items?id=1'))
        && result.endpoints.some((u) => u.includes('/api/users?role=admin')),
        JSON.stringify(result.endpoints));
      check('the scope gate drops the off-host request',
        !result.endpoints.some((u) => u.includes('outside.invalid')),
        JSON.stringify(result.endpoints));
    }
  } finally {
    server.close();
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exit(1);
});