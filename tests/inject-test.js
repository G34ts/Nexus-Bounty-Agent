'use strict';

/**
 * Active probe tests.
 *
 * Proves the injector's detectors, not just its HTTP client: every family is
 * fired at a route that is deliberately vulnerable to that family, and each
 * assertion checks the finding's family and evidence. A second fixture covers
 * the two shapes that must never become findings: a benign page and a
 * 200-status WAF block page.
 *
 *   node tests/inject-test.js
 */

const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { runProbe, FAMILIES } = require('../lib/inject');

const ROOT = path.join(__dirname, '..');
const LAB_PORT = 8200 + Math.floor(Math.random() * 90);
const FIXTURE_PORT = LAB_PORT + 100;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-inject-'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => {
  if (ok) {
    passed += 1;
    console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
  } else {
    failures.push(name);
    console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
  }
};

const labBase = `http://127.0.0.1:${LAB_PORT}`;
const fixBase = `http://127.0.0.1:${FIXTURE_PORT}`;

function startLab() {
  const child = spawn(process.execPath, [path.join(__dirname, 'lab-server.js'), String(LAB_PORT)], {
    cwd: ROOT,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.log = '';
  child.stdout.on('data', (d) => (child.log += d));
  child.stderr.on('data', (d) => (child.log += d));
  return child;
}

/* A minimal negative fixture: 403 that flips to 200 on the right proxy header,
   a benign page, and a 200-status WAF block page. */
function startFixture() {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/forbidden') {
      const xff = String(req.headers['x-forwarded-for'] || '');
      const orig = String(req.headers['x-original-url'] || '');
      if (xff.startsWith('127.') || orig) {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        return res.end('<h1>admin console</h1>');
      }
      res.writeHead(403, { 'Content-Type': 'text/html' });
      return res.end('<h1>403 Forbidden</h1>');
    }
    if (url.pathname === '/waf') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end('<html><body>This page can\'t be displayed. Contact support for additional information. The incident ID is: 123456.</body></html>');
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<html><body><h1>hello</h1></body></html>');
  });
  return new Promise((resolve) => server.listen(FIXTURE_PORT, '127.0.0.1', () => resolve(server)));
}

async function waitFor(url) {
  for (let i = 0; i < 80; i += 1) {
    try {
      const res = await fetch(url);
      if (res.status) return;
    } catch (_) { /* not up */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`fixture did not boot: ${url}`);
}

function labTargets() {
  return [
    { url: `${labBase}/xss?q=test` },
    { url: `${labBase}/sqli?id=1` },
    { url: `${labBase}/lfi?file=readme.txt` },
    { url: `${labBase}/ping?host=127.0.0.1` },
    { url: `${labBase}/ssti?name=guest` },
    { url: `${labBase}/redirect?next=/` },
    { url: `${labBase}/crlf?next=/` },
    { url: `${labBase}/ssrf?url=http://example.com/` },
    { url: `${labBase}/cors/data` },
    { url: `${labBase}/reset` },
    { url: `${labBase}/jndi?q=hello` },
    { url: `${labBase}/jwt/admin`, jwtTokenUrl: `${labBase}/jwt/token?role=user` },
    { url: `${labBase}/nosql/login`, method: 'POST', contentType: 'application/json', body: JSON.stringify({ user: 'admin', pass: 'wrong' }) },
    { url: `${labBase}/graphql`, method: 'POST', contentType: 'application/json', body: JSON.stringify({ query: '{__typename}' }) },
    { url: `${labBase}/json/merge`, method: 'POST', contentType: 'application/json', body: JSON.stringify({ a: 1 }) },
    { url: `${labBase}/deser`, method: 'POST', contentType: 'application/octet-stream', body: 'hello' },
    { url: `${labBase}/xxe`, method: 'POST', contentType: 'application/xml', body: '<foo>hi</foo>' },
  ];
}

(async () => {
  const lab = startLab();
  const fixture = await startFixture();
  try {
    await waitFor(`${labBase}/`);
    await waitFor(`${fixBase}/benign`);

    /* ---- every family, one vulnerable route each ---- */
    const targets = labTargets().concat([{ url: `${fixBase}/forbidden` }]);
    const result = await runProbe({
      targets,
      families: 'all',
      maxRequests: 900,
      rateLimit: 0,
      perFamily: 5,
      log: () => {},
    });

    const byFamily = new Map();
    for (const hit of result.findings) {
      if (!byFamily.has(hit.family)) byFamily.set(hit.family, hit);
    }
    for (const family of FAMILIES) {
      const hit = byFamily.get(family);
      check(`family ${family} produces a finding`, Boolean(hit), hit ? `${hit.param || '(body)'} · ${hit.evidence.matched}` : 'no finding');
    }
    check('all findings carry a payload and evidence', result.findings.every((f) => f.payload && f.evidence), `${result.findings.length} findings`);

    /* ---- negative controls ---- */
    const benign = await runProbe({
      targets: [{ url: `${fixBase}/benign` }],
      families: 'all',
      maxRequests: 200,
      rateLimit: 0,
      perFamily: 3,
      log: () => {},
    });
    check('benign endpoint produces no findings', benign.findings.length === 0, `${benign.findings.length} findings`);

    const waf = await runProbe({
      targets: [{ url: `${fixBase}/waf?q=test` }],
      families: 'xss,sqli,lfi,cmdi',
      maxRequests: 60,
      rateLimit: 0,
      perFamily: 3,
      log: () => {},
    });
    check('200-status WAF block page is not reported as a finding', waf.findings.length === 0, `${waf.findings.length} findings`);

    /* ---- budget is a hard cap ---- */
    const capped = await runProbe({
      targets: labTargets(),
      families: 'all',
      maxRequests: 3,
      rateLimit: 0,
      perFamily: 5,
      log: () => {},
    });
    check('request budget is a hard cap', capped.requests <= 3, `${capped.requests} requests`);
  } catch (err) {
    failures.push(`harness: ${err.message}`);
    console.log(`  FAIL  harness: ${err.message}`);
  } finally {
    try { lab.kill('SIGTERM'); } catch (_) {}
    try { lab.kill('SIGKILL'); } catch (_) {}
    fixture.close();
    fs.rmSync(TMP, { recursive: true, force: true });
    console.log(`\n  ${passed} passed, ${failures.length} failed`);
    if (failures.length) process.exit(1);
  }
})();