'use strict';

/**
 * NEXUS-BOUNTY :: family script tests
 * ---------------------------------------------------------------------------
 * The family scripts are the join between the payload forge and the active
 * probe. What is asserted here:
 *
 *   - every one of the 19 families is a declared script with an identity,
 *     a CWE, a payload count from the forge and a verifier;
 *   - a script with no verifier fails at boot instead of becoming a payload
 *     dump that reports noise;
 *   - the selector scores the right endpoint shape (ssrf does not run on an
 *     id-only parameter, bypass_403 needs a 403 baseline);
 *   - all 19 run end-to-end on the lab and each proves its class through the
 *     script layer, not just through the old probe path;
 *   - a WAF block page yields `blocked` rows and zero findings.
 */

const { spawn } = require('node:child_process');
const http = require('node:http');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const PORT = Number(process.env.FAMILY_LAB_PORT || 8133);
const LAB = path.join(__dirname, 'lab-server.js');

const scripts = require(path.join(ROOT, 'lib/scripts/family-scripts'));

const results = [];
let failures = 0;

function ok(name, detail = '') {
  results.push({ status: 'PASS', name });
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
}
function fail(name, detail = '') {
  failures += 1;
  results.push({ status: 'FAIL', name });
  console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
}
function assert(name, condition, detail) {
  condition ? ok(name, detail) : fail(name, detail);
}

function startLab() {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [LAB, String(PORT)], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`lab did not start: ${output.slice(0, 400)}`));
    }, 8000);
    child.stdout.on('data', (chunk) => {
      output += chunk.toString();
      if (output.includes('lab listening')) {
        clearTimeout(timer);
        resolve(child);
      }
    });
    child.stderr.on('data', (chunk) => { output += chunk.toString(); });
  });
}

const WAF_PORT = PORT + 1;
const wafBase = () => `http://127.0.0.1:${WAF_PORT}`;

function startWafFixture() {
  const server = http.createServer((req, res) => {
    const q = new URL(req.url, 'http://x').searchParams.get('q');
    /* The baseline carries the plain value; anything the probe injects is a
       block page, which is what a real edge looks like from the outside. */
    if (q === 'test') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end('<html><body><h1>hello</h1><p>baseline</p></body></html>');
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<html><body>This page can\'t be displayed. Contact support for additional information. The incident ID is: 123456.</body></html>');
  });
  return new Promise((resolve) => server.listen(WAF_PORT, '127.0.0.1', () => resolve(server)));
}

const labBase = () => `http://127.0.0.1:${PORT}`;
const LAB_TARGETS = () => ([
  { url: `${labBase()}/xss?q=test` },
  { url: `${labBase()}/sqli?id=1` },
  { url: `${labBase()}/lfi?file=readme.txt` },
  { url: `${labBase()}/ping?host=127.0.0.1` },
  { url: `${labBase()}/ssti?name=guest` },
  { url: `${labBase()}/redirect?next=/` },
  { url: `${labBase()}/crlf?next=/` },
  { url: `${labBase()}/ssrf?url=http://example.com/` },
  { url: `${labBase()}/metadata/instance?url=http://169.254.169.254/` },
  { url: `${labBase()}/cors/data` },
  { url: `${labBase()}/reset` },
  { url: `${labBase()}/jndi?q=hello` },
  { url: `${labBase()}/jwt/admin`, jwtTokenUrl: `${labBase()}/jwt/token?role=user` },
  { url: `${labBase()}/nosql/login`, method: 'POST', contentType: 'application/json', body: JSON.stringify({ user: 'admin', pass: 'wrong' }) },
  { url: `${labBase()}/graphql`, method: 'POST', contentType: 'application/json', body: JSON.stringify({ query: '{__typename}' }) },
  { url: `${labBase()}/json/merge`, method: 'POST', contentType: 'application/json', body: JSON.stringify({ a: 1 }) },
  { url: `${labBase()}/deser`, method: 'POST', contentType: 'application/octet-stream', body: 'hello' },
  { url: `${labBase()}/xxe`, method: 'POST', contentType: 'application/xml', body: '<foo>hi</foo>' },
  /* /private answers 403 without a trick, which is the precondition bypass_403
     scores on. */
  { url: `${labBase()}/private` },
]);

async function main() {
  console.log('\nunit: declarations');
  const list = scripts.list();
  assert('19 family scripts are declared', list.length === 19, String(list.length));
  assert('ids are unique', new Set(list.map((s) => s.id)).size === 19);
  assert('every script carries a CWE', list.every((s) => /^CWE-\d+$/.test(s.cwe)));
  assert('every script carries a verifier description', list.every((s) => s.verify && s.verify.length > 10));
  assert('every script pulls payloads from the forge', list.every((s) => s.payloads > 0), list.map((s) => `${s.id}:${s.payloads}`).join(' '));
  assert('template ids are namespaced', list.every((s) => s.templateId === `family:${s.id}`));
  assert('ten families declare an encoded retry', list.filter((s) => s.ladder).length === 10, list.filter((s) => s.ladder).map((s) => s.id).join(','));

  let missingVerifier = null;
  try {
    scripts.attachProbes({});
  } catch (err) {
    missingVerifier = err;
  }
  assert('a missing verifier fails at attach time', missingVerifier && /no verifier/.test(missingVerifier.message));

  console.log('\nunit: selector scoring');
  const { runProbe } = require(path.join(ROOT, 'lib/inject'));
  const byId = Object.fromEntries(scripts.list().map((s) => [s.id, s]));
  const idTarget = { url: 'http://x.test/item?id=1', method: 'GET', headers: {} };
  const urlTarget = { url: 'http://x.test/fetch?url=http%3A%2F%2Fa.test%2F', method: 'GET', headers: {} };
  const postJson = { url: 'http://x.test/api/login', method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"user":"a"}' };
  const forbidden = { url: 'http://x.test/admin', method: 'GET', headers: {} };
  assert('sqli scores an id parameter', byId.sqli.score(idTarget, { status: 200 }) > 0);
  assert('ssrf refuses an id-only parameter', byId.ssrf.score(idTarget, { status: 200 }) === 0);
  assert('ssrf scores a url parameter', byId.ssrf.score(urlTarget, { status: 200 }) > 0);
  assert('lfi refuses an id-only parameter', byId.lfi.score(idTarget, { status: 200 }) === 0);
  assert('nosqli needs a POST body', byId.nosqli.score(idTarget, { status: 200 }) === 0 && byId.nosqli.score(postJson, { status: 200 }) > 0);
  assert('bypass_403 needs a 403 baseline', byId.bypass_403.score(forbidden, { status: 200 }) === 0 && byId.bypass_403.score(forbidden, { status: 403 }) > 0);
  assert('cors runs everywhere', byId.cors.score(idTarget, { status: 200 }) > 0);

  console.log('\ne2e: 19 scripts against the lab');
  const lab = await startLab();
  try {
    const targets = LAB_TARGETS().map((target) => ({ headers: {}, ...target }));
    const report = await runProbe({
      targets,
      families: 'all',
      maxRequests: 900,
      rateLimit: 0,
      perFamily: 5,
    });
    assert('all 19 scripts report a row', report.scripts.length === 19, String(report.scripts.length));
    assert('every row has a status', report.scripts.every((row) => ['proven', 'blocked', 'no-signal', 'not-applicable', 'skipped', 'error'].includes(row.status)));
    const proven = report.scripts.filter((row) => row.status === 'proven');
    assert('every family proves its class', proven.length === 19, `${proven.length}/19 · ${report.scripts.filter((r) => r.status !== 'proven').map((r) => `${r.id}:${r.status}`).join(', ') || 'none missing'}`);
    assert('a finding carries its script identity', report.findings.every((hit) => hit.script && hit.templateId === `family:${hit.script}`));
    assert('findings carry a payload and evidence', report.findings.every((hit) => hit.payload && hit.evidence));
    assert('byStatus counts match the rows', report.counts.byStatus.proven === 19, JSON.stringify(report.counts.byStatus));

    console.log('\ne2e: WAF block page is a block, not a finding');
    const waf = await startWafFixture();
    try {
      const blocked = await runProbe({
        targets: [{ url: `${wafBase()}/portal?q=test`, headers: {} }],
        families: 'xss,sqli,cmdi,crlf',
        maxRequests: 40,
        rateLimit: 0,
      });
      assert('blocked families produce no findings', blocked.findings.length === 0);
      assert('blocked families report blocked', blocked.scripts.every((row) => row.status === 'blocked'), blocked.scripts.map((r) => `${r.id}:${r.status}`).join(', '));
    } finally {
      waf.close();
    }
  } finally {
    lab.kill();
  }

  console.log(`\n  ${results.filter((r) => r.status === 'PASS').length} passed, ${failures} failed`);
  if (failures) process.exitCode = 1;
}

main().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});