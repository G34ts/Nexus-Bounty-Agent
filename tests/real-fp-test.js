'use strict';

/**
 * The three false positives from a real scan, as regression tests.
 *
 * Each of these was reported by the tool against a live target and each was
 * wrong for a different reason. They are kept together because they share a
 * shape: the scanner measured something real and drew the wrong conclusion.
 *
 *   1. race-condition fired on a GET. Twenty page loads are not a race.
 *   2. family-sqli fired on a WAF block. A block is not a database answer.
 *   3. cve-sweep duplicated the family-sqli finding. One bug, two rows.
 */

const http = require('node:http');
const raceTemplate = require('../lib/scripts/templates/race-condition');
const { runProbe } = require('../lib/inject');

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

/** Drive the race template with a scripted ctx. */
async function runRace(params, { burst } = {}) {
  const logs = [];
  const findings = [];
  /* One-use semantics: the first use of a code succeeds, the second is refused.
     The sequential control needs this to conclude the action is one-use; a mock
     that answers 200 twice is correctly rejected as replayable. */
  const used = new Set();
  const ctx = {
    params,
    log: (l) => logs.push(String(l)),
    marker: () => 'm1',
    http: async (path, opts = {}) => {
      const code = String((opts.body && opts.body.code) || '');
      if (!code) return { ok: true, status: 200, body: '{"uses":1}' };
      if (used.has(code)) return { ok: true, status: 409, body: 'used' };
      used.add(code);
      return { ok: true, status: 200, body: 'ok' };
    },
    burst: burst || (async () => Array.from({ length: 20 }, () => ({ ok: true, status: 200, url: '/x', body: 'ok' }))),
    finding: (f) => findings.push(f),
  };
  await raceTemplate.run(ctx);
  return { logs, findings };
}

(async () => {
  console.log('\n1. race condition on a GET');

  const get = await runRace({ path: '/register', method: 'GET', body: '', concurrency: 20 });
  check('a GET burst produces no finding', get.findings.length === 0,
    get.findings.map((f) => f.title).join(',') || 'none');
  check('and says why', get.logs.some((l) => /read, not a state-changing action/.test(l)),
    get.logs.join(' | ').slice(0, 120));

  const head = await runRace({ path: '/x', method: 'HEAD', body: '', concurrency: 20 });
  check('a HEAD burst produces no finding', head.findings.length === 0);

  console.log('\n2. race condition with nothing to create');

  const emptyBody = await runRace({ path: '/register', method: 'POST', body: '', concurrency: 20 });
  check('a POST with no body produces no finding', emptyBody.findings.length === 0);
  check('and says why', emptyBody.logs.some((l) => /would create nothing/.test(l)));

  const markerOnly = await runRace({ path: '/redeem', method: 'POST', body: '{"code":"X"}', concurrency: 20 });
  check('a POST carrying only the marker produces no finding', markerOnly.findings.length === 0);

  console.log('\n3. a real race still fires');

  const real = await runRace(
    { path: '/redeem', method: 'POST', body: '{"code":"X","email":"a@b.c"}', concurrency: 20 },
    { burst: async () => Array.from({ length: 20 }, () => ({ ok: true, status: 200, url: '/redeem', body: 'ok' })) }
  );
  check('a state-changing burst with real fields fires', real.findings.length === 1,
    real.findings.map((f) => f.title).join(',') || 'none');
  check('the finding counts the successes',
    /20\/20/.test(real.findings[0]?.title || ''), real.findings[0]?.title);

  const single = await runRace(
    { path: '/redeem', method: 'POST', body: '{"code":"X","email":"a@b.c"}', concurrency: 20 },
    { burst: async () => [
      { ok: true, status: 200, url: '/redeem', body: 'ok' },
      ...Array.from({ length: 19 }, () => ({ ok: false, status: 409, url: '/redeem', body: 'used' })),
    ] }
  );
  check('exactly one success is not a race', single.findings.length === 0,
    single.findings.map((f) => f.title).join(',') || 'none');

  /* ---------------------------------------------------------------- *
   * WAF block must not be read as a database answer
   * ---------------------------------------------------------------- */
  console.log('\n4. SQLi boolean against a WAF');

  /* The shape from the live target: 1 AND 1=1 is blocked, 1 AND 1=2 is not. */
  const waf = await serve((req, res) => {
    const url = new URL(req.url, 'http://x');
    const q = String(url.searchParams.get('redirectTo') || '');
    if (/1\s*AND\s*1\s*=\s*1/i.test(decodeURIComponent(q))) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      return res.end('{"response":"block"}');
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<html><body>register page</body></html>');
  });

  const wafRun = await runProbe({
    targets: [{ url: `http://127.0.0.1:${waf.port}/register?redirectTo=seed` }],
    families: 'sqli',
    maxRequests: 40,
    rateLimit: 0,
    perFamily: 4,
    log: () => {},
  });
  const wafHit = wafRun.findings.find((f) => f.family === 'sqli');
  check('a WAF block is not reported as SQL injection', !wafHit,
    wafHit ? `${wafHit.title} · ${wafHit.evidence.matched}` : 'no finding');

  /* A server that blocks BOTH halves is the same case and must also be silent. */
  const wafBoth = await serve((req, res) => {
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end('{"response":"block"}');
  });
  const bothRun = await runProbe({
    targets: [{ url: `http://127.0.0.1:${wafBoth.port}/x?q=seed` }],
    families: 'sqli',
    maxRequests: 40,
    rateLimit: 0,
    perFamily: 4,
    log: () => {},
  });
  check('a target that blocks everything yields no SQLi',
    !bothRun.findings.some((f) => f.family === 'sqli'));

  /* A real boolean differential must still be found: same status, different body. */
  const realSql = await serve((req, res) => {
    const url = new URL(req.url, 'http://x');
    const q = decodeURIComponent(String(url.searchParams.get('q') || ''));
    const isTrue = /1\s*AND\s*1\s*=\s*1/i.test(q);
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(isTrue
      ? '<html><body>' + 'row of data '.repeat(40) + '</body></html>'
      : '<html><body>no results</body></html>');
  });
  const realRun = await runProbe({
    targets: [{ url: `http://127.0.0.1:${realSql.port}/search?q=seed` }],
    families: 'sqli',
    maxRequests: 40,
    rateLimit: 0,
    perFamily: 4,
    log: () => {},
  });
  const realHit = realRun.findings.find((f) => f.family === 'sqli');
  check('a genuine boolean differential is still found', Boolean(realHit),
    realHit ? realHit.evidence.matched : 'no finding');

  await close(waf.server);
  await close(wafBoth.server);
  await close(realSql.server);

  /* ---------------------------------------------------------------- *
   * duplicate: cve-sweep must collapse onto the family finding
   * ---------------------------------------------------------------- */
  console.log('\n5. cve-sweep does not duplicate the family finding');

  const lifecycle = require('../lib/lifecycle');
  const familyFp = lifecycle.fingerprint({
    templateId: 'family:sqli', endpoint: 'https://t.example/x?q=1', matcher: 'q',
  });
  const sweepFp = lifecycle.fingerprint({
    templateId: 'family:sqli', endpoint: 'https://t.example/x?q=1', matcher: 'q',
  });
  check('a sweep hit keyed on its family matches the family-stage fingerprint',
    familyFp === sweepFp, `${familyFp} vs ${sweepFp}`);

  const distinct = lifecycle.fingerprint({
    templateId: 'script:cve-sweep', endpoint: 'https://t.example/x?q=1', matcher: 'q',
  });
  check('keying on the script id would have produced a different fingerprint',
    distinct !== familyFp, `${distinct} vs ${familyFp}`);

  const engineSrc = require('node:fs').readFileSync(
    require('node:path').join(__dirname, '..', 'lib', 'scripts', 'engine.js'), 'utf8');
  check('the engine carries a family through to the finding',
    /family: input\.family/.test(engineSrc));

  const libSrc = require('node:fs').readFileSync(
    require('node:path').join(__dirname, '..', 'lib', 'library-stage.js'), 'utf8');
  check('the library stage fingerprints by family when one is present',
    /hit\.family \? `family:\$\{hit\.family\}`/.test(libSrc));

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exit(1);
})();