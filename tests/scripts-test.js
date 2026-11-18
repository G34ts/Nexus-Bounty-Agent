'use strict';

/**
 * NEXUS-BOUNTY :: script library test
 * ---------------------------------------------------------------------------
 * Boots the vulnerability lab, runs every template against the matching
 * fixture, and fails if any template stops proving its class. This is the test
 * that keeps the library from rotting into a museum of strings: a template
 * that no longer fires on the lab is a template that should be fixed or
 * removed before it is used on a real target.
 *
 * Also covers the scope guard and the script_runs persistence methods.
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const PORT = Number(process.env.SCRIPT_LAB_PORT || 8131);
const BASE = `http://127.0.0.1:${PORT}`;
const LAB = path.join(__dirname, 'lab-server.js');

const results = [];
let failures = 0;

function ok(name, detail = '') {
  results.push({ status: 'PASS', name, detail });
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
}
function fail(name, detail = '') {
  failures += 1;
  results.push({ status: 'FAIL', name, detail });
  console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
}
function assert(name, cond, detail) {
  cond ? ok(name, detail) : fail(name, detail);
}
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const CASES = [
  ['security-headers', '/', {}],
  ['exposed-files', '/', {}],
  ['directory-listing', '/', {}],
  ['source-map-exposure', '/dashboard', { path: '/dashboard' }],
  ['api-key-leak', '/dashboard', { path: '/dashboard' }],
  ['clickjacking', '/', {}],
  ['403-bypass', '/private', { path: '/private' }],
  ['http-method-tamper', '/methods', { path: '/methods' }],
  ['cors-misconfig', '/cors/data', { path: '/cors/data' }],
  ['open-redirect', '/redirect', {}],
  ['host-header-injection', '/reset', {}],
  ['cache-poisoning', '/cached', { path: '/cached' }],
  ['xss-reflect', '/xss', {}],
  ['unicode-normalization-bypass', '/norm', { path: '/norm' }],
  ['hpp-parser-differential', '/hpp', { path: '/hpp' }],
  ['workflow-step-skip', '/checkout/complete', {}],
  ['json-duplicate-key', '/api/dup-profile', {}],
  ['null-byte-truncation', '/download', {}],
  ['crlf-injection', '/crlf', {}],
  ['sqli-error', '/sqli', {}],
  ['sqli-boolean', '/sqli', {}],
  ['sqli-time', '/sqli', { delayMs: 1200 }],
  ['lfi-traversal', '/lfi', {}],
  ['cmd-injection', '/ping', {}],
  ['ssti', '/ssti', {}],
  ['ssrf-internal', '/ssrf', {}],
  ['xxe', '/xxe', {}],
  ['nosql-injection', '/nosql/login', {}],
  ['graphql-introspection', '/graphql', {}],
  ['jwt-none', '/jwt/token', {}],
  ['deserialization-detect', '/deser', {}],
  ['prototype-pollution', '/json/merge', {}],
  ['idor-numeric', '/api/reports/', {}],
  /* The race fixture must carry a real state-changing body: a POST with only
     the marker creates nothing, so a burst proves nothing and the template now
     refuses it (correctly - that refusal is what stopped a /register page being
     reported as a 20/20 race). */
  ['race-condition', '/redeem', { method: 'POST', body: '{"code":"NEXUS-RACE","email":"race@lab.test"}' }],
  ['default-creds', '/login', {}],
  ['cache-deception', '/account', {}],
  ['oauth-redirect', '/oauth/authorize', {}],
  ['mass-assignment', '/api/profile', {}],
  ['jwt-kid', '/jwt/token-kid', {}],
  ['graphql-bola', '/graphql/bola', {}],
  ['upload-stored-xss', '/upload', {}],
  ['reset-poisoning', '/forgot', {}],
  ['nextjs-middleware-bypass', '/admin/dashboard', {}],
  ['price-manipulation', '/api/cart', {}],
    /* second-generation advanced set */
    ['jwt-alg-confusion', '/jwt-rs/token', {}],
    ['oauth-state-missing', '/oauth/authorize2', {}],
    ['graphql-suggestions', '/graphql-locked', {}],
    ['secret-in-js', '/deep/', { path: '/deep/' }],
    ['email-html-injection', '/api/email/name', {}],
    ['csrf-token-absent', '/api/csrf/profile', {}],
    /* third-generation hardening set: each has a lab fixture that is genuinely
       exposed AND a control the template must respect */
    ['http-verbs-allowed', '/methods', { path: '/methods' }],
    ['sensitive-path-probe', '/', { path: '/' }],
    ['exposed-env-file', '/', { path: '/' }],
    /* /api/csrf/profile sets `lab_session=alice; Path=/; HttpOnly` — Secure and
       SameSite absent, which is exactly the finding. Pointing it at `/` tested
       a route that sets no cookie at all, so the template was right and the
       case was wrong. */
    ['cookie-attribute-audit', '/api/csrf/profile', { path: '/api/csrf/profile' }],
  ];

function startLab() {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [LAB, String(PORT)], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`lab did not start: ${output.slice(0, 500)}`));
    }, 8000);
    child.stdout.on('data', (chunk) => {
      output += chunk.toString();
      if (output.includes('lab listening')) {
        clearTimeout(timer);
        resolve(child);
      }
    });
    child.stderr.on('data', (chunk) => { output += chunk.toString(); });
    child.on('exit', (code) => {
      if (code !== 0) reject(new Error(`lab exited ${code}: ${output.slice(0, 500)}`));
    });
  });
}

(async () => {
  console.log('\nNEXUS script library test\n');

  const registry = require('../lib/scripts/registry');
  const templates = registry.list();
  assert('registry loads every template', templates.length >= 25, `${templates.length} templates`);
  assert('template ids are unique', new Set(templates.map((t) => t.id)).size === templates.length);
  assert('every template has a runnable description', templates.every((t) => t.description.length > 40));
  assert('categories are populated', registry.categories().length >= 5, `${registry.categories().length} categories`);
  assert('intrusive templates are marked', templates.filter((t) => t.intrusive).length >= 4, `${templates.filter((t) => t.intrusive).length} intrusive`);

  const guard = require('../lib/scripts/guard');
  /* An enforced program scope (config/scope-targets.json) outranks the lab
     allowlist in config/scope.json. On an operator machine with a real
     engagement imported, every lab assertion would fail for the RIGHT reason -
     the guard refusing a host that is not in the contracted scope. Detect that
     and assert the enforcement instead of pretending the lab is reachable. */
  const importedScope = (() => {
    try {
      const doc = JSON.parse(fs.readFileSync(path.join(ROOT, 'config', 'scope-targets.json'), 'utf8'));
      return doc && doc.enforced ? doc : null;
    } catch (_) { return null; }
  })();

  const outOfScope = await guard.checkTarget('https://example.com/');
  assert('scope guard rejects example.com', !outOfScope.ok && outOfScope.code === 'OUT_OF_SCOPE', outOfScope.code);

  if (importedScope) {
    const loopback = await guard.checkTarget('http://127.0.0.1:8131/');
    assert('an enforced program scope refuses everything outside it', !loopback.ok && loopback.code === 'NOT_IN_IMPORTED_SCOPE',
      `${loopback.code} (scope: ${importedScope.source || 'imported'})`);
    assert('the enforced scope is the one that governs, not the lab allowlist', !loopback.ok && !/PRIVATE/.test(loopback.code), loopback.code);
  } else {
    const loopback = await guard.checkTarget('http://127.0.0.1:8131/');
    assert('scope guard rejects loopback by default', !loopback.ok && /PRIVATE/.test(loopback.code), loopback.code);
    const labAllowed = await guard.checkTarget('http://192.168.3.2/');
    assert('scope guard allows the declared lab range', labAllowed.ok, labAllowed.code || 'ok');
  }

  let lab;
  try {
    lab = await startLab();
    await sleep(250);

    const engine = require('../lib/scripts/engine');
    let passes = 0;
    for (const [id, fixture, params] of CASES) {
      const result = await engine.runScript(id, {
        target: `${BASE}${fixture}`,
        params,
        maxRequests: 80,
        runTimeoutMs: 25_000,
      });
      const good = result.ok && result.findings.length > 0;
      if (good) passes += 1;
      assert(`template ${id} proves its class`, good, `${result.findings.length} finding(s), ${result.requests} request(s)${result.error ? `, ${result.error}` : ''}`);
    }
    assert('all templates fired on the lab', passes === CASES.length, `${passes}/${CASES.length}`);

    const normSafe = await engine.runScript('unicode-normalization-bypass', {
      target: `${BASE}/norm-safe`,
      params: { path: '/norm-safe' },
      maxRequests: 40,
      runTimeoutMs: 20_000,
    });
    assert('unicode-normalization-bypass reports nothing when the backend escapes after NFKC',
      normSafe.ok && normSafe.findings.length === 0,
      `${normSafe.findings.length} finding(s), ${normSafe.requests} request(s)`);

    const hppSafe = await engine.runScript('hpp-parser-differential', {
      target: `${BASE}/hpp-safe`,
      params: { path: '/hpp-safe' },
      maxRequests: 40,
      runTimeoutMs: 20_000,
    });
    assert('hpp-parser-differential reports nothing when the selected slot is escaped',
      hppSafe.ok && hppSafe.findings.length === 0,
      `${hppSafe.findings.length} finding(s), ${hppSafe.requests} request(s)`);

    const workflowSafe = await engine.runScript('workflow-step-skip', {
      target: `${BASE}/checkout/complete-safe`,
      params: { final: '/checkout/complete-safe' },
      maxRequests: 40,
      runTimeoutMs: 20_000,
    });
    assert('workflow-step-skip reports nothing when the final step enforces the token',
      workflowSafe.ok && workflowSafe.findings.length === 0,
      `${workflowSafe.findings.length} finding(s), ${workflowSafe.requests} request(s)`);

    const dupSafe = await engine.runScript('json-duplicate-key', {
      target: `${BASE}/api/dup-profile-safe`,
      params: { path: '/api/dup-profile-safe' },
      maxRequests: 40,
      runTimeoutMs: 20_000,
    });
    assert('json-duplicate-key reports nothing when every occurrence is validated',
      dupSafe.ok && dupSafe.findings.length === 0,
      `${dupSafe.findings.length} finding(s), ${dupSafe.requests} request(s)`);

    const nullSafe = await engine.runScript('null-byte-truncation', {
      target: `${BASE}/download-safe`,
      params: { path: '/download-safe' },
      maxRequests: 40,
      runTimeoutMs: 20_000,
    });
    assert('null-byte-truncation reports nothing when the backend truncates before checking',
      nullSafe.ok && nullSafe.findings.length === 0,
      `${nullSafe.findings.length} finding(s), ${nullSafe.requests} request(s)`);

    /* ---------------------------------------------------------------- *
     * Clean-negative controls: every second-generation template has a
     * "hardened" sibling on the lab, and the rule is that a template which
     * cannot say "not vulnerable" is not a template. These assertions are
     * what stop a probe from becoming a finding generator.
     * ---------------------------------------------------------------- */

    const jwtStrict = await engine.runScript('jwt-alg-confusion', {
      target: `${BASE}/jwt-rs/token`,
      params: { adminPath: '/jwt-rs/admin-strict' },
      maxRequests: 40,
      runTimeoutMs: 20_000,
    });
    assert('jwt-alg-confusion reports nothing when the verifier pins RS256',
      jwtStrict.ok && jwtStrict.findings.length === 0,
      `${jwtStrict.findings.length} finding(s), ${jwtStrict.logs.slice(-1)[0] || ''}`);

    const csrfGuarded = await engine.runScript('csrf-token-absent', {
          target: `${BASE}/api/csrf/profile-guarded`,
          params: {
            path: '/api/csrf/profile-guarded',
            field: 'nickname',
            tokenField: '',
            tokenHeader: 'X-CSRF-Token',
            tokenValue: 'lab-csrf',
          },
          maxRequests: 40,
          runTimeoutMs: 20_000,
        });
    assert('csrf-token-absent reports nothing when Origin and token are enforced',
      csrfGuarded.ok && csrfGuarded.findings.length === 0,
      `${csrfGuarded.findings.length} finding(s), ${csrfGuarded.logs.slice(-1)[0] || ''}`);

    const gqlOpen = await engine.runScript('graphql-suggestions', {
      target: `${BASE}/graphql`,
      params: {},
      maxRequests: 20,
      runTimeoutMs: 20_000,
    });
    assert('graphql-suggestions defers to graphql-introspection when introspection is on',
      gqlOpen.ok && gqlOpen.findings.length === 0 && gqlOpen.logs.some((l) => /introspection is enabled/.test(l)),
      gqlOpen.logs.slice(-1)[0] || '');

    const secretSafe = await engine.runScript('secret-in-js', {
      target: `${BASE}/dashboard`,
      params: { path: '/dashboard' },
      maxRequests: 30,
      runTimeoutMs: 20_000,
    });
    assert('secret-in-js stays quiet on a bundle with only a public key',
      secretSafe.ok && secretSafe.findings.filter((f) => f.confidence === 'confirmed').length === 0,
      `${secretSafe.findings.length} finding(s), ${secretSafe.logs.slice(-1)[0] || ''}`);
  } finally {
    if (lab) lab.kill();
  }

  /* Persistence: use a throwaway database file, set before database/db loads. */
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-scripts-'));
  process.env.NEXUS_DB_PATH = path.join(tmp, 'scripts.db');
  const store = require('../database/db');
  const run = store.createScriptRun({ id: 'srun_test_1', scriptId: 'xss-reflect', target: 'https://target.example', params: { q: 'x' } });
  assert('script run is created', Boolean(run) && run.status === 'running');
  store.finishScriptRun('srun_test_1', {
    status: 'completed',
    result: { ok: true, findings: [{ severity: 'High', title: 'x' }] },
    requests: 3,
    findings: 1,
  });
  const finished = store.getScriptRun('srun_test_1');
  assert('script run is finished', finished.status === 'completed' && finished.findings === 1);
  assert('script result round-trips as JSON', finished.result?.findings?.[0]?.title === 'x');
  assert('script run list contains the run', store.listScriptRuns(10).some((row) => row.id === 'srun_test_1'));
  store.close();
  fs.rmSync(tmp, { recursive: true, force: true });

  console.log(`\n  ${results.filter((r) => r.status === 'PASS').length} passed, ${failures} failed\n`);
  process.exitCode = failures ? 1 : 0;
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});