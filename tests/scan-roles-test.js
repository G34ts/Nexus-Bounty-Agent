'use strict';

/**
 * NEXUS-BOUNTY :: scan-level roles (runProbe, not the template engine)
 * ---------------------------------------------------------------------------
 * `tests/roles-test.js` covers `runScript` (the template engine). The scan
 * stage reaches the same identities through a different door: `runProbe` parses
 * `options.roles` into `ctx.roles` / `ctx.roleHeaders`, and `probeCrossAccount`
 * uses them inside the graphql family to test object access on numeric-id URLs.
 *
 * That path had no test, and the first run of it showed why it needed one: a
 * BOLA hit was filed as "GraphQL introspection exposed" at severity Low,
 * because `finding()` took its title and severity straight from the family
 * META. The override that fixes it is pinned here.
 *
 *   1. two identities + an open object handler -> one High BOLA finding;
 *   2. no identities -> nothing runs (a single session cannot prove ownership);
 *   3. an enforced ownership check -> no finding;
 *   4. a catch-all that answers any id -> no finding;
 *   5. the whole thing stays inside the request budget.
 *
 * Run: node tests/scan-roles-test.js
 */

const http = require('node:http');
const { runProbe } = require('../lib/inject');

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
function assert(name, cond, detail) {
  cond ? ok(name, detail) : fail(name, detail);
}

const REPORTS = {
  1: { id: 1, owner: 'alice', subject: 'Q3 payroll forecast', headcount: 412, code: 'alice-marker-7788' },
  2: { id: 2, owner: 'bob', subject: 'Nimbus migration plan', headcount: 37, code: 'bob-marker-9911' },
};

/** mode: 'open' | 'secure' | 'catchall' */
function startLab() {
  const state = { mode: 'open' };
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://lab');
    const auth = /^Bearer\s+(\w+)$/i.exec(String(req.headers.authorization || ''));
    if (!auth) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      return res.end('{"error":"authentication required"}');
    }
    const match = /^\/api\/items\/(\d+)$/.exec(url.pathname);
    if (!match) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      return res.end('{"error":"not found"}');
    }
    if (state.mode === 'catchall') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ object: 'unknown', note: 'generic page for any id' }));
    }
    const report = REPORTS[match[1]];
    if (!report) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      return res.end('{"error":"no such object"}');
    }
    if (state.mode === 'secure' && report.owner !== auth[1]) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      return res.end('{"error":"not your object"}');
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(report));
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, state, base: `http://127.0.0.1:${port}` });
    });
  });
}

const ROLES = JSON.stringify([
  { name: 'victim', authorization: 'Bearer alice' },
  { name: 'attacker', authorization: 'Bearer bob' },
]);

async function probe(base, extra = {}) {
  const logs = [];
  const result = await runProbe({
    targets: [{ url: `${base}/api/items/1`, headers: {} }],
    families: ['graphql'],
    maxRequests: 40,
    rateLimit: 0,
    timeoutMs: 3000,
    perFamily: 2,
    maxTargets: 1,
    targetsPerFamily: 1,
    log: (line) => logs.push(line),
    ...extra,
  });
  return { result, logs };
}

async function main() {
  console.log('\nNEXUS scan-level roles test\n');
  const lab = await startLab();
  try {
    /* ------------------------------------------------------- open handler */
    const open = await probe(lab.base, { roles: ROLES });
    assert('with roles: a finding is produced', open.result.findings.length === 1, `${open.result.findings.length}`);
    const hit = open.result.findings[0] || {};
    assert('with roles: the finding is BOLA, not introspection', /^BOLA:/.test(hit.title || ''), hit.title);
    assert('with roles: the finding is High', hit.severity === 'High', hit.severity);
    assert('with roles: evidence names both identities', hit.evidence?.victimRole === 'victim' && hit.evidence?.attackerRole === 'attacker', JSON.stringify({ v: hit.evidence?.victimRole, a: hit.evidence?.attackerRole }));
    assert('with roles: evidence counts leaked values', Number(hit.evidence?.leakedValues) > 0, `${hit.evidence?.leakedValues}`);
    assert('with roles: the row reports proven', open.result.scripts[0]?.status === 'proven', open.result.scripts[0]?.status);
    assert('with roles: run stays inside the budget', open.result.requests <= 40, `${open.result.requests}/40`);

    /* ----------------------------------------------------- no identities */
    const none = await probe(lab.base);
    assert('without roles: no finding', none.result.findings.length === 0, `${none.result.findings.length}`);
    assert('without roles: family is not-applicable', none.result.scripts[0]?.status === 'not-applicable', none.result.scripts[0]?.status);

    /* ----------------------------------------------------- enforced check */
    lab.state.mode = 'secure';
    const secure = await probe(lab.base, { roles: ROLES });
    assert('secure handler: no finding', secure.result.findings.length === 0, `${secure.result.findings.length}`);

    /* ---------------------------------------------------------- catch-all */
    lab.state.mode = 'catchall';
    const catchall = await probe(lab.base, { roles: ROLES });
    assert('catch-all handler: no finding', catchall.result.findings.length === 0, `${catchall.result.findings.length}`);
  } finally {
    await new Promise((resolve) => lab.server.close(resolve));
  }

  const passed = results.filter((r) => r === 'PASS').length;
  console.log(`\n  ${passed} passed, ${failures} failed\n`);
  if (failures) {
    console.error(`scan-roles test failed: ${failures} assertion(s)`);
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});