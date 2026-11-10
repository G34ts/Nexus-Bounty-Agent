'use strict';

/**
 * NEXUS-BOUNTY :: script-stage budget plan test
 * ---------------------------------------------------------------------------
 * The scan that produced "jwt/graphql/proto/bypass_403/deser · skipped ·
 * request budget exhausted" had a 600-request script budget and 19 families.
 * The old allocation split the budget by *weight*: it said how valuable a
 * family was, not what the family needed. jwt was handed 21 requests for six
 * targets when a fetch + forged replay is five requests each, while cors and
 * host-header finished with requests to spare.
 *
 * This test pins the replacement: budget buys breadth (targets per family),
 * never a queue position.
 *
 *   1. a 600-request plan gives every applicable family at least one target;
 *   2. a 120-request plan shrinks breadth instead of skipping the tail;
 *   3. a plan that is too small for 19 families still spends inside the cap;
 *   4. no family is ever reported as "request budget exhausted", and the run
 *      never exceeds the budget it was given.
 *
 * Run: node tests/budget-plan-test.js
 */

const http = require('node:http');
const { runProbe, FAMILIES } = require('../lib/inject');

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

function startLab(endpoints) {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<html><body><h1>ok</h1></body></html>');
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        server,
        targets: Array.from({ length: endpoints }, (_, i) => ({
          url: `http://127.0.0.1:${port}/api/items/${i}?id=${i}&q=test&next=/home`,
        })),
      });
    });
  });
}

async function plan(budget, endpointCount, extra = {}) {
  const lab = await startLab(endpointCount);
  const logs = [];
  try {
    const result = await runProbe({
      targets: lab.targets,
      families: FAMILIES,
      maxRequests: budget,
      rateLimit: 50,
      timeoutMs: 4000,
      perFamily: 4,
      maxTargets: Math.min(40, lab.targets.length),
      targetsPerFamily: 6,
      log: (line) => logs.push(line),
      ...extra,
    });
    return { result, logs };
  } finally {
    await new Promise((resolve) => lab.server.close(resolve));
  }
}

function skippedForBudget(result) {
  return (result.scripts || []).filter((row) => /request budget exhausted/.test(row.note || ''));
}

function attempted(result) {
  return (result.scripts || []).filter((row) => row.status !== 'not-applicable' && row.status !== 'skipped');
}

async function main() {
  console.log('\nNEXUS budget plan test\n');

  /* ------------------------------------------------------- 600 / 36 targets */
  const big = await plan(600, 36);
  assert('600 budget: plan is logged', big.logs.some((line) => /budget plan/.test(line)), big.logs.find((l) => /budget plan/.test(l)) || 'missing');
  assert('600 budget: run stays inside the budget', big.result.requests <= 600, `${big.result.requests}/600`);
  assert('600 budget: no family is skipped for the budget', skippedForBudget(big.result).length === 0, skippedForBudget(big.result).map((r) => r.id).join(',') || 'none');
  assert('600 budget: every applicable family attempted a target', attempted(big.result).every((row) => row.targets > 0), `${attempted(big.result).length} families attempted`);
  assert('600 budget: more than one target per family', Math.max(...attempted(big.result).map((row) => row.targets)) > 1, `max ${Math.max(...attempted(big.result).map((row) => row.targets))}`);

  /* -------------------------------------------------------- 120 / 36 targets */
  const small = await plan(120, 36);
  assert('120 budget: run stays inside the budget', small.result.requests <= 120, `${small.result.requests}/120`);
  assert('120 budget: no family is skipped for the budget', skippedForBudget(small.result).length === 0, skippedForBudget(small.result).map((r) => r.id).join(',') || 'none');
  assert('120 budget: breadth drops instead of families dropping', Math.max(...attempted(small.result).map((row) => row.targets)) <= 2, `max ${Math.max(...attempted(small.result).map((row) => row.targets))}`);
  assert('120 budget: breadth limit is explained in the log', small.logs.some((line) => /breadth limited/.test(line)), small.logs.find((l) => /breadth limited/.test(l)) || 'missing');

  /* ---------------------------------------------- too small for 19 families */
  const tiny = await plan(60, 12);
  assert('60 budget: does not throw', Boolean(tiny.result.ok));
  assert('60 budget: run stays inside the budget', tiny.result.requests <= 60, `${tiny.result.requests}/60`);
  assert('60 budget: no family claims "request budget exhausted"', skippedForBudget(tiny.result).length === 0, skippedForBudget(tiny.result).map((r) => r.id).join(',') || 'none');

  /* ------------------------------------------------------------ quota shape */
  const rows = big.result.scripts || [];
  const withQuota = rows.filter((row) => Number.isFinite(row.requests));
  assert('every row reports a request count', withQuota.length === rows.length, `${withQuota.length}/${rows.length}`);
  assert('no row spent more than the run', rows.every((row) => row.requests <= big.result.requests));

  const passed = results.filter((r) => r === 'PASS').length;
  console.log(`\n  ${passed} passed, ${failures} failed\n`);
  if (failures) {
    console.error(`budget plan test failed: ${failures} assertion(s)`);
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});