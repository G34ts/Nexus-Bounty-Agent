'use strict';

/**
 * NEXUS-BOUNTY :: P4 gate - ranking measured under a fixed budget
 * ---------------------------------------------------------------------------
 * The plan's gate is not "the order looks better", it is:
 *
 *   controlled fixtures show improved confirmed findings per request without
 *   increased false-positive rate or reduced coverage.
 *
 * So this runs the same fixture twice, with the same total request budget:
 *
 *   baseline - the authored family order
 *   ranked   - the order lib/ranking.js recommends from host history
 *
 * and counts requests until the first confirmed finding. Coverage is asserted
 * from the plan itself: every family is still present, nothing is suppressed.
 *
 * Fixture: /item answers a boolean SQLi differential on `id` and ignores every
 * XSS payload (static body), so the only honest finding is the sqli one.
 *
 * Run: node tests/ranking-eval-test.js
 */

const http = require('node:http');
const { runProbe } = require('../lib/inject');
const ranking = require('../lib/ranking');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

function fixture() {
  return http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    const id = String(url.searchParams.get('id') || '');
    /* Boolean differential: the true half is visibly longer than the false one. */
    const trueHalf = /1\s*=\s*1|'1'\s*=\s*'1'/.test(id);
    const falseHalf = /1\s*=\s*2|'1'\s*=\s*'2'/.test(id);
    const body = falseHalf ? 'row '.repeat(8) : trueHalf ? 'row '.repeat(300) : 'row '.repeat(40);
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(`<html><body>${body}</body></html>`);
  });
}

/**
 * Run families one at a time in the given order, spending from one budget, and
 * stop at the first family that produces a finding. That is how a real scan
 * behaves: early spend decides what gets reached.
 */
async function measure(url, order, budget) {
  let spent = 0;
  const tried = [];
  let found = null;
  for (const family of order) {
    if (spent >= budget) break;
    const left = budget - spent;
    const result = await runProbe({
      targets: [{ url }],
      families: [family],
      maxRequests: left,
      perFamily: 4,
      rateLimit: 0,
      timeoutMs: 3000,
    });
    spent += Number(result.requests) || 0;
    tried.push(family);
    const hit = (result.findings || [])[0];
    if (hit) { found = { family, hit, spent }; break; }
  }
  return { spent, tried, found };
}

(async () => {
  const server = fixture();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${server.address().port}/item?id=1&q=1`;

  /* History that should push sqli ahead of xss: an earlier XSS attempt in this
     context was answered by a challenge page, so it is a retry, not a clean. */
  const history = [
    { detector: 'xss', outcome: 'no-signal', response_class: 'challenge', created_at: '2026-11-16T01:00:00Z' },
  ];
  const authored = ['xss', 'sqli'];
  const plan = ranking.plan(authored, history);
  const rankedOrder = plan.map((entry) => entry.id);

  check('the plan keeps every family (coverage not reduced)', plan.length === authored.length
    && authored.every((family) => rankedOrder.includes(family)), rankedOrder.join('>'));
  check('the WAF-answered family is not first', rankedOrder[0] === 'sqli', rankedOrder.join('>'));

  const budget = 30;
  const baseline = await measure(url, authored, budget);
  const ranked = await measure(url, rankedOrder, budget);

  server.close();

  check('the fixture is vulnerable to the class under test', Boolean(ranked.found) && ranked.found.family === 'sqli',
    ranked.found ? `found by ${ranked.found.family}` : 'no finding in ranked order');
  check('the baseline order either misses the finding or needs more requests',
    !baseline.found || baseline.spent > (ranked.found ? ranked.found.spent : 0),
    baseline.found ? `baseline ${baseline.spent} vs ranked ${ranked.found && ranked.found.spent}` : `baseline spent ${baseline.spent}, nothing found`);
  check('the ranked order reaches the finding with fewer requests',
    Boolean(ranked.found) && ranked.found.spent < baseline.spent,
    ranked.found ? `${ranked.found.spent} < ${baseline.spent}` : 'n/a');
  check('no false positive was introduced',
    (!baseline.found || baseline.found.hit.family === 'sqli')
    && (!ranked.found || ranked.found.hit.family === 'sqli'));

  if (ranked.found) {
    const hit = ranked.found.hit;
    check('the finding carries its class-specific proof', Boolean(hit.evidence && hit.evidence.control),
      hit.evidence ? 'control recorded' : 'no control');
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => { console.error(err); process.exit(1); });
