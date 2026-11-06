'use strict';
/**
 * Regression tests for the operator-facing stage diagnosis.
 *
 * The point of these messages is that "code=1" is never the whole answer: a
 * silent exit must still tell the operator what to do next.
 */

const fs = require('node:fs');
const path = require('node:path');

const SRC = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');

function grab(name) {
  const start = SRC.indexOf(`function ${name}(`);
  if (start < 0) throw new Error(`server.js: function ${name} not found`);
  const end = SRC.indexOf('\n}', start);
  if (end < 0) throw new Error(`server.js: could not find end of ${name}`);
  return SRC.slice(start, end + 2);
}

/* diagnoseStage only needs `clean`; stub it with the same contract. */
const stub = 'function clean(value) { return String(value == null ? "" : value).replace(/\\s+/g, " ").trim(); }\n';
/* eslint-disable no-new-func */
const { diagnoseStage } = new Function(
  `${stub}${grab('diagnoseStage')}\nreturn { diagnoseStage };`
)();

const cases = [
  {
    name: 'missing templates is explained',
    stage: 'nuclei',
    result: { code: 1, stderrTail: ['[FTL] no templates provided for scan'], artifactLines: 0 },
    expect: /update-templates/i,
  },
  {
    name: 'unreachable target names the network',
    stage: 'httpx',
    result: { code: 1, stderrTail: ['[ERR] Get "https://x": dial tcp: lookup x: no such host'], artifactLines: 0 },
    expect: /could not reach the target/i,
  },
  {
    /* The old text blamed Cloudflare on every empty run, which is exactly the
       bug the operator reported: a clean zero looked like a block. */
    name: 'a clean zero reports coverage numbers, not a CDN excuse',
    stage: 'nuclei',
    result: { code: 0, stderrTail: [], artifactLines: 0, stats: { requests: 5000, errors: 0, matched: 0 } },
    ctx: { templates: 1200, endpoints: 8, tags: 'cve,exposure', severity: 'critical,high' },
    expect: /clean run: 1200 template\(s\) × 8 endpoint\(s\).*no challenge page/i,
    reject: /Cloudflare/i,
  },
  {
    name: 'a WAF-filtered run names the rejection rate',
    stage: 'nuclei',
    result: {
      code: 0,
      stderrTail: [],
      artifactLines: 0,
      stats: { percent: 80, requests: 69333, errors: 9285, matched: 0 },
    },
    ctx: { templates: 2493, endpoints: 12 },
    expect: /13% of nuclei's 69333 request\(s\) were rejected/i,
  },
  {
    name: 'a challenge-blocked run says the hosts were never tested',
    stage: 'nuclei',
    result: { code: 0, stderrTail: [], artifactLines: 0, stats: { requests: 400, errors: 0, matched: 0 } },
    ctx: {
      templates: 900,
      endpoints: 3,
      challenge: { blocked: 12, total: 15, vendors: ['cloudflare'] },
    },
    expect: /12 of 15 live URL\(s\) were challenge-protected \(cloudflare\).*never tested/i,
  },
  {
    name: 'no requests at all points at the template filter',
    stage: 'nuclei',
    result: { code: 0, stderrTail: [], artifactLines: 0, stats: {} },
    ctx: { templates: 0, endpoints: 0 },
    expect: /no request at all/i,
  },
  {
    name: 'budget exhaustion is named, not blamed on the target',
    stage: 'nuclei',
    result: { code: 1, killed: true, stderrTail: [], artifactLines: 12 },
    ctx: { timedOut: true, timeoutMinutes: 15 },
    expect: /budget/i,
  },
  {
    name: 'silent non-zero exit is still actionable',
    stage: 'nuclei',
    result: { code: 1, stderrTail: [], artifactLines: 0 },
    expect: /exited with code 1.*Raw tab/i,
  },
  {
    name: 'kill switch is attributed',
    stage: 'katana',
    result: { code: null, killed: true, stderrTail: [], artifactLines: 4 },
    ctx: { wasKilled: true },
    expect: /terminated by the operator/i,
  },
  {
    name: 'successful stage stays quiet',
    stage: 'httpx',
    result: { code: 0, stderrTail: [], artifactLines: 30 },
    expect: null,
  },
];

let passed = 0;
let failed = 0;

for (const testCase of cases) {
  const text = diagnoseStage(testCase.stage, testCase.result, testCase.ctx || {});
  const matched = testCase.expect === null ? text === '' : testCase.expect.test(text);
  const rejected = testCase.reject ? testCase.reject.test(text) : false;
  const ok = matched && !rejected;
  if (ok) {
    passed += 1;
    console.log(`  PASS  ${testCase.name}`);
  } else {
    failed += 1;
    console.log(`  FAIL  ${testCase.name} -> ${JSON.stringify(text)}${rejected ? ' [matched a forbidden pattern]' : ''}`);
  }
}

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;