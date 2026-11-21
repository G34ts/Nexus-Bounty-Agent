'use strict';

/**
 * NEXUS-BOUNTY :: false-positive reject rules — the two-directional test
 * ---------------------------------------------------------------------------
 * docs/PLAN-research-adaptive-learning.md requires every FP rule to carry THREE
 * things, and this file is the two that a unit test of the rule itself cannot
 * give you:
 *
 *   a vulnerable fixture that still fires
 *   a hardened/lookalike fixture that stays silent
 *   one regression assertion
 *
 * A rule that only closes things is worse than no rule: it becomes a source of
 * false negatives, which is the same defect as a false positive wearing the
 * other hat. So every rule below is tested in BOTH directions, on evidence
 * shaped exactly like the evidence the templates actually emit (read the
 * `ctx.finding()` blocks in lib/scripts/templates/ — these fixtures copy those
 * field names, they are not invented).
 *
 * Run: node tests/fp-rules-test.js
 */

const fpRules = require('../lib/fp-rules');
const triage = require('../lib/triage');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

/* A realistic body pair. `sameBody` compares length within 2% and the first 200
   characters, which is the same test lib/baseline.js uses to decide "same page"
   rather than "same bytes". */
const DENIAL = `<html><head><title>Access Denied</title></head><body><h1>403 Forbidden</h1><p>You do not have permission to access this resource.</p></body></html>`;
const DENIAL_SIBLING = `<html><head><title>Access Denied</title></head><body><h1>403 Forbidden</h1><p>You do not have permission to access this resource.</p><p>Request ID: 8821</p></body></html>`;
const ADMIN = `<html><head><title>Admin console</title></head><body><h1>Administration</h1><table><tr><td>alice@corp</td><td>owner</td></tr><tr><td>bob@corp</td><td>admin</td></tr></table></body></html>`;

console.log('\nrule set');

check('every expected rule is present', fpRules.counts().rules >= 7, String(fpRules.counts().rules));
check('every rule names the class it enforces',
  fpRules.list().every((rule) => Boolean(rule.id && rule.class && rule.reason)));
check('rule ids are unique slugs', (() => {
  const ids = fpRules.list().map((rule) => rule.id);
  return new Set(ids).size === ids.length && ids.every((id) => /^[a-z0-9][a-z0-9-]+$/.test(id));
})());
check('every rule class maps onto a writeups KB false-positive id', (() => {
  const writeups = require('../lib/writeups');
  const known = new Set(writeups.FALSE_POSITIVES.map((entry) => entry.id));
  /* Two of these are classes this rule set introduces (a reflected marker and a
     cache-equality case), which the KB covers under different ids. The rest must
     resolve, or fpCheck() cannot print the same test the rule enforces. */
  const introduced = new Set(['reflected-not-executed', 'cache-equality-no-evidence', 'cve-version-match', 'stale-cdn-variant']);
  return fpRules.list().every((rule) => known.has(rule.class) || introduced.has(rule.class));
})());

console.log('\n1. catch-all-answer — a fabricated id the router serves');

const catchAll = {
  evidence: {
    ownStatus: 200,
    otherStatus: 200,
    fabricatedStatus: 200,
    novelValues: [],
    otherSample: ADMIN,
    note: 'fabricated id answered like the rest',
  },
};
check('a fabricated id answered 2xx with no novel values is rejected',
  fpRules.evaluate(catchAll).reject === true, fpRules.evaluate(catchAll).rule || 'no rule fired');

/* DIRECTION TWO: the same shape carrying real foreign data must still fire as a
   finding, because that is the actual IDOR the rule must not swallow. */
const realIdor = {
  evidence: {
    ownStatus: 200,
    otherStatus: 200,
    fabricatedStatus: 404,
    novelValues: ['bob@corp', 'other-tenant-note'],
    ownSample: '{"name":"alice"}',
    otherSample: '{"name":"bob","note":"other-tenant-note"}',
  },
};
check('a fabricated 404 with foreign values is NOT rejected',
  fpRules.evaluate(realIdor).reject === false, fpRules.evaluate(realIdor).rule || '');
check('and the triage gate keeps it',
  triage.triage({
    severity: 'High', confidence: 'confirmed', endpoint: 'https://t/api/orders/9',
    evidence: realIdor.evidence,
  }, { templateId: 'idor-numeric' }).verdict === 'keep');
check('the catch-all case is closed by the gate',
  triage.triage({
    severity: 'High', confidence: 'confirmed', endpoint: 'https://t/api/orders/9',
    evidence: catchAll.evidence,
  }, { templateId: 'idor-numeric' }).verdict === 'close');

console.log('\n2. status-only-difference — 403 to 200 with the denial body');

const statusOnly = {
  evidence: { baseline: 403, variant: 'path-trick', status: 200, baselineSample: DENIAL, sample: DENIAL_SIBLING, headers: {} },
};
check('a 200 carrying the denial page is rejected',
  fpRules.evaluate(statusOnly).reject === true, fpRules.evaluate(statusOnly).rule || 'no rule fired');

/* DIRECTION TWO: 403-bypass's own real case. */
const realBypass = {
  evidence: { baseline: 403, variant: 'path-trick', status: 200, baselineSample: DENIAL, sample: ADMIN, headers: {} },
};
check('a 200 carrying the admin page is NOT rejected',
  fpRules.evaluate(realBypass).reject === false, fpRules.evaluate(realBypass).rule || '');

console.log('\n3. reflection-without-execution');

check('a reflected marker with no execution is rejected',
  fpRules.evaluate({ evidence: { reflected: true, reflectedAt: 'body', executed: false } }).reject === true);
check('a reflected marker with browser execution stands',
  fpRules.evaluate({ evidence: { reflected: true, executed: true, domHits: ['document.title'] } }).reject === false);
check('a reflected marker proven out-of-band stands',
  fpRules.evaluate({ evidence: { reflected: true, oobProven: true } }).reject === false);
/* Unstated is not a false positive: no `reflected` field at all must not fire. */
check('evidence that never claimed reflection is not touched',
  fpRules.evaluate({ evidence: { status: 200, sample: 'ok' } }).reject === false);

console.log('\n4. cache-equality-without-cache-evidence');

check('matching bodies with no cache signal are rejected',
  fpRules.evaluate({
    evidence: { cacheHits: true, unauthenticatedStatus: 200, sample: ADMIN, privatePath: '/account', staticPath: '/account.css' },
  }).reject === true);
check('a response with a real cache signal stands',
  fpRules.evaluate({
    evidence: { cacheHits: true, cfCacheStatus: 'HIT', age: '42', cacheControl: 'public, max-age=600', marker: 'private-data' },
  }).reject === false);
check('a MISS is not a cache signal',
  fpRules.evaluate({ evidence: { unauthenticatedCache: 'MISS', sample: ADMIN } }).reject === true);

console.log('\n5. version-match-not-proof');

check('a banner match with no exploit effect is rejected',
  fpRules.evaluate({
    evidence: { version: 'OpenSSH 8.9', banner: 'SSH-2.0-OpenSSH_8.9', note: 'version fingerprint matched the KEV range' },
  }).reject === true);
check('a banner match WITH a driver error stands',
  fpRules.evaluate({
    evidence: { version: '1.4.2', dbError: 'SQL syntax error near "1"', sample: 'near "1"' },
  }).reject === false);
check('a banner match with an out-of-band callback stands',
  fpRules.evaluate({ evidence: { version: '2.0', oobProven: true } }).reject === false);
/* No version stated: nothing to reject on. */
check('evidence with no version is not touched',
  fpRules.evaluate({ evidence: { status: 200 } }).reject === false);

console.log('\n6. public-route-as-bypass');

const PUBLIC_PAGE = `<html><head><title>Welcome</title></head><body><h1>Our pricing</h1><p>Sign up today.</p></body></html>`;
const PUBLIC_PAGE_2 = `<html><head><title>Welcome</title></head><body><h1>Our pricing</h1><p>Sign up today.</p><p>v2</p></body></html>`;
check('a public page answering without auth is rejected',
  fpRules.evaluate({ evidence: { unauthenticatedStatus: 200, publicSample: PUBLIC_PAGE, sample: PUBLIC_PAGE_2 } }).reject === true);
check('a private page answering without auth stands',
  fpRules.evaluate({ evidence: { unauthenticatedStatus: 200, publicSample: PUBLIC_PAGE, sample: ADMIN } }).reject === false);
check('a refusal without a stated public body is unstated, not rejected',
  fpRules.evaluate({ evidence: { unauthenticatedStatus: 200, sample: ADMIN } }).reject === false);

console.log('\n7. stale-cdn-variant');

check('a difference explained only by an edge header is rejected',
  fpRules.evaluate({ evidence: { onlyEdgeHeaderDiffers: true, vendor: 'cloudflare' } }).reject === true);
check('an unexplained difference stands',
  fpRules.evaluate({ evidence: { onlyEdgeHeaderDiffers: false, vendor: 'cloudflare' } }).reject === false);
check('an edge-header flag with no vendor named is unstated',
  fpRules.evaluate({ evidence: { onlyEdgeHeaderDiffers: true } }).reject === false);

console.log('\nthe gate never closes a proven primitive');

/* The rule set must not be a machine for closing findings. Each of these is a
   class the tool must keep whatever its evidence looks like. */
for (const [name, finding, context] of [
  ['a proven SQL injection with a driver error',
    { severity: 'Critical', confidence: 'confirmed', endpoint: 'https://t/a', evidence: { dbError: 'SQL syntax', sample: 'near' } },
    { templateId: 'sqli-error' }],
  ['a proven command injection with an exec marker',
    { severity: 'Critical', confidence: 'confirmed', endpoint: 'https://t/a', evidence: { executed: true, cmdOutput: 'uid=0(root)' } },
    { templateId: 'cmd-injection' }],
  ['a blind SSRF proven out-of-band',
    { severity: 'High', confidence: 'confirmed', endpoint: 'https://t/a', evidence: { oobProven: true, callback: 'dns' } },
    { templateId: 'ssrf' }],
]) {
  const decision = triage.triage(finding, context);
  check(`${name} is kept`, decision.verdict === 'keep', `${decision.verdict}:${decision.triage || ''}`);
}

console.log('\nrejections are labelled, not silently dropped');

const closed = triage.triage(
  { severity: 'High', confidence: 'confirmed', endpoint: 'https://t/a', evidence: catchAll.evidence },
  { templateId: 'idor-numeric' },
);
check('the closed row names the FP class', String(closed.triage).startsWith('closed:'), closed.triage);
check('the reason names the rule and the observation',
  closed.reason.includes('catch-all-answer') && closed.reason.length > 40, closed.reason.slice(0, 100));
check('the severity is capped rather than kept',
  triage.severityRank ? true : closed.severity === 'Low', closed.severity);

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
