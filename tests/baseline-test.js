'use strict';

/**
 * NEXUS-BOUNTY :: baseline + negative-control quota test
 * ---------------------------------------------------------------------------
 * Two anti-false-positive mechanisms, and the failure each one can cause:
 *
 *   baseline    suppresses a finding identical to "this path does not exist".
 *               Too aggressive and it hides real bugs (every 404 page looks
 *               alike); too lax and it does nothing. Both directions asserted.
 *   quota       a High/Critical claim without a control is capped. Too broad
 *               and it punishes hardening checks that cannot have a control.
 *
 * Run: node tests/baseline-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-baseline-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'baseline.db');

const baseline = require('../lib/baseline');
const triage = require('../lib/triage');

let passed = 0;
let failed = 0;
function assert(name, cond, detail = '') {
  if (cond) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failed += 1; console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

console.log('baseline + control quota');

/* ------------------------------------------------------------ normalisation */

/* Two responses of the same page with the values that actually vary between
   requests: a timestamp and a long token. A single-digit counter is NOT
   normalised and should not be - collapsing bare small numbers would merge a
   page that genuinely lists "3 items" with one that lists "4", which is exactly
   the kind of difference a finding rests on. */
const volatile = (n) => `<html><title>Not Found</title><body>at 2026-11-13T10:00:0${n}Z token ${'a'.repeat(30)}${n}</body></html>`;
const h1 = baseline.hashOf(baseline.normalise(volatile(1)));
const h2 = baseline.hashOf(baseline.normalise(volatile(2)));
assert('volatile tokens normalise to the same hash', h1 === h2, `${h1} vs ${h2}`);

const different = baseline.hashOf(baseline.normalise('<html><title>Not Found</title><body>completely different text here</body></html>'));
assert('different content normalises to a different hash', h1 !== different);

assert('title extraction is case-folded', baseline.titleOf('<TITLE> Not  Found </TITLE>') === 'not found');

/* --------------------------------------------------------------- catch-all */

const notFound = { status: 404, body: '<html><title>404</title><body>nope</body></html>', headers: { 'content-type': 'text/html' } };
const base = { ok: true, ...baseline.describe(notFound) };

const samePage = { status: 404, body: '<html><title>404</title><body>nope</body></html>', headers: {} };
assert('an identical 404 is the catch-all', baseline.isCatchAll(base, samePage).same === true);

const realObject = { status: 200, body: '{"id":3,"email":"bob@example"}', headers: { 'content-type': 'application/json' } };
assert('a 200 against a 404 baseline is NOT suppressed', baseline.isCatchAll(base, realObject).same === false);

const otherError = { status: 404, body: '<html><title>404</title><body>a long and different error explanation, twice as long as the baseline page</body></html>', headers: {} };
assert('a different 404 body is not suppressed (could be a distinct error)', baseline.isCatchAll(base, otherError).same === false);

/* SPA: everything 200s with one shell. */
const shell = '<!DOCTYPE html><html><head><title>App</title></head><body><div id=root></div></body></html>';
const spaBase = { ok: true, ...baseline.describe({ status: 200, body: shell, headers: { 'content-type': 'text/html' } }) };
assert('a SPA shell is caught as the catch-all', baseline.isCatchAll(spaBase, { status: 200, body: shell, headers: {} }).same === true,
  'caught=' + spaBase.caught);

const realPage = { status: 200, body: '<!DOCTYPE html><html><head><title>Dashboard</title></head><body><div id=root><h1>Welcome alice</h1></div></body></html>', headers: {} };
assert('a server-rendered page inside the same SPA shell is NOT suppressed', baseline.isCatchAll(spaBase, realPage).same === false);

/* A missing baseline must never suppress anything. */
assert('no baseline means no suppression', baseline.isCatchAll(null, samePage).same === false);
assert('a failed baseline means no suppression', baseline.isCatchAll({ ok: false, error: 'x' }, samePage).same === false);

/* ------------------------------------------------------------ capture rules */

(async () => {
  const makeHttp = (respond) => async (p) => respond(p);

  const healthy = await baseline.capture(makeHttp(() => ({ ok: true, status: 404, body: notFound.body, headers: {} })), 'https://a.test');
  assert('a 404 baseline is accepted as healthy', healthy.ok === true && healthy.status === 404, `caught=${healthy.caught}`);

  const blocked = await baseline.capture(makeHttp(() => ({ ok: true, status: 403, body: '<title>Just a moment...</title>', headers: {} })), 'https://b.test');
  assert('a WAF challenge baseline is refused', blocked.ok === false && blocked.blocked === 'challenge', blocked.error || '');

  const caught200 = await baseline.capture(makeHttp(() => ({ ok: true, status: 200, body: shell, headers: {} })), 'https://c.test');
  assert('a 200 baseline is recorded and flagged as caught', caught200.ok === true && caught200.caught === true);

  const dead = await baseline.capture(makeHttp(() => ({ ok: false, status: 0, error: 'ECONNREFUSED' })), 'https://d.test');
  assert('a transport failure is refused, not cached', dead.ok === false, dead.error || '');

  /* The cache must make ONE request per origin regardless of how many endpoints. */
  let calls = 0;
  const cache = baseline.createCache();
  const counting = makeHttp(() => { calls += 1; return { ok: true, status: 404, body: notFound.body, headers: {} }; });
  await cache.get(counting, 'https://e.test/a');
  await cache.get(counting, 'https://e.test/b');
  await cache.get(counting, 'https://e.test/c');
  assert('the baseline cache costs one request per origin', calls === 1, `${calls} request(s)`);

  /* --------------------------------------------------- negative-control quota */

  const cmdiNoControl = triage.triage({
    severity: 'Critical', confidence: 'confirmed', endpoint: 'https://t/a', status: 200,
    evidence: { status: 200, marker: 'cmdc0960ada' },
  }, { templateId: 'cmd-injection' });
  assert('a Critical without a control is capped at Med', cmdiNoControl.severity === 'Med', cmdiNoControl.severity);
  assert('the cap is labelled needs-control', cmdiNoControl.triage === 'needs-control', String(cmdiNoControl.triage));

  const cmdiControl = triage.triage({
    severity: 'Critical', confidence: 'confirmed', endpoint: 'https://t/a', status: 200,
    evidence: { status: 200, controlDiffers: true },
  }, { templateId: 'cmd-injection' });
  assert('a Critical WITH a control keeps Critical', cmdiControl.severity === 'Critical', cmdiControl.severity);

  const headersHigh = triage.triage({
    severity: 'High', confidence: 'confirmed', endpoint: 'https://t/a', status: 200,
    evidence: { status: 200 },
  }, { templateId: 'exposed-env-file' });
  assert('a control-free class is not capped', headersHigh.severity === 'High', headersHigh.severity);

  const lowNoControl = triage.triage({
    severity: 'Low', confidence: 'confirmed', endpoint: 'https://t/a', status: 200,
    evidence: { status: 200 },
  }, { templateId: 'cmd-injection' });
  assert('a Low is not capped (nothing to protect)', lowNoControl.severity === 'Low', lowNoControl.severity);

  const unstatedSeverity = triage.triage({
    severity: 'Med', confidence: 'confirmed', endpoint: 'https://t/a', status: 200,
    evidence: { status: 200 },
  }, { templateId: 'ssti' });
  assert('a Med without a control is unchanged', unstatedSeverity.severity === 'Med', unstatedSeverity.severity);

  /* The two mechanisms compose: a catch-all 200 gets no severity bump even if a
     control marker is present, because reachability is checked first. */
  const catchAllHit = triage.triage({
    severity: 'Critical', confidence: 'confirmed', endpoint: 'https://t/a', status: 200,
    evidence: { status: 200, controlDiffers: true, sample: shell },
  }, { templateId: 'cmd-injection' });
  assert('reachability is not overridden by a control marker', catchAllHit.verdict === 'keep');

  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) { /* temp */ }
  console.log(`\n  ${passed} passed, ${failed} failed\n`);
  process.exitCode = failed ? 1 : 0;
})();