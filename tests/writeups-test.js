'use strict';

/**
 * NEXUS-BOUNTY :: writeup knowledge base tests
 * ---------------------------------------------------------------------------
 * A knowledge base is only worth loading if every case can be trusted when an
 * operator is mid-engagement. That means: every case has a negative control,
 * every bypass rung says *when* it applies, severity never goes down a chain,
 * and the search finds a case by the words a hunter actually types.
 */

const assert = require('node:assert');
const writeups = require('../lib/writeups');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.log(`  FAIL  ${name}`);
    console.log(`        ${err.message}`);
  }
}

console.log('\nwriteups · knowledge base');

/* ------------------------------ integrity ------------------------------ */

test('every case carries the fields a report needs', () => {
  for (const entry of writeups.CASES) {
    for (const field of ['id', 'class', 'cwe', 'severity', 'scenario', 'confirm', 'reject']) {
      /* Severity is a fixed vocabulary ("Med" is three characters), so it is
         checked by membership, not by length. Every other field must read as
         a sentence, because an operator pastes it into a report. */
      if (field === 'severity') {
        assert.ok(writeups.SEVERITY_ORDER.includes(entry.severity),
          `${entry.id || '(no id)'} has an unknown severity "${entry.severity}"`);
        continue;
      }
      /* An id is a slug ("xxe", "cmdi", "403-bypass"), not a sentence. The
         registry's own rule allows a leading digit (a class is often named
         after its status code), so the shape check follows the registry, and
         the "not purely numeric" check keeps the id from colliding with an
         ordinal in a URL. */
      if (field === 'id') {
        assert.match(String(entry.id || ''), /^[a-z0-9][a-z0-9-]{1,40}$/,
          `"${entry.id}" is not a usable slug id`);
        assert.ok(!/^\d+$/.test(String(entry.id || '')),
          `"${entry.id}" is a bare number, not a slug`);
        continue;
      }
      assert.ok(entry[field] && String(entry[field]).trim().length > 3,
        `${entry.id || '(no id)'} is missing a usable ${field}`);
    }
  }
});

test('every case has a negative control', () => {
  /* The `reject` field is the whole point: a case with no control is a hunch,
     and hunches get closed as informative. */
  for (const entry of writeups.CASES) {
    assert.match(entry.reject, /\.|not |no |only|clean|negative|accept|empty|same|refus|reject|ignore/i,
      `${entry.id} has no real negative control`);
  }
});

test('ids are unique and lowercase', () => {
  const seen = new Set();
  for (const entry of writeups.CASES) {
    assert.strictEqual(entry.id, entry.id.toLowerCase(), `${entry.id} is not lowercase`);
    assert.ok(!seen.has(entry.id), `duplicate id ${entry.id}`);
    seen.add(entry.id);
  }
});

test('severity is a known rung', () => {
  for (const entry of writeups.CASES) {
    assert.ok(writeups.SEVERITY_ORDER.includes(entry.severity),
      `${entry.id} has unknown severity "${entry.severity}"`);
  }
});

test('CWE is a real identifier', () => {
  for (const entry of writeups.CASES) {
    assert.match(entry.cwe, /^CWE-\d+$/, `${entry.id} has a malformed CWE "${entry.cwe}"`);
  }
});

/* ------------------------------- ladders ------------------------------- */

test('every bypass rung states its trigger and its payload', () => {
  for (const entry of writeups.CASES) {
    for (const [i, step] of (entry.bypass || []).entries()) {
      assert.ok(step.when && String(step.when).trim().length > 3,
        `${entry.id} rung ${i + 1} has no "when" condition`);
      assert.ok(step.do && String(step.do).trim().length > 3,
        `${entry.id} rung ${i + 1} has no payload`);
    }
  }
});

test('every escalation chain raises severity, never lowers it', () => {
  for (const entry of writeups.CASES) {
    for (const chain of (entry.chains || [])) {
      assert.ok(writeups.SEVERITY_ORDER.includes(chain.to),
        `${entry.id} chains to unknown severity "${chain.to}"`);
      assert.ok(writeups.severityRank(chain.to) >= writeups.severityRank(entry.severity),
        `${entry.id} (${entry.severity}) claims a chain DOWN to ${chain.to}`);
      assert.ok(chain.how && chain.how.length > 10, `${entry.id} chain to ${chain.to} has no explanation`);
    }
  }
});

test('escalate() never demotes', () => {
  assert.strictEqual(writeups.escalate('Low', 'Critical'), 'Critical');
  assert.strictEqual(writeups.escalate('Critical', 'Low'), 'Critical');
  assert.strictEqual(writeups.escalate('High', 'High'), 'High');
});

/* -------------------------------- query -------------------------------- */

test('atLeast honours the floor and orders most severe first', () => {
  const rows = writeups.atLeast('Critical');
  assert.ok(rows.length >= 1, 'no Critical cases');
  assert.ok(rows.every((entry) => entry.severity === 'Critical'),
    'atLeast("Critical") returned a lower severity');
  const all = writeups.atLeast('Low');
  for (let i = 1; i < all.length; i += 1) {
    assert.ok(writeups.severityRank(all[i - 1].severity) >= writeups.severityRank(all[i].severity),
      'results are not ordered by severity');
  }
});

test('search finds a case by class name', () => {
  const rows = writeups.search({ q: 'ssrf' });
  assert.ok(rows.length >= 2, `expected several SSRF cases, got ${rows.length}`);
  assert.ok(rows.some((entry) => entry.id.startsWith('ssrf')), 'no ssrf case matched');
});

test('search finds a case by symptom, not just by id', () => {
  /* An operator mid-engagement searches for what they observed. */
  const rows = writeups.search({ q: 'metadata' });
  assert.ok(rows.some((entry) => entry.id === 'ssrf-cloud-metadata'),
    'searching the symptom did not reach the case');
});

test('search by severity filter composes with text', () => {
  const rows = writeups.search({ q: 'injection', severity: 'Critical' });
  assert.ok(rows.every((entry) => writeups.severityRank(entry.severity) >= 3),
    'severity filter leaked a lower case');
});

test('search with no match returns empty, not everything', () => {
  const rows = writeups.search({ q: 'zzzz-no-such-case-zzzz' });
  assert.strictEqual(rows.length, 0, 'a nonsense query returned results');
});

test('unknown id is null, not a throw', () => {
  assert.strictEqual(writeups.get('nope-not-a-case'), null);
  assert.strictEqual(writeups.brief('nope-not-a-case'), null);
});

/* ------------------------------- bypass -------------------------------- */

test('bypassesFor returns the whole ladder without an observation', () => {
  const ladder = writeups.bypassesFor('ssti-jinja');
  assert.ok(ladder.length >= 4, `expected a real ladder, got ${ladder.length}`);
});

test('bypassesFor narrows to the observed filter', () => {
  const ladder = writeups.bypassesFor('ssti-jinja', 'quotes');
  assert.ok(ladder.length >= 1, 'the quotes rung was not found');
  assert.ok(ladder.length < writeups.bypassesFor('ssti-jinja').length,
    'the observation did not narrow the ladder');
});

test('a case with no ladder returns empty rather than undefined', () => {
  const empty = writeups.bypassesFor('security-headers');
  assert.ok(Array.isArray(empty), 'bypassesFor did not return an array');
});

/* -------------------------------- brief -------------------------------- */

test('brief contains the proof and the control', () => {
  const text = writeups.brief('idor-cross-account');
  assert.match(text, /Proof/);
  assert.match(text, /Negative/);
  assert.match(text, /High/);
});

test('brief names the escalation when one exists', () => {
  const text = writeups.brief('sqli-error');
  assert.match(text, /Escalation/);
  assert.match(text, /Critical/);
});

/* -------------------------------- counts ------------------------------- */

test('counts add up to the case total', () => {
  const c = writeups.counts();
  const sum = Object.values(c.bySeverity).reduce((a, b) => a + b, 0);
  assert.strictEqual(sum, c.total, 'severity buckets do not sum to the total');
  assert.ok(c.total >= 20, `expected a real library, got ${c.total}`);
  assert.ok(c.bypassRungs >= 50, `expected a real ladder set, got ${c.bypassRungs}`);
});

test('the library spans the whole severity range', () => {
  const c = writeups.counts();
  for (const severity of writeups.SEVERITY_ORDER) {
    assert.ok(c.bySeverity[severity] > 0, `no ${severity} case at all`);
  }
});

/* ---------------------------- false positives --------------------------- */

test('every false-positive class states a verdict and a flip', () => {
  const verdicts = new Set(['invalid', 'informative', 'duplicate', 'out-of-scope', 'noisy']);
  for (const entry of writeups.FALSE_POSITIVES) {
    assert.ok(verdicts.has(entry.closes), `${entry.id} has an unknown verdict "${entry.closes}"`);
    for (const field of ['class', 'because', 'flip', 'test']) {
      assert.ok(entry[field] && String(entry[field]).trim().length > 8,
        `${entry.id} is missing a usable ${field}`);
    }
  }
});

test('false-positive ids are unique slugs', () => {
  const seen = new Set();
  for (const entry of writeups.FALSE_POSITIVES) {
    assert.match(entry.id, /^[a-z0-9][a-z0-9-]{1,40}$/, `${entry.id} is not a slug`);
    assert.ok(!seen.has(entry.id), `duplicate false-positive id ${entry.id}`);
    seen.add(entry.id);
  }
});

test('the false-positive set covers the verdicts that actually close reports', () => {
  const verdicts = new Set(writeups.FALSE_POSITIVES.map((entry) => entry.closes));
  for (const verdict of ['invalid', 'informative', 'duplicate', 'out-of-scope']) {
    assert.ok(verdicts.has(verdict), `no false-positive class closes as ${verdict}`);
  }
});

test('falsePositive() filters by verdict and by text', () => {
  const invalid = writeups.falsePositive({ closes: 'invalid' });
  assert.ok(invalid.length >= 3, `expected several invalid classes, got ${invalid.length}`);
  assert.ok(invalid.every((entry) => entry.closes === 'invalid'), 'verdict filter leaked');
  const cors = writeups.falsePositive({ q: 'cors' });
  assert.ok(cors.some((entry) => entry.id === 'cors-permissive'), 'text search missed the CORS class');
  assert.strictEqual(writeups.falsePositive({ q: 'zzzz-nothing-zzzz' }).length, 0, 'nonsense query returned rows');
});

test('fpCheck returns the gate for a known class and null otherwise', () => {
  const text = writeups.fpCheck('missing-headers');
  assert.match(text, /informative/);
  assert.match(text, /Flip/);
  assert.match(text, /Test/);
  assert.strictEqual(writeups.fpCheck('no-such-class'), null);
});

test('counts report the false-positive set size', () => {
  const c = writeups.counts();
  assert.strictEqual(c.falsePositives, writeups.FALSE_POSITIVES.length);
  assert.ok(c.falsePositives >= 20, `expected a real taxonomy, got ${c.falsePositives}`);
});

test('the expanded library still keeps one control per case', () => {
  /* The second pass added cases; the control rule has to survive it. */
  for (const entry of writeups.CASES) {
    assert.ok(String(entry.reject || '').length > 20, `${entry.id} lost its negative control in the expansion`);
  }
});

console.log(`\n  ${passed} passed, ${failed} failed\n`);
process.exit(failed === 0 ? 0 : 1);