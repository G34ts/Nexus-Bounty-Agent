'use strict';

/**
 * hunt library regression suite
 * ---------------------------------------------------------------------------
 * The payload forge and the rule packs are data, so the tests are about shape
 * and bounds rather than behaviour:
 *
 *   - every family is complete and carries the fields the UI renders
 *   - no duplicate payload inside a family/context pair
 *   - synthesis is deterministic and actually encodes
 *   - every rule pack maps onto options the server's validator accepts
 *     (a preset that sends maxEndpoints 5 dies at request time — that is the
 *      regression this suite exists to catch)
 *
 *   node tests/hunt-test.js
 */

const assert = require('node:assert');
const hunt = require('../lib/hunt');

let passed = 0;
const cases = [];
const test = (name, fn) => cases.push({ name, fn });

const ALLOWED_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
const ALLOWED_STAGES = ['subfinder', 'dnsx', 'katana', 'nuclei'];
const TAG_RE = /^[a-z0-9_,-]*$/i;

/* ------------------------------------------------------------------ shape */

test('library is populated', () => {
  const counts = hunt.counts();
  assert.ok(counts.families >= 16, `expected >= 16 families, got ${counts.families}`);
  assert.ok(counts.payloads >= 150, `expected >= 150 payloads, got ${counts.payloads}`);
  assert.ok(counts.packs >= 10, `expected >= 10 rule packs, got ${counts.packs}`);
  assert.ok(counts.rules >= 30, `expected >= 30 manual rules, got ${counts.rules}`);
});

test('every family is complete', () => {
  for (const family of hunt.families()) {
    assert.ok(family.id && family.label && family.short, `family missing id/label: ${family.id}`);
    assert.match(family.cwe, /^CWE-\d+$/, `${family.id}: cwe`);
    assert.ok(['Critical', 'High', 'Med', 'Low'].includes(family.severity), `${family.id}: severity`);
    assert.ok(family.where.length > 10, `${family.id}: where`);
    assert.ok(family.confirm.length > 10, `${family.id}: confirm`);
    assert.ok(Array.isArray(family.contexts) && family.contexts.length, `${family.id}: contexts`);
    assert.ok(family.count >= 4, `${family.id}: expected >= 4 payloads, got ${family.count}`);
  }
});

test('payloads are unique inside a family/context pair', () => {
  const seen = new Set();
  for (const row of hunt.search({ limit: 2000 })) {
    const key = `${row.family}\u0000${row.context}\u0000${row.payload}`;
    assert.ok(!seen.has(key), `duplicate payload: ${row.family}/${row.context} ${row.payload.slice(0, 40)}`);
    seen.add(key);
  }
});

test('payloads belong to a declared family and context', () => {
  const families = new Map(hunt.families().map((f) => [f.id, f]));
  for (const row of hunt.search({ limit: 2000 })) {
    assert.ok(families.has(row.family), `unknown family on payload: ${row.family}`);
    assert.ok(row.payload.trim().length > 0, 'empty payload');
    assert.ok(row.note.length > 0, `payload without a note: ${row.payload.slice(0, 40)}`);
  }
});

/* ----------------------------------------------------------------- filter */

test('search filters by family and context', () => {
  const ssrf = hunt.search({ family: 'ssrf' });
  assert.ok(ssrf.length >= 4);
  assert.ok(ssrf.every((row) => row.family === 'ssrf'));

  const meta = hunt.search({ family: 'ssrf', context: 'metadata' });
  assert.ok(meta.length >= 3, 'expected metadata payloads');
  assert.ok(meta.every((row) => row.context === 'metadata'));
});

test('search finds text inside a payload', () => {
  const rows = hunt.search({ q: '169.254.169.254' });
  assert.ok(rows.length >= 2, 'expected IMDS references');
  assert.ok(rows.every((row) => row.payload.includes('169.254.169.254')));
});

test('unknown family filters to nothing rather than throwing', () => {
  assert.deepStrictEqual(hunt.search({ family: 'nope' }), []);
});

/* ------------------------------------------------------------- synthesis */

test('synthesis throws a typed error for an unknown family', () => {
  assert.throws(
    () => hunt.synthesize({ family: 'not-a-family' }),
    (err) => err.code === 'UNKNOWN_FAMILY'
  );
});

test('synthesis is deterministic', () => {
  const a = hunt.synthesize({ family: 'xss', context: 'attr', limit: 20 });
  const b = hunt.synthesize({ family: 'xss', context: 'attr', limit: 20 });
  assert.deepStrictEqual(a.rows, b.rows);
});

test('synthesis encodes rather than echoing', () => {
  const result = hunt.synthesize({
    family: 'xss',
    payload: '<script>alert(1)</script>',
    encodings: ['url'],
    limit: 5,
  });
  assert.ok(result.rows.length >= 1);
  assert.strictEqual(result.rows[0].transform, 'url');
  assert.strictEqual(result.rows[0].variant, '%3Cscript%3Ealert(1)%3C%2Fscript%3E');
});

test('synthesis respects the row limit', () => {
  const result = hunt.synthesize({ family: 'sqli', limit: 7 });
  assert.strictEqual(result.rows.length, 7);
  assert.ok(result.count >= 7, 'count reports the untruncated total');
});

test('raw encoding never emits a duplicate row', () => {
  const result = hunt.synthesize({ family: 'cors', encodings: ['raw'], limit: 50 });
  for (const row of result.rows) {
    assert.notStrictEqual(row.transform, 'raw');
  }
});

/* ----------------------------------------------------------- rule packs */

test('every rule pack maps to options the server accepts', () => {
  for (const pack of hunt.packs()) {
    const options = hunt.packToScanOptions(pack.id);

    assert.deepStrictEqual(
      options.severity.split(',').filter((s) => !ALLOWED_SEVERITIES.includes(s)),
      [],
      `${pack.id}: severity outside the validator`
    );
    assert.ok(TAG_RE.test(options.includeTags), `${pack.id}: includeTags grammar`);
    assert.ok(TAG_RE.test(options.excludeTags), `${pack.id}: excludeTags grammar`);

    assert.ok(options.maxEndpoints >= 10 && options.maxEndpoints <= 2000, `${pack.id}: maxEndpoints ${options.maxEndpoints}`);
    assert.ok(options.timeoutMinutes >= 2 && options.timeoutMinutes <= 180, `${pack.id}: timeoutMinutes ${options.timeoutMinutes}`);
    assert.ok(options.katanaDepth >= 1 && options.katanaDepth <= 3, `${pack.id}: katanaDepth ${options.katanaDepth}`);
    assert.ok(options.rateLimit >= 1 && options.rateLimit <= 500, `${pack.id}: rateLimit ${options.rateLimit}`);

    for (const stage of options.skipStages) {
      assert.ok(ALLOWED_STAGES.includes(stage), `${pack.id}: "${stage}" is not skippable`);
    }
    /* The server refuses to skip subfinder without a seed URL; a pack must
       never ship a combination the form cannot submit. */
    if (options.skipStages.includes('subfinder')) {
      assert.fail(`${pack.id}: skips subfinder without seed URLs`);
    }
  }
});

test('every rule pack has a manual checklist', () => {
  for (const pack of hunt.packs()) {
    assert.ok(pack.manual.length >= 2, `${pack.id}: needs at least two manual rules`);
    assert.ok(pack.intent.length > 20, `${pack.id}: intent too thin`);
    for (const rule of pack.manual) {
      assert.ok(rule.length > 15, `${pack.id}: rule too thin: ${rule}`);
    }
  }
});

test('pack lookup is case-insensitive and typed on miss', () => {
  assert.ok(hunt.packById('TAKEOVER'));
  assert.strictEqual(hunt.packById('nope'), null);
  assert.throws(
    () => hunt.packToScanOptions('nope'),
    (err) => err.code === 'UNKNOWN_PACK'
  );
});

/* -------------------------------------------------------- merged selection */

test('merging packs unions detections and keeps the budget inside bounds', () => {
  const merged = hunt.mergePacks(['takeover', 'secrets', 'api']);
  assert.deepStrictEqual(merged.packs, ['takeover', 'secrets', 'api']);
  assert.strictEqual(merged.options.severity, 'high,critical,medium');
  assert.ok(merged.options.includeTags.includes('takeover'));
  assert.ok(merged.options.includeTags.includes('swagger'));
  assert.ok(merged.options.includeTags.length <= 8000, 'tag string must fit the validator');
  assert.ok(merged.options.excludeTags.length <= 8000);
  assert.strictEqual(merged.options.maxEndpoints, 120);
  assert.strictEqual(merged.options.timeoutMinutes, 35);
  assert.strictEqual(merged.options.katanaDepth, 3);
  assert.strictEqual(merged.options.rateLimit, 100);
  assert.deepStrictEqual(merged.options.skipStages, [], 'a stage is only skipped when every pack skips it');
  assert.ok(merged.manual.length >= 8);
});

test('merging every pack stays valid and never skips a stage', () => {
  const all = hunt.packs().map((p) => p.id);
  const merged = hunt.mergePacks(all);
  assert.strictEqual(merged.packs.length, all.length);
  assert.ok(merged.options.maxEndpoints <= 2000);
  assert.ok(merged.options.timeoutMinutes <= 180);
  assert.ok(merged.options.katanaDepth <= 3);
  assert.ok(merged.options.rateLimit >= 1);
  assert.ok(merged.options.includeTags.length <= 8000);
  assert.deepStrictEqual(merged.options.skipStages, []);
  assert.strictEqual(merged.manual.length, hunt.counts().rules, 'every manual rule appears once');
});

test('merge rejects an empty selection and unknown packs', () => {
  assert.throws(() => hunt.mergePacks([]), (err) => err.code === 'EMPTY_SELECTION');
  assert.throws(() => hunt.mergePacks(['nope']), (err) => err.code === 'UNKNOWN_PACK');
});

/* ------------------------------------------------------------------- run */

(async () => {
  for (const { name, fn } of cases) {
    try {
      await fn();
      passed += 1;
      console.log(`  ok   ${name}`);
    } catch (err) {
      console.log(`  FAIL ${name}`);
      console.log(`       ${err.message}`);
      process.exitCode = 1;
    }
  }
  const failed = cases.length - passed;
  console.log(`\n  ${passed} passed, ${failed} failed`);
  if (failed) process.exitCode = 1;
})();