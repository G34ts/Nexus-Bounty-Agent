'use strict';

/**
 * WAF coverage model tests.
 *
 * The point of these assertions is that a gap cannot be invented: every entry
 * must carry evidence, a validation step and at least one payload, and the
 * inventory must actually be loaded from the generated profile.
 *
 *   node tests/waf-test.js
 */

const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const waf = require('../lib/waf');

let passed = 0;
const cases = [];
const test = (name, fn) => cases.push({ name, fn });

/* ------------------------------------------------------------- inventory */

test('profile file exists and parses', () => {
  const p = path.join(__dirname, '..', 'config', 'waf-profile.json');
  assert.ok(fs.existsSync(p), 'config/waf-profile.json is missing — run tools/build-waf-profile.py');
  const data = JSON.parse(fs.readFileSync(p, 'utf8'));
  assert.ok(Array.isArray(data.f5.policies) && data.f5.policies.length >= 2, 'expected F5 policies');
  assert.ok(Array.isArray(data.imperva.policies) && data.imperva.policies.length > 0, 'expected Imperva policies');
  assert.ok(data.sources.f5Policy, 'source names recorded');
});

test('profile records operator-export provenance', () => {
  const data = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'config', 'waf-profile.json'), 'utf8'));
  assert.strictEqual(data.synthetic, false, 'the committed profile must not be synthetic');
  assert.strictEqual(data.sources.f5Policy, 'f5-rules-20261019.csv');
  assert.strictEqual(data.sources.f5Signatures, 'f5-rules-20261019-signatures.csv');
  assert.strictEqual(data.sources.imperva, 'Imperva_Rule_Descriptions (1).xlsx');
});
test('summary reflects the export, not a constant', () => {
  const s = waf.summary();
  assert.strictEqual(s.loaded, true);
  const f5 = s.f5.policies;
  assert.ok(f5.every((p) => Number.isInteger(p.signatures) && p.signatures > 0));

  const stagedOnly = f5.filter((p) => p.blocking === 0);
  assert.ok(stagedOnly.length >= 1, 'expected at least one monitor-only policy in the export');
  assert.ok(stagedOnly.every((p) => p.staging === p.signatures));

  const blocking = f5.filter((p) => p.blocking > 0);
  assert.ok(blocking.length >= 1);
  assert.ok(blocking.every((p) => p.staging > 0), 'blocking policies still carry staged signatures');

  assert.ok(s.imperva.totals.disabled > 0, 'expected disabled Imperva rules');
});

/* ------------------------------------------------------------------ gaps */

test('every gap is complete and evidence-backed', () => {
  const gaps = waf.gaps();
  assert.ok(gaps.length >= 12, `expected >= 12 gaps, got ${gaps.length}`);

  for (const gap of gaps) {
    assert.ok(gap.id && gap.title, 'gap id/title');
    assert.ok(['Critical', 'High', 'Medium', 'Low'].includes(gap.severity), `${gap.id}: severity`);
    assert.ok(['F5 BIG-IP ASM', 'Imperva SecureSphere', 'F5 + Imperva'].includes(gap.waf), `${gap.id}: waf`);
    assert.ok(gap.evidence && (gap.evidence.rule || gap.evidence.rules || gap.evidence.field), `${gap.id}: evidence`);
    assert.ok(gap.why.length > 40, `${gap.id}: why is too thin`);
    assert.ok(gap.impact.length > 40, `${gap.id}: impact is too thin`);
    assert.ok(gap.test.length > 40, `${gap.id}: validation step is too thin`);
    assert.ok(Array.isArray(gap.payloads) && gap.payloads.length >= 1, `${gap.id}: payloads`);
    for (const p of gap.payloads) {
      assert.ok(p.label && p.payload && p.note, `${gap.id}: payload fields`);
    }
  }
});

test('gap ids are unique and lookup works both ways', () => {
  const ids = waf.gaps().map((g) => g.id);
  assert.strictEqual(new Set(ids).size, ids.length, 'duplicate gap id');
  for (const id of ids) {
    assert.ok(waf.gapById(id), `gapById missed ${id}`);
  }
  assert.strictEqual(waf.gapById('nope'), null);
});

test('payload flattening preserves the gap link and filters', () => {
  const all = waf.payloads();
  assert.ok(all.length >= 40, `expected >= 40 payloads, got ${all.length}`);
  assert.ok(all.every((p) => p.gap && p.waf && p.severity && p.payload));
  assert.strictEqual(all.length, waf.gaps().reduce((n, g) => n + g.payloads.length, 0));

  const imperva = waf.payloads({ waf: 'imperva' });
  assert.ok(imperva.length > 0);
  assert.ok(imperva.every((p) => p.waf.includes('Imperva')));

  const one = waf.payloads({ gap: 'imp-double-encoding' });
  assert.ok(one.length >= 2);
  assert.ok(one.every((p) => p.gap === 'imp-double-encoding'));
});

test('live evidence attaches real counts to F5 gaps', () => {
  const gap = waf.gaps().find((g) => g.id === 'f5-staging-rce');
  assert.ok(gap.live, 'expected live evidence');
  assert.ok(gap.live.policies.length >= 2);
  assert.ok(gap.live.totalStagingOnBlockingPolicies >= 72);
});

/* ------------------------------------------------------------------- run */

for (const { name, fn } of cases) {
  try {
    fn();
    passed += 1;
    console.log(`  ok   ${name}`);
  } catch (err) {
    console.log(`  FAIL ${name}`);
    console.log(`       ${err.message}`);
    process.exitCode = 1;
  }
}
console.log(`\n  ${passed} passed, ${cases.length - passed} failed`);
if (passed !== cases.length) process.exitCode = 1;