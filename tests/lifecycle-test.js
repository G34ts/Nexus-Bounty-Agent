'use strict';

/**
 * Lifecycle tests: fingerprint stability, de-duplication, retest diff.
 *
 * The feature exists to answer two questions the pipeline could not answer
 * before:
 *
 *   "is this the same bug I already reported?"  -> fingerprint + dedupe
 *   "what changed since the last scan?"         -> diff + lifecycle state
 *
 * Every assertion below pins one of those answers against a throwaway database,
 * so a regression here cannot silently inflate an operator's finding count or
 * report a fixed bug as still open.
 *
 *   node tests/lifecycle-test.js
 */

const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const lifecycle = require('../lib/lifecycle');

/* Throwaway DB before the store is required: NEXUS_DB_PATH is read at load. */
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-lifecycle-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'test.db');
const store = require('../database/db');

let passed = 0;
const failures = [];

function test(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failures.push({ name, err });
    console.log(`  FAIL  ${name}\n        ${err.message}`);
  }
}

/* ------------------------------------------------------------------ *
 * fingerprint + normalisation
 * ------------------------------------------------------------------ */

test('scheme and default port do not change identity', () => {
  const a = lifecycle.fingerprint({ templateId: 'xss', endpoint: 'https://a.example.com/x/' });
  const b = lifecycle.fingerprint({ templateId: 'xss', endpoint: 'http://A.EXAMPLE.COM:80/x' });
  assert.strictEqual(a, b);
});

test('host case and redundant slashes do not change identity', () => {
  const a = lifecycle.fingerprint({ templateId: 't', endpoint: 'https://API.example.com/a/b/' });
  const b = lifecycle.fingerprint({ templateId: 't', endpoint: 'https://api.example.com/a/b' });
  assert.strictEqual(a, b);
});

test('non-default port is part of identity', () => {
  const a = lifecycle.fingerprint({ templateId: 't', endpoint: 'https://api.example.com:8443/x' });
  const b = lifecycle.fingerprint({ templateId: 't', endpoint: 'https://api.example.com/x' });
  assert.notStrictEqual(a, b);
});

test('query parameter order is not identity', () => {
  const a = lifecycle.fingerprint({ templateId: 't', endpoint: 'https://a.example.com/x?b=2&a=1' });
  const b = lifecycle.fingerprint({ templateId: 't', endpoint: 'https://a.example.com/x?a=1&b=2' });
  assert.strictEqual(a, b);
});

test('volatile query parameters are dropped', () => {
  const a = lifecycle.fingerprint({ templateId: 't', endpoint: 'https://a.example.com/x?_t=1712345678&cb=9' });
  const b = lifecycle.fingerprint({ templateId: 't', endpoint: 'https://a.example.com/x' });
  assert.strictEqual(a, b);
});

test('identity-bearing query parameters are kept', () => {
  const a = lifecycle.fingerprint({ templateId: 't', endpoint: 'https://a.example.com/x?id=1' });
  const b = lifecycle.fingerprint({ templateId: 't', endpoint: 'https://a.example.com/x?id=2' });
  assert.notStrictEqual(a, b, 'id= is not volatile and must separate findings');
});

test('different templates on one URL are different findings', () => {
  const a = lifecycle.fingerprint({ templateId: 'cve-2021-44228', endpoint: 'https://a.example.com/' });
  const b = lifecycle.fingerprint({ templateId: 'exposed-panel', endpoint: 'https://a.example.com/' });
  assert.notStrictEqual(a, b);
});

test('different matchers on one template are different findings', () => {
  const base = { templateId: 't', endpoint: 'https://a.example.com/' };
  assert.notStrictEqual(
    lifecycle.fingerprint({ ...base, matcher: 'word-1' }),
    lifecycle.fingerprint({ ...base, matcher: 'status-2' })
  );
});

test('fingerprint is stable across calls and 16 hex chars', () => {
  const one = lifecycle.fingerprint({ templateId: 't', endpoint: 'https://a.example.com/x' });
  const two = lifecycle.fingerprint({ templateId: 't', endpoint: 'https://a.example.com/x' });
  assert.strictEqual(one, two);
  assert.match(one, /^[0-9a-f]{16}$/);
});

test('endpoint normalisation keeps IPv6 distinct by port', () => {
  assert.strictEqual(lifecycle.normalizeEndpoint('[::1]:8080/x').key, '[::1]:8080/x');
  assert.strictEqual(lifecycle.normalizeEndpoint('[::1]:80/x').key, '[::1]/x');
});

test('unknown matcher name in proof does not throw', () => {
  assert.strictEqual(lifecycle.matcherFromProof('not json'), '');
  assert.strictEqual(lifecycle.matcherFromProof(null), '');
  assert.strictEqual(lifecycle.matcherFromProof(JSON.stringify({ matcher: 'word-1' })), 'word-1');
});

/* ------------------------------------------------------------------ *
 * diff
 * ------------------------------------------------------------------ */

test('diff partitions added / persistent / resolved', () => {
  const previous = [
    { fingerprint: 'aaa', severity: 'High' },
    { fingerprint: 'bbb', severity: 'Low' },
  ];
  const current = [
    { fingerprint: 'aaa', severity: 'High' },
    { fingerprint: 'ccc', severity: 'Critical' },
  ];
  const out = lifecycle.diff(previous, current);
  assert.deepStrictEqual(out.added.map((r) => r.fingerprint), ['ccc']);
  assert.deepStrictEqual(out.persistent.map((r) => r.fingerprint), ['aaa']);
  assert.deepStrictEqual(out.resolved.map((r) => r.fingerprint), ['bbb']);
  assert.strictEqual(out.counts.current, 2);
  assert.strictEqual(out.counts.previous, 2);
});

test('a returning fingerprint is a regression, not a new finding', () => {
  const out = lifecycle.diff(
    [{ fingerprint: 'aaa', severity: 'High' }],
    [{ fingerprint: 'aaa', severity: 'High' }],
    { resolvedHistory: new Set(['aaa']) }
  );
  /* Present in both runs: persistent wins over the history flag. */
  assert.strictEqual(out.regressed.length, 0);
  assert.strictEqual(out.persistent.length, 1);

  const gone = lifecycle.diff([], [{ fingerprint: 'aaa', severity: 'High' }], {
    resolvedHistory: new Set(['aaa']),
  });
  assert.strictEqual(gone.regressed.length, 1);
  assert.strictEqual(gone.added.length, 0);
});

test('rows without a fingerprint are ignored, never matched', () => {
  const out = lifecycle.diff(
    [{ fingerprint: null, severity: 'High' }],
    [{ fingerprint: null, severity: 'High' }]
  );
  assert.strictEqual(out.counts.current, 0);
  assert.strictEqual(out.counts.previous, 0);
  assert.strictEqual(out.added.length, 0);
  assert.strictEqual(out.persistent.length, 0);
});

test('duplicate fingerprints inside one run collapse to one', () => {
  const out = lifecycle.diff([], [
    { fingerprint: 'aaa', severity: 'High' },
    { fingerprint: 'aaa', severity: 'High' },
  ]);
  assert.strictEqual(out.counts.current, 1);
  assert.strictEqual(out.added.length, 1);
});

test('diff output is severity ordered', () => {
  const out = lifecycle.diff([], [
    { fingerprint: 'low', severity: 'Low' },
    { fingerprint: 'crit', severity: 'Critical' },
    { fingerprint: 'med', severity: 'Med' },
  ]);
  assert.deepStrictEqual(out.added.map((r) => r.severity), ['Critical', 'Med', 'Low']);
  assert.strictEqual(out.bySeverity.added.Critical, 1);
});

/* ------------------------------------------------------------------ *
 * store: dedupe and state machine
 * ------------------------------------------------------------------ */

const target = store.createTarget({ apexDomain: 'target.example' });

function openScan(id) {
  store.createScan(id, target.id);
  store.markScanRunning(id);
  store.finishScan(id, 'completed');
  return id;
}

const scan1 = openScan('scan_1');

test('first sighting is new and counted once', () => {
  const f = store.addFinding({
    targetId: target.id,
    scanId: scan1,
    severity: 'High',
    title: 'XSS',
    endpoint: 'https://a.target.example/x/',
    templateId: 'xss-reflect',
  });
  assert.strictEqual(f.lifecycle, 'new');
  assert.strictEqual(f.seen_count, 1);
  assert.match(f.fingerprint, /^[0-9a-f]{16}$/);
});

const first = store.findingsForScan(scan1)[0];

test('same bug in one scan is not inserted twice', () => {
  const before = store.findingsForScan(scan1).length;
  store.addFinding({
    targetId: target.id,
    scanId: scan1,
    severity: 'High',
    title: 'XSS',
    endpoint: 'http://A.target.example:80/x',
    templateId: 'xss-reflect',
  });
  assert.strictEqual(store.findingsForScan(scan1).length, before, 'in-scan dedupe failed');
});

const scan2 = openScan('scan_2');

test('second scan marks the same bug recurring', () => {
  const f = store.addFinding({
    targetId: target.id,
    scanId: scan2,
    severity: 'High',
    title: 'XSS',
    endpoint: 'https://a.target.example/x?_t=999',
    templateId: 'xss-reflect',
  });
  assert.strictEqual(f.lifecycle, 'recurring');
  assert.strictEqual(f.seen_count, 2);
  assert.strictEqual(f.first_seen_scan, scan1, 'first sighting must not move');
  assert.strictEqual(f.last_seen_scan, scan2);

  /* The superseded row stays readable and still says the bug was open. */
  assert.strictEqual(store.getFinding(first.id).lifecycle, 'recurring');
});

test('scan 2 recognises no new findings', () => {
  const diff = store.findingsWithFingerprint(scan2);
  assert.strictEqual(diff.length, 1);
});

/* A scan that no longer reports the bug: reconcile must resolve it. */
const scan3 = openScan('scan_3');

test('vanished finding is resolved by reconcile', () => {
  const { resolved } = store.reconcileScan(target.id, scan3);
  assert.strictEqual(resolved, 2, 'both open sightings of the same fingerprint close');
  const open = store.openLifecycleCounts(target.id);
  assert.strictEqual(open.resolved, 1, 'resolved is counted once per fingerprint');
  assert.strictEqual(open.recurring + open.new, 0);
});

const scan4 = openScan('scan_4');

test('a bug that comes back is regressed, not new', () => {
  const f = store.addFinding({
    targetId: target.id,
    scanId: scan4,
    severity: 'High',
    title: 'XSS',
    endpoint: 'https://a.target.example/x',
    templateId: 'xss-reflect',
  });
  assert.strictEqual(f.lifecycle, 'regressed');
  assert.strictEqual(f.seen_count, 3);
  const open = store.openLifecycleCounts(target.id);
  assert.strictEqual(open.regressed, 1);
  assert.strictEqual(open.new, 0);
});

test('history returns every sighting in order', () => {
  const history = store.historyFor(target.id, first.fingerprint);
  /* Both sightings were absent from scan_3, so both are resolved; scan_4 is a
     new regressed sighting. Keeping the previous sighting resolved is what makes
     the regression detectable - rewriting it to `recurring` erased the only
     record that the bug had once been closed. */
  assert.deepStrictEqual(
    history.map((r) => `${r.scan_id}:${r.lifecycle}`),
    ['scan_1:resolved', 'scan_2:resolved', 'scan_4:regressed']
  );
});

test('manual findings are fingerprinted too', () => {
  const manual = store.addFinding({
    targetId: target.id,
    severity: 'Med',
    title: 'Manual: open S3 bucket',
    endpoint: 'https://bucket.target.example/',
    templateId: null,
  });
  assert.match(manual.fingerprint, /^[0-9a-f]{16}$/);
  assert.strictEqual(manual.lifecycle, 'new');
});

test('manual resolve is idempotent and auditable state', () => {
  const manual = store.findingsForTarget(target.id).find((f) => f.lifecycle === 'new');
  const once = store.resolveFinding(manual.id);
  const twice = store.resolveFinding(manual.id);
  assert.strictEqual(once.lifecycle, 'resolved');
  assert.strictEqual(twice.lifecycle, 'resolved');
});

test('reconcile is scoped to one target', () => {
  const other = store.createTarget({ apexDomain: 'other.example' });
  store.createScan('scan_other', other.id);
  store.markScanRunning('scan_other');
  store.finishScan('scan_other', 'completed');
  store.createScan('scan_other_2', other.id);
  store.markScanRunning('scan_other_2');
  store.finishScan('scan_other_2', 'completed');
  store.addFinding({
    targetId: other.id,
    scanId: 'scan_other',
    severity: 'Critical',
    title: 'Other',
    endpoint: 'https://a.other.example/x',
    templateId: 't',
  });
  const before = store.getFinding(store.findingsForTarget(other.id)[0].id).lifecycle;

  /* Reconciling the *main* target against a scan it never ran must not touch
     the other target's findings. */
  store.reconcileScan(target.id, scan4);

  const after = store.openLifecycleCounts(other.id);
  assert.strictEqual(after.resolved, 0, 'foreign reconcile resolved another target');
  assert.strictEqual(after[before], 1, `other target state changed: ${before} -> ${JSON.stringify(after)}`);
});

test('previousScan skips the scan being compared', () => {
  const prev = store.previousScan(target.id, scan4);
  assert.ok(prev, 'expected a baseline scan');
  assert.notStrictEqual(prev.id, scan4);
});

/* ------------------------------------------------------------------ *
 * cleanup
 * ------------------------------------------------------------------ */

store.close();
fs.rmSync(TMP, { recursive: true, force: true });

console.log(`\n  ${passed} passed, ${failures.length} failed`);
if (failures.length) process.exit(1);