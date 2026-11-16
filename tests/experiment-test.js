'use strict';

/**
 * NEXUS-BOUNTY :: experiment record tests (P2)
 * ---------------------------------------------------------------------------
 * The record has to answer "what was tried, with which code, and what came
 * back" without re-running the scan. That means:
 *
 *   - every attempt is stored, including clean misses and skips, and the two
 *     are distinguishable;
 *   - the detector version travels with the row;
 *   - the evidence blob reconstructs baseline/test/control references;
 *   - an unknown outcome is refused rather than silently stored.
 *
 * Run: node tests/experiment-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-exp-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'test.db');
const store = require('../database/db');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const target = store.createTarget({ apexDomain: 'exp.example', wildcardScope: false, blacklistCidrs: [] });
const scan = { id: 'scan_exp_test_1' };

const proven = store.addExperiment({
  scanId: scan.id,
  targetId: target.id,
  findingId: null,
  stage: 'family',
  detector: 'sqli',
  detectorVersion: 'nexus/0.7.3',
  endpoint: 'https://exp.example/item?id=1',
  method: 'GET',
  param: 'id',
  egress: 'proxy',
  responseClass: 'app',
  outcome: 'proven',
  reason: 'boolean pair agreed across two repeats',
  evidence: {
    baseline: { status: 200, length: 1420, ref: 'baseline#1' },
    test: { status: 200, length: 9811, ref: 'test#1', payload: "1' AND '1'='1" },
    control: { status: 200, length: 1421, ref: 'control#1', payload: "1' AND '1'='2" },
  },
  budget: { requests: 9, quota: 40 },
});

const clean = store.addExperiment({
  scanId: scan.id,
  targetId: target.id,
  stage: 'family',
  detector: 'ssrf',
  detectorVersion: 'nexus/0.7.3',
  endpoint: 'https://exp.example/fetch',
  outcome: 'no-signal',
  reason: 'clean',
  evidence: { status: 'clean', attempts: 4 },
});

let skipped;
try {
  skipped = store.addExperiment({
    scanId: scan.id,
    targetId: target.id,
    stage: 'library',
    detector: 'default-creds',
    detectorVersion: 'nexus/0.7.3',
    outcome: 'untested',
    reason: 'intrusive',
    evidence: { status: 'skipped' },
  });
} catch (err) {
  check('skipped attempt is storable', false, err.message);
}

check('a proven attempt is stored with its version', proven.detector_version === 'nexus/0.7.3',
  String(proven.detector_version));
check('the evidence blob reconstructs baseline/test/control',
  (() => {
    const ev = JSON.parse(proven.evidence_json || '{}');
    return ev.baseline?.ref && ev.test?.ref && ev.control?.ref && ev.test.payload;
  })());
check('timing/budget travels with the row', /"requests":9/.test(String(proven.budget_json)));

check('a clean miss is stored, not dropped', Boolean(clean.id) && clean.outcome === 'no-signal');
check('a skip is distinguishable from a clean miss',
  Boolean(skipped) && skipped.outcome === 'untested' && /intrusive/.test(skipped.reason || ''));

const scanRows = store.experimentsForScan(scan.id, 50);
check('the scan reconstructs every attempt in order', scanRows.length === 3, `rows=${scanRows.length}`);
check('the scan rows keep their outcomes', scanRows.map((r) => r.outcome).join(',') === 'proven,no-signal,untested');

const byDetector = store.experimentsForTarget(target.id, 'sqli', 10);
check('history is queryable per detector', byDetector.length === 1 && byDetector[0].id === proven.id);

let refused = null;
try { store.addExperiment({ targetId: target.id, stage: 'family', detector: 'xss', outcome: 'maybe' }); }
catch (err) { refused = err; }
check('an unknown outcome is refused', Boolean(refused) && refused.code === 'INVALID_OUTCOME');

let noTarget = null;
try { store.addExperiment({ stage: 'family', detector: 'xss', outcome: 'proven' }); }
catch (err) { noTarget = err; }
check('an attempt without a target is refused', Boolean(noTarget) && noTarget.code === 'TARGET_REQUIRED');

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);