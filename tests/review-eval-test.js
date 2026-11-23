'use strict';

/**
 * Offline review evaluation.
 *
 * Fixtures are the 2026-11-23 batch plus one verdict with no linked attempt:
 * seven reviewed findings (five refuted, two informational), four triage
 * closures, and a missing attempt. The evaluator must count reportability,
 * linkage, evidence references, telemetry and reasons without inventing a rate
 * from a small sample.
 *
 * Run: node tests/review-eval-test.js
 */

const reviewEval = require('../lib/review-eval');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const reviewed = [
  ...[197, 198, 190, 191, 195].map((id) => ({
    id,
    scan_id: 'scan_a',
    template_id: id === 197 || id === 198 ? 'family:jndi' : 'script:api-auth-missing',
    technical_assessment: 'refuted',
    reporting_disposition: 'excluded',
    triage: 'needs-control',
  })),
  ...[192, 196].map((id) => ({
    id,
    scan_id: 'scan_a',
    template_id: 'script:metadata',
    technical_assessment: 'confirmed',
    reporting_disposition: 'informational',
    triage: null,
  })),
];
const closures = [188, 189, 193, 194].map((id) => ({
  id,
  scan_id: 'scan_a',
  template_id: 'script:headers',
  technical_assessment: null,
  reporting_disposition: null,
  triage: 'closed:missing-headers',
}));
const orphan = {
  id: 999,
  scan_id: 'scan_b',
  template_id: 'script:smuggling',
  technical_assessment: 'refuted',
  reporting_disposition: 'excluded',
  triage: null,
};

const findings = [...reviewed, ...closures, orphan];

const corpus = {
  reviews: [...reviewed, orphan].map((row) => ({
    finding_id: row.id,
    technical_assessment: row.technical_assessment,
    reporting_disposition: row.reporting_disposition,
    template_id: row.template_id,
    scan_id: row.scan_id,
  })),
  experiments: reviewed.map((row, index) => ({
    id: index + 1,
    finding_id: row.id,
    scan_id: row.scan_id,
    detector: String(row.template_id).replace(/^(script|family):/, ''),
    outcome: 'proven',
    identity: null,
    egress: 'direct',
    created_at: '2026-11-23 06:00:00',
    target_id: 1,
  })),
};

const report = reviewEval.evaluate({
  findings,
  corpus,
  reasonCounts: {
    total: 8,
    unclassified: 6,
    codes: [
      { code: 'status-only', label: 'Status/length differed, content did not', category: 'route-shape', total: 2 },
      { code: 'timing-noise', label: 'Timing difference did not reproduce', category: 'timing', total: 1 },
      { code: 'unclassified', label: null, category: null, total: 6 },
    ],
  },
  evidence: { reviews: 8, with_refs: 1, without_refs: 7 },
  telemetry: { scans: 3, withTelemetry: 2, withoutTelemetry: 1, legacy: 1 },
  windowDays: 3650,
});

console.log('\nsample and reportability');
check('eight verdicts are the sample, one without an attempt', report.sample.judged === 8, String(report.sample.judged));
check('six refuted and two confirmed', report.sample.refuted === 6 && report.sample.confirmed === 2);
check('informational confirmations are separate', report.sample.informational === 2);
check('four triage closures are counted but not as reviews', report.sample.closedByTriage === 4 && report.sample.reviewed === 8);
check('zero reportable findings', report.reportability.reportable === 0);
check('confirmed-but-withheld is two', report.reportability.confirmedButWithheld === 2);
check('a small sample says so instead of a precision claim',
  report.sample.smallSample === true && /not estimates/.test(report.sample.note), report.sample.note);

console.log('\nagreement');
check('agreement uses confirmed over judged', report.agreement.value === Number((2 / 8).toFixed(3)), String(report.agreement.value));
check('vulnerability agreement excludes informational', report.agreement.vulnerabilityValue === 0, String(report.agreement.vulnerabilityValue));

console.log('\nlinkage and conflicts');
check('seven verdicts have an attempt', report.linkage.labelled === 7, String(report.linkage.labelled));
check('one verdict is orphaned', report.linkage.orphaned === 1, String(report.linkage.orphaned));
check('the orphan is unrecoverable', report.linkage.unrecoverable === 1);
check('five positive attempts were refused by the review', report.conflicts.count === 5, String(report.conflicts.count));
check('the conflict rate is over judged findings', report.conflicts.rate === Number((5 / 8 * 100).toFixed(1)), String(report.conflicts.rate));

console.log('\nevidence and telemetry');
check('evidence reference coverage is 1/8', report.evidence.withRefs === 1 && report.evidence.coverage === 12.5, JSON.stringify(report.evidence));
check('telemetry coverage is 2/3', report.telemetry.coverage === Number((2 / 3 * 100).toFixed(1)), String(report.telemetry.coverage));
check('legacy telemetry is labelled', report.telemetry.legacy === 1);

console.log('\nreasons');
check('the reason summary keeps the unclassified bucket', report.reasons.unclassified === 6);
check('recurring codes are ordered by count', report.reasons.codes[0].code === 'unclassified' && report.reasons.codes[1].code === 'status-only');

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);