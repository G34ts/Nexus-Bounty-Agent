'use strict';

/**
 * Evaluate the local review corpus offline.
 *
 * Read-only: no scan, no network, no write. The same store snapshot produces the
 * same report, which is what makes it usable as a baseline for later changes.
 *
 * Run: node scripts/eval-reviews.js [--json] [--days 3650]
 */

const store = require('../database/db');
const reviewEval = require('../lib/review-eval');

const asJson = process.argv.includes('--json');
const dayIndex = process.argv.indexOf('--days');
const days = dayIndex > -1 ? Math.max(1, Number(process.argv[dayIndex + 1]) || 3650) : 3650;

const findings = store.listFindings(10000);
const corpus = store.learningCorpus();
const reasonCounts = store.reviewReasonCounts(days);
const evidence = store.reviewEvidenceStats();

/* Telemetry completeness is measured over the scans that produced findings:
   a scan with no attempts has nothing to report on. */
const scanIds = new Set(findings.map((f) => f.scan_id).filter(Boolean));
let withTelemetry = 0;
let legacy = 0;
for (const id of scanIds) {
  const bundle = store.scanTelemetry(id);
  if (!bundle) continue;
  withTelemetry += 1;
  if (bundle.recorded) continue;
  if (bundle.legacyLine) legacy += 1;
}

const report = reviewEval.evaluate({
  findings,
  corpus,
  reasonCounts,
  evidence,
  telemetry: {
    scans: scanIds.size,
    withTelemetry,
    withoutTelemetry: Math.max(0, scanIds.size - withTelemetry),
    legacy,
  },
  windowDays: days,
});

if (asJson) {
  console.log(JSON.stringify(report, null, 2));
  store.close();
  process.exit(0);
}

const s = report.sample;
console.log(`review evaluation · ${s.findings} finding(s) in store · window ${days} day(s)`);
console.log(`  reviewed ${s.reviewed} · confirmed ${s.confirmed} · refuted ${s.refuted} · informational ${s.informational}`);
console.log(`  reportable ${report.reportability.reportable} · closed by triage ${s.closedByTriage}`);
console.log(`  sample: ${s.note}`);

console.log('\nagreement');
console.log(`  confirmed/judged       : ${report.agreement.value}`);
console.log(`  eligible/judged (vuln) : ${report.agreement.vulnerabilityValue}`);
console.log(`  ${report.agreement.note}`);

console.log('\nlinkage');
console.log(`  labelled ${report.linkage.labelled}/${report.linkage.reviewed} (${report.linkage.rate}%) · orphaned ${report.linkage.orphaned} · recoverable ${report.linkage.recoverable}`);

if (report.evidence) {
  console.log('\nevidence references');
  console.log(`  ${report.evidence.withRefs}/${report.evidence.reviews} review row(s) name local evidence (${report.evidence.coverage}%)`);
}

if (report.telemetry) {
  console.log('\ntool telemetry');
  console.log(`  ${report.telemetry.withTelemetry}/${report.telemetry.scans} scan(s) with counters (${report.telemetry.coverage}%) · legacy-log ${report.telemetry.legacy}`);
}

console.log('\nreview conflicts (positive attempt, refused verdict)');
console.log(`  ${report.conflicts.count} (${report.conflicts.rate}% of judged) · ${report.conflicts.note}`);

if (report.reasons && report.reasons.total) {
  console.log('\nreasons');
  for (const row of report.reasons.codes) {
    console.log(`  ${String(row.code).padEnd(26)} ${String(row.total).padStart(4)}  ${row.category || 'unclassified'}`);
  }
}

store.close();
process.exit(0);