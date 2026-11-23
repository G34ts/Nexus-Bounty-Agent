'use strict';

/**
 * One reportability predicate.
 *
 * The ledger used to count disposition alone, so a refuted row carrying an
 * `eligible` stamp was "reportable" in coverage while the PDF withheld it. The
 * proof summary also carried a triage clause the export did not. This pins all
 * readers to `proofGate.isReportable()` on the same fixture.
 *
 * Run: node tests/reportability-consistency-test.js
 */

const proofGate = require('../lib/proof-gate');
const coverage = require('../lib/coverage');
const writeup = require('../lib/writeup-export');
const reportExport = require('../lib/report-export');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const row = (id, overrides) => ({
  id,
  title: `finding ${id}`,
  endpoint: `https://target.example/${id}`,
  severity: 'Med',
  template_id: `tpl-${id}`,
  raw_proof: '{}',
  ...overrides,
});

const fixtures = [
  /* The only reportable shape. */
  row(1, { technical_assessment: 'confirmed', reporting_disposition: 'eligible', triage: null }),
  /* Real but never payable. */
  row(2, { technical_assessment: 'confirmed', reporting_disposition: 'informational', triage: null }),
  row(3, { technical_assessment: 'refuted', reporting_disposition: 'excluded', triage: null }),
  /* The reproducer: a refuted row with an eligible stamp. Not a finding. */
  row(4, { technical_assessment: 'refuted', reporting_disposition: 'eligible', triage: null }),
  /* Verified + eligible, closed by triage: hardening-only, not reportable. */
  row(5, { technical_assessment: 'confirmed', reporting_disposition: 'eligible', triage: 'closed:missing-headers' }),
  /* Unreviewed, even if a disposition was set. */
  row(6, { technical_assessment: null, reporting_disposition: 'eligible', triage: null }),
];

const gateCount = proofGate.reportable(fixtures).length;
const ledger = coverage.build({ findings: fixtures, experiments: [] });
const funnel = ledger.funnel.find((step) => step.key === 'reportable');
const status = (row) => proofGate.statusLabel(row);

check('the predicate admits only verified + eligible + open triage',
  gateCount === 1 && proofGate.isReportable(fixtures[0]) === true, `gate=${gateCount}`);
check('a refuted eligible row is not reportable', proofGate.isReportable(fixtures[3]) === false);
check('a triage-closed eligible row is not reportable', proofGate.isReportable(fixtures[4]) === false);
check('an unreviewed eligible row is not reportable', proofGate.isReportable(fixtures[5]) === false);

check('coverage agrees with the predicate', ledger.findings.reportable === gateCount,
  `coverage=${ledger.findings.reportable} gate=${gateCount}`);
check('the coverage funnel shows the same number', funnel.value === gateCount, `funnel=${funnel.value}`);
check('coverage still states the withheld reasons',
  ledger.findings.informational === 1 && ledger.findings.excluded === 1,
  JSON.stringify({ informational: ledger.findings.informational, excluded: ledger.findings.excluded }));

check('the status chip for a closed eligible row says hardening-only',
  status(fixtures[4]).text === 'TP · hardening-only', status(fixtures[4]).text);
check('the status chip for the reportable row says reportable',
  status(fixtures[0]).text === 'TP · reportable', status(fixtures[0]).text);

/* Both exports read `data.coverage`; neither may print a reportable count the
   ledger does not have. */
const reportData = {
  version: 'test',
  scan: { id: 'scan_fixture', status: 'completed' },
  target: { apex_domain: 'target.example' },
  findings: proofGate.reportable(fixtures),
  counts: { Critical: 0, High: 0, Med: 1, Low: 0 },
  total: 1,
  candidateTotal: fixtures.length - gateCount,
  allTotal: fixtures.length,
  coverage: ledger,
  stages: [],
  diagnoses: [],
  logTail: [],
};
const pdfHtml = reportExport.renderHtml(reportData);
check('the PDF says "No reportable findings" only when the predicate agrees',
  pdfHtml.includes('No reportable findings') === (gateCount === 0),
  `gate=${gateCount}`);
const markdown = writeup.renderMarkdown(reportData);
check('the writeup states the same reportable count',
  markdown.includes(`${gateCount} reportable finding(s)`), `expected ${gateCount}`);
check('the withheld count is carried into the writeup',
  markdown.includes(`${reportData.candidateTotal} candidate(s)`), String(reportData.candidateTotal));

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);