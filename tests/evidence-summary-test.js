'use strict';

/**
 * Evidence summary: the recorded signal and the analyst verdict are two
 * different statements and must both be visible.
 *
 * Fixtures are the shapes from the 2026-11-23 review batch, with the raw review
 * text left out and only the machine fields that matter: five refuted findings
 * whose linked attempt still says `proven`, two confirmed informational
 * observations, and four triage closures with no analyst verdict.
 *
 * Run: node tests/evidence-summary-test.js
 */

const evidence = require('../lib/evidence-summary');
const proofGate = require('../lib/proof-gate');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

let expId = 0;
function attempt(overrides = {}) {
  expId += 1;
  return {
    id: expId,
    stage: 'library',
    detector: 'fixture',
    detector_version: 'fixture:proof1',
    outcome: 'proven',
    response_class: 'app',
    baseline_ref: 'baseline:fixture',
    test_ref: `finding:${expId}`,
    control_ref: null,
    created_at: '2026-11-23 06:00:00',
    ...overrides,
  };
}

const batch = [
  { id: 197, assessment: 'refuted', disposition: 'excluded', control: true },
  { id: 198, assessment: 'refuted', disposition: 'excluded', control: false },
  { id: 190, assessment: 'refuted', disposition: 'excluded', control: true },
  { id: 191, assessment: 'refuted', disposition: 'excluded', control: true },
  { id: 195, assessment: 'refuted', disposition: 'excluded', control: false },
  { id: 192, assessment: 'confirmed', disposition: 'informational', control: true },
  { id: 196, assessment: 'confirmed', disposition: 'informational', control: false },
].map((row) => ({
  finding: {
    id: row.id,
    technical_assessment: row.assessment,
    reporting_disposition: row.disposition,
    triage: null,
    reviewed_at: '2026-11-23 07:00:00',
  },
  experiments: [attempt({ control_ref: row.control ? `control:${row.id}` : null })],
}));

const closures = [188, 189, 193, 194].map((id) => ({
  finding: {
    id,
    technical_assessment: null,
    reporting_disposition: null,
    triage: 'closed:fixture',
  },
  experiments: [attempt({ detector: 'closed-fixture' })],
}));

const summaries = batch.map((row) => ({ id: row.finding.id, ...evidence.summarise(row.finding, row.experiments) }));

console.log('\nrecorded signal vs verdict');
check('every reviewed finding has a linked attempt observation',
  summaries.every((row) => row.observation !== null));
check('five refutations are counted from the review field, not the attempt',
  summaries.filter((row) => row.review.assessment === 'refuted').length === 5);
check('two informational confirmations are counted separately',
  summaries.filter((row) => row.review.assessment === 'confirmed' && row.review.disposition === 'informational').length === 2);
check('none of the seven is reportable', summaries.every((row) => row.reportable === false));
check('every refuted finding is flagged as a positive attempt the review refused',
  summaries.filter((row) => row.review.assessment === 'refuted').every((row) => row.conflict === true));
check('an informational confirmation is not flagged as a conflict',
  summaries.filter((row) => row.review.disposition === 'informational').every((row) => row.conflict === false));
check('the observation keeps the control evidence, not the verdict',
  summaries.find((row) => row.id === 197).observation.has_control === true
  && summaries.find((row) => row.id === 198).observation.has_control === false,
  JSON.stringify(summaries.find((row) => row.id === 197).observation));
check('the review keeps its own timestamp and disposition',
  summaries.find((row) => row.id === 190).review.reviewed_at === '2026-11-23 07:00:00'
  && summaries.find((row) => row.id === 190).review.disposition === 'excluded');
check('the conflict note names both halves',
  /positive signal/.test(summaries.find((row) => row.id === 190).note || ''),
  summaries.find((row) => row.id === 190).note);

console.log('\nautomated closures');
const closed = closures.map((row) => ({ id: row.finding.id, ...evidence.summarise(row.finding, row.experiments) }));
check('closures are not analyst reviews', closed.every((row) => row.review.assessment === 'unreviewed'));
check('a closure with a hit is not reportable', closed.every((row) => row.reportable === false));
check('a closure is not flagged as a review conflict', closed.every((row) => row.conflict === false));
check('the note says no verdict yet', closed.every((row) => /no analyst verdict/.test(row.note || '')));

console.log('\nmissing evidence');
const orphan = evidence.summarise({ id: 999, technical_assessment: 'refuted', reporting_disposition: 'excluded' }, []);
check('a verdict with no attempt says so', orphan.observation === null && /no attempt record/.test(orphan.note || ''), orphan.note);
check('a verdict without an attempt is still not reportable', orphan.reportable === false);
check('the predicate is the shared one', proofGate.isReportable({ technical_assessment: 'refuted', reporting_disposition: 'eligible' }) === false);

console.log('\ntotals');
const all = [...summaries, ...closed];
check('seven reviewed findings, four closures, zero reportable',
  summaries.length === 7 && closed.length === 4 && all.filter((row) => row.reportable).length === 0,
  `${summaries.length}/${closed.length}`);
check('the finding ids stay distinct in the summary',
  new Set(all.map((row) => row.id)).size === all.length);

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);