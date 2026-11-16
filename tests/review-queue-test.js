'use strict';

/**
 * NEXUS-BOUNTY :: review queue tests (P1)
 * ---------------------------------------------------------------------------
 * What must never regress:
 *
 *   - a suppressed candidate (closed by triage, or inconclusive from a proof
 *     gate) is reachable for review without being presented as a finding;
 *   - technical_assessment and reporting_disposition are separate: "real but
 *     excluded" is not a false positive;
 *   - a review is append-only, and the finding's current state mirrors the
 *     latest row;
 *   - the store refuses an unknown state, so no inference can invent one.
 *
 * Run: node tests/review-queue-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-review-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'test.db');
const store = require('../database/db');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const target = store.createTarget({ apexDomain: 'review.example', wildcardScope: false, blacklistCidrs: [] });

function add(triage, title) {
  return store.addFinding({
    targetId: target.id,
    scanId: null,
    severity: 'High',
    title,
    endpoint: 'https://review.example/x',
    rawProof: '{}',
    templateId: 'test-template',
    tags: 'test',
    confidence: 'likely',
    triage,
  });
}

const closed = add('closed:signature-only', 'closed candidate');
const inconclusive = add('review:inconclusive', 'inconclusive candidate');
const reportable = add(null, 'reportable finding');

let passedQueue = false;
try {
  const queue = store.reviewQueue(50);
  const ids = queue.map((row) => row.id);
  passedQueue = ids.includes(closed.id) && ids.includes(inconclusive.id) && !ids.includes(reportable.id);
  check('queue contains suppressed candidates but not reportable findings', passedQueue,
    `ids=${ids.slice(0, 6).join(',')}`);
  check('queue says why each candidate was suppressed',
    queue.filter((row) => row.id === closed.id || row.id === inconclusive.id)
      .every((row) => /^(closed|review):/.test(String(row.triage))));
} catch (err) {
  check('queue query runs', false, err.message);
}

async function main() {
  if (!passedQueue) { console.log(`\n  ${passed} passed, ${failures.length} failed`); process.exit(1); }

  /* ---- validation: an unknown state cannot be written ---- */
  let refused = null;
  try { store.setReview(closed.id, { technical_assessment: 'looks-real' }); } catch (err) { refused = err; }
  check('store refuses an unknown assessment', Boolean(refused) && refused.code === 'INVALID_ASSESSMENT',
    refused ? refused.message : 'no error');

  let refusedDisposition = null;
  try { store.setReview(closed.id, { technical_assessment: 'confirmed', reporting_disposition: 'maybe' }); }
  catch (err) { refusedDisposition = err; }
  check('store refuses an unknown disposition', Boolean(refusedDisposition) && refusedDisposition.code === 'INVALID_DISPOSITION');

  /* ---- first review ---- */
  const first = store.setReview(closed.id, {
    technical_assessment: 'confirmed',
    reporting_disposition: 'excluded',
    reason: 'self-XSS requires the victim to paste the payload',
    reviewer: 'operator',
  });
  check('technical reality and reporting disposition are stored separately',
    first.technical_assessment === 'confirmed' && first.reporting_disposition === 'excluded',
    `${first.technical_assessment}/${first.reporting_disposition}`);
  check('the reason is preserved on the row', /self-XSS/.test(first.review_reason || ''));
  check('the reviewer and timestamp are recorded', Boolean(first.reviewed_by) && Boolean(first.reviewed_at));

  /* ---- reviewed candidates leave the queue ---- */
  const afterQueue = store.reviewQueue(50).map((row) => row.id);
  check('a reviewed candidate leaves the queue', !afterQueue.includes(closed.id) && afterQueue.includes(inconclusive.id),
    `ids=${afterQueue.join(',')}`);

  /* ---- second review appends, never overwrites history ---- */
  const second = store.setReview(closed.id, {
    technical_assessment: 'refuted',
    reporting_disposition: 'excluded',
    reason: 'reproduced twice: the payload never executed',
  });
  const history = store.reviewsFor(closed.id, 10);
  check('history is append-only', history.length === 2, `rows=${history.length}`);
  check('history is newest first', history[0].technical_assessment === 'refuted');
  check('the finding mirrors the latest review', second.technical_assessment === 'refuted');
  check('the earlier reason survives in history',
    history.some((row) => /self-XSS/.test(row.reason || '')));

  /* ---- a real finding marked eligible keeps both facts ---- */
  const eligible = store.setReview(reportable.id, {
    technical_assessment: 'confirmed',
    reporting_disposition: 'eligible',
    reason: 'reproduced with two accounts',
  });
  check('a confirmed, eligible finding reads as both facts',
    eligible.technical_assessment === 'confirmed' && eligible.reporting_disposition === 'eligible');

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
}

main().catch((err) => { console.error(err); process.exit(1); });