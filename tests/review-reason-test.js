'use strict';

/**
 * Review reason codes.
 *
 * The proof route accepted `reason_code` before this, but only wrote
 * `code: note` into the free-text reason. A trend summary then depended on a
 * regex over prose. This pins the column, the validation and the aggregation,
 * including the rule that historical rows without a code stay unclassified.
 *
 * Run: node tests/review-reason-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-reasons-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'test.db');

const store = require('../database/db');
const reasonCodes = require('../lib/reason-codes');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

console.log('vocabulary');
check('codes are unique', new Set(reasonCodes.CODES.map((row) => row.code)).size === reasonCodes.CODES.length);
check('every code has a label and category',
  reasonCodes.CODES.every((row) => row.label && row.category));
check('normalisation is lower-case and trimmed', reasonCodes.normalize('  STATUS-ONLY ') === 'status-only');
check('an unknown code is refused', reasonCodes.isKnown('made-up') === false);
check('absent is allowed (legacy rows)', reasonCodes.isKnown(null) === true);

const target = store.createTarget({ apexDomain: 'reasons.example', wildcardScope: false, blacklistCidrs: [] });
function finding(title) {
  return store.addFinding({
    targetId: target.id,
    scanId: 'scan_reasons',
    severity: 'Med',
    title,
    endpoint: `https://reasons.example/${title.replace(/\s+/g, '-')}`,
    rawProof: '{}',
    templateId: 'script:fixture',
    confidence: 'confirmed',
  });
}

const coded = finding('coded refutation');
store.setReview(coded.id, {
  technical_assessment: 'refuted',
  reporting_disposition: 'excluded',
  reason: 'Redirect echoed the payload; no OOB callback.',
  reason_code: 'status-only',
  evidence_refs: ['experiment:1', 'response:sha256:abcd'],
});

const fresh = store.getFinding(coded.id);
check('the latest verdict stores the code on the finding', fresh.review_reason_code === 'status-only', String(fresh.review_reason_code));
check('the free text is preserved', /Redirect echoed/.test(fresh.review_reason || ''));
const history = store.reviewsFor(coded.id, 5);
check('the append-only history stores the same code', history[0].reason_code === 'status-only', JSON.stringify(history[0]));
check('evidence references survive the round trip', /experiment:1/.test(history[0].evidence_refs || ''), String(history[0].evidence_refs));

let rejected = null;
const bad = finding('bad code');
try {
  store.setReview(bad.id, {
    technical_assessment: 'refuted',
    reporting_disposition: 'excluded',
    reason: 'x',
    reason_code: 'not-a-code',
  });
} catch (err) {
  rejected = err;
}
check('an unknown code is rejected at the writer', rejected && rejected.code === 'INVALID_REASON_CODE', rejected && rejected.code);

const informational = finding('informational');
store.setReview(informational.id, {
  technical_assessment: 'confirmed',
  reporting_disposition: 'informational',
  reason: 'public robots file',
  reason_code: 'status-only',
});
const other = finding('other code');
store.setReview(other.id, {
  technical_assessment: 'refuted',
  reporting_disposition: 'excluded',
  reason: 'timing did not reproduce',
  reason_code: 'timing-noise',
});

/* A legacy review: assessment present, no code. Never guessed into a bucket. */
const legacy = finding('legacy review');
store.setReview(legacy.id, { technical_assessment: 'refuted', reporting_disposition: 'excluded', reason: 'pre-code review' });

const counts = store.reviewReasonCounts(3650);
check('every reviewed finding is counted', counts.total === 4, String(counts.total));
check('legacy rows are unclassified', counts.unclassified === 1, String(counts.unclassified));
check('the coded rows group by code',
  counts.codes.find((row) => row.code === 'status-only').total === 2
  && counts.codes.find((row) => row.code === 'timing-noise').total === 1,
  JSON.stringify(counts.codes));
const statusOnly = counts.codes.find((row) => row.code === 'status-only');
check('the disposition split is kept', statusOnly.refuted === 1 && statusOnly.confirmed === 1, JSON.stringify(statusOnly));
check('the category comes from the vocabulary', statusOnly.category === 'route-shape', statusOnly.category);
check('an unclassified bucket carries no invented label',
  counts.codes.find((row) => row.code === 'unclassified').label === null);

console.log(`\n  ${passed} passed, ${failures.length} failed`);
try { store.close(); } catch (_) { /* already closed */ }
fs.rmSync(TMP, { recursive: true, force: true });
process.exit(failures.length ? 1 : 0);