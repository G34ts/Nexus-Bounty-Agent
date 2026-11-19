'use strict';

/**
 * Detector precision gate.
 *
 * Precision is confirmed / (confirmed + refuted). A detector is only demoted
 * after at least 10 reviewed labels; below that the sample is insufficient, not
 * the detector. Inconclusive rows never enter the denominator.
 *
 * Run: node tests/precision-test.js
 */

const precision = require('../lib/detector-precision');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const rows = [];
const add = (detector, confirmed, refuted, inconclusive = 0) => {
  for (let i = 0; i < confirmed; i += 1) rows.push({ template_id: detector, technical_assessment: 'confirmed' });
  for (let i = 0; i < refuted; i += 1) rows.push({ template_id: detector, technical_assessment: 'refuted' });
  for (let i = 0; i < inconclusive; i += 1) rows.push({ template_id: detector, technical_assessment: 'inconclusive' });
};

add('script:noisy', 4, 6);
add('script:sharp', 8, 2);
add('script:tiny', 1, 2);
add('script:silent', 0, 0, 5);

const table = precision.compute(rows);
const byId = Object.fromEntries(table.map((row) => [row.detector, row]));
check('a 10-label detector below 50% is demoted',
  byId['script:noisy'].labels === 10 && byId['script:noisy'].precision === 0.4 && byId['script:noisy'].status === 'demote',
  JSON.stringify(byId['script:noisy']));
check('a 10-label detector above 50% stays',
  byId['script:sharp'].labels === 10 && byId['script:sharp'].precision === 0.8 && byId['script:sharp'].status === 'ok',
  JSON.stringify(byId['script:sharp']));
check('fewer than 10 labels is insufficient, not demoted',
  byId['script:tiny'].labels === 3 && byId['script:tiny'].status === 'insufficient',
  JSON.stringify(byId['script:tiny']));
check('inconclusive rows are not labels',
  byId['script:silent'].labels === 0 && byId['script:silent'].precision === null && byId['script:silent'].status === 'unlabelled',
  JSON.stringify(byId['script:silent']));
check('only the threshold-crossing detector is in the demotion set',
  precision.demoted(rows).size === 1 && precision.demoted(rows).has('script:noisy'),
  [...precision.demoted(rows)].join(','));

check('an empty table does not invent precision', precision.compute([]).length === 0);
check('the threshold is explicit', precision.MIN_LABELS === 10 && precision.DEMOTE_BELOW === 0.5);

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);