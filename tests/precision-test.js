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

/* ---- the override must be a real, wired, audited path -------------------
 * A capability that exists is not a capability that runs. `includeDemoted`
 * was accepted by the server and honoured by the stage, but nothing in the UI
 * sent it and nothing recorded that a demotion had been overridden. These
 * assertions pin all three links: the option is read, the audit fires, and the
 * console actually transmits it. */
const fs = require('node:fs');
const path = require('node:path');
const stageSrc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'library-stage.js'), 'utf8');
const appSrc = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
const htmlSrc = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');

check('the stage audits a demotion', /store\.audit\([\s\S]{0,80}precision\.demotion/.test(stageSrc));
check('the stage audits an override distinctly', /precision\.demotion\.override/.test(stageSrc));
check('the audit records which detectors were demoted', /demoted: removed\.map\(/.test(stageSrc));
check('the server reads includeDemoted from the request body', /options\.includeDemoted = body\.includeDemoted === true/.test(serverSrc));
check('the console sends includeDemoted in the scan payload', /includeDemoted: Boolean\(\$\('include-demoted'\)/.test(appSrc));
check('the console restores includeDemoted from a saved preset', /\$\('include-demoted'\)\.checked = options\.includeDemoted === true/.test(appSrc));
check('the override control exists in the markup', /id="include-demoted"/.test(htmlSrc));
check('the control explains that it is audited', /recorded in the audit log/i.test(htmlSrc));

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);