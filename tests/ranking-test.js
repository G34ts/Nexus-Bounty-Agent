'use strict';

/**
 * NEXUS-BOUNTY :: strategy ranking tests (P4 shadow / P5 learned)
 * ---------------------------------------------------------------------------
 *   - a detector the WAF answered is never ranked first;
 *   - a proven detector goes last (it already answered);
 *   - the shadow comparison reports what moved, without changing anything;
 *   - P5 refuses to train below the label gate, and its weight is a Wilson
 *     lower bound minus the global rate, not an average.
 *
 * Run: node tests/ranking-test.js
 */

const ranking = require('../lib/ranking');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* ------------------------------- P4 ordering ----------------------------- */
const detectors = ['sqli', 'xss', 'ssrf', 'cmdi', 'idor'];
const rows = [
  { detector: 'sqli', outcome: 'no-signal', response_class: 'app' },
  { detector: 'xss', outcome: 'no-signal', response_class: 'challenge' },
  { detector: 'ssrf', outcome: 'proven', response_class: 'app' },
  { detector: 'cmdi', outcome: 'throttled', response_class: 'rate-limit' },
];
const order = ranking.plan(detectors, rows);
check('every detector is kept (nothing suppressed)', order.length === detectors.length);
check('a proven detector is ranked last',
  order[order.length - 1].id === 'ssrf', order.map((e) => e.id).join('>'));
check('an untested detector outranks one the WAF answered',
  order[0].id === 'idor' && order.findIndex((e) => e.id === 'xss') > 0,
  order.map((e) => `${e.id}:${e.score}`).join(' '));
check('the WAF-answered detector is marked retry, not clean',
  order.find((e) => e.id === 'xss').action === 'retry');
check('a throttled detector is deprioritised below untested ones',
  order.find((e) => e.id === 'cmdi').score < order.find((e) => e.id === 'xss').score);

const delta = ranking.shadow(detectors, order.map((e) => e.id));
check('the shadow comparison counts what moved', delta.changed > 0 && Array.isArray(delta.changes));
check('shadow never drops an entry', delta.changes.length === detectors.length);

/* -------------------------------- P5 gate -------------------------------- */
const few = Array.from({ length: 10 }, (_, i) => ({
  class: i % 2 ? 'xss' : 'sqli', context: 'anon', outcome: i % 3 ? 'no-signal' : 'proven',
}));
const refused = ranking.calibrate(few);
check('below the label gate, training is refused', refused.ok === false);
check('the refusal names what is missing', refused.gate.missing.length > 0, refused.gate.missing.join('; '));

const enough = [];
for (let i = 0; i < 60; i += 1) {
  const cls = i % 2 ? 'xss' : 'sqli';
  const context = i % 4 < 2 ? 'anon' : 'user';
  /* sqli pays off in `user`; xss almost never. */
  const proven = cls === 'sqli' ? (context === 'user' && i % 10 < 6) : (i % 20 === 0);
  enough.push({ class: cls, context, outcome: proven ? 'proven' : 'no-signal' });
}
const model = ranking.calibrate(enough);
check('at the gate, a model is produced', model.ok === true, `global=${model.globalRate}`);
check('the signal class in the right context gets a positive weight',
  model.weights['sqli@user'] > 0, String(model.weights['sqli@user']));
check('the noisy class gets a lower weight',
  model.weights['xss@user'] < model.weights['sqli@user']);

const learned = ranking.rank(detectors, rows, model, 'user');
check('learned ordering puts the paying class first', learned[0].id === 'sqli',
  learned.map((e) => `${e.id}:${e.weight}`).join(' '));
check('every learned entry can explain itself', learned.every((e) => typeof e.because === 'string'));

const noModel = ranking.rank(detectors, rows, null, 'user');
check('without a model the P4 order is used unchanged',
  noModel.map((e) => e.id).join() === ranking.plan(detectors, rows).map((e) => e.id).join());

/* --------------------------- P5 label derivation ------------------------- */
const derived = ranking.labels({
  reviews: [
    { finding_id: 11, technical_assessment: 'confirmed' },
    { finding_id: 12, technical_assessment: 'refuted', reason: 'never executed' },
    { finding_id: 13, technical_assessment: 'inconclusive' },
  ],
  experiments: [
    { finding_id: 11, detector: 'sqli', detector_version: 'nexus/0.7.3', egress: 'proxy' },
    { finding_id: 12, detector: 'xss', detector_version: 'nexus/0.7.3', egress: 'direct' },
    { finding_id: 13, detector: 'ssrf', detector_version: 'nexus/0.7.3', egress: 'direct' },
  ],
});
check('a confirmed review becomes a proven label', derived.some((l) => l.detector === 'sqli' && l.outcome === 'proven'));
check('a refuted review becomes a no-signal label', derived.some((l) => l.detector === 'xss' && l.outcome === 'no-signal'));
check('an inconclusive review is not a label', !derived.some((l) => l.detector === 'ssrf'));
check('the label carries the context the attempt ran in', derived[0].context === 'proxy');

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);