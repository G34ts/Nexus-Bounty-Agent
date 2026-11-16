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
  class: i % 2 ? 'xss' : 'sqli', context: 'anon', host: i % 2 ? 'a.example' : 'b.example',
  created_at: '2026-11-01', outcome: i % 3 ? 'no-signal' : 'proven', finding_id: i + 1,
}));
const refused = ranking.calibrate(few);
check('below the label gate, training is refused', refused.ok === false);
check('the refusal names what is missing', refused.gate.missing.length > 0, refused.gate.missing.join('; '));
check('one host with many labels does not satisfy the gate', (() => {
  const oneHost = Array.from({ length: 60 }, (_, i) => ({
    class: i % 2 ? 'xss' : 'sqli', context: i % 4 < 2 ? 'anon' : 'user', host: 'only.example',
    outcome: i % 7 === 0 ? 'proven' : 'no-signal', finding_id: 2000 + i,
  }));
  const verdict = ranking.eligible(oneHost);
  return verdict.ok === false && verdict.missing.some((m) => /host/.test(m));
})());

const enough = [];
for (let i = 0; i < 60; i += 1) {
  const cls = i % 2 ? 'xss' : 'sqli';
  const context = i % 4 < 2 ? 'anon' : 'user';
  /* sqli pays off in `user`; xss almost never. */
  const proven = cls === 'sqli' ? (context === 'user' && i % 10 < 6) : (i % 20 === 0);
  enough.push({
    class: cls,
    context,
    host: i % 3 === 0 ? 'a.example' : i % 3 === 1 ? 'b.example' : 'c.example',
    created_at: i % 2 ? '2026-10-15' : '2026-11-15',
    finding_id: 1000 + i,
    outcome: proven ? 'proven' : 'no-signal',
  });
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

/* -------------------------- P5 holdout + rollback ----------------------- */
const held = ranking.split(enough, { by: 'host', ratio: 0.34 });
const trainHosts = new Set(held.train.map((l) => l.host));
const leak = held.test.some((l) => trainHosts.has(l.host));
check('a host split never leaks a host into both sides', leak === false,
  `${held.train.length} train / ${held.test.length} test`);

const evaluated = ranking.evaluate(enough, { by: 'host', ratio: 0.2 });
check('the holdout is scored', evaluated.ok === true,
  `predicted=${evaluated.predictedRate} observed=${evaluated.observedRate} known=${evaluated.known}`);
check('missed known cases are counted and bounded',
  Number.isInteger(evaluated.missedKnown) && evaluated.missedKnown <= evaluated.known);
check('calibration reports what share of the holdout the model would try first',
  evaluated.predictedRate > 0 && evaluated.predictedRate <= 1);

/* Rollback is "do not pass the model": the authored order comes back unchanged. */
const rolledBack = ranking.rank(detectors, rows, null, 'user');
check('rollback returns the authored plan exactly',
  rolledBack.map((e) => e.id).join() === ranking.plan(detectors, rows).map((e) => e.id).join());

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

/* ------------------------- P4 bounded adaptation ------------------------ */
const old = new Date(Date.now() - 40 * 86_400_000).toISOString();
const fresh = new Date().toISOString();
const staleRows = [
  { detector: 'sqli', outcome: 'no-signal', response_class: 'app', created_at: old },
  { detector: 'xss', outcome: 'no-signal', response_class: 'app', created_at: fresh },
];
const stalePlan = ranking.plan(['xss', 'sqli'], staleRows);
check('a stale clean result is re-probed, not buried forever',
  stalePlan[0].id === 'sqli' && /reassessment due/.test(stalePlan[0].reason),
  stalePlan.map((e) => `${e.id}:${e.action}`).join(' '));
check('a fresh clean result still sits behind it', stalePlan[1].id === 'xss'
  && stalePlan[1].action === 'skip');
check('adaptation keeps every detector', stalePlan.length === 2);

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);