'use strict';

/**
 * Label provenance: which judged findings can train the ranking, which cannot,
 * and whether the missing attempt is recoverable.
 *
 * The gate's count alone is misleading. A review with no linked experiment is
 * excluded by `labels()`, so "review more findings" can be the wrong advice:
 * the verdict already exists, the link does not. This test builds that exact
 * shape in a scratch database and pins all four readers against it:
 *
 *   labels()        strict - only verdict + attempt
 *   provenance()    reports the excluded verdicts and candidate links
 *   learningMetrics the confirmed split (informational vs eligible) and the
 *                   automated-closure count, so precision is not inflated
 *   proofGate       informational confirmations stay out of the reportable set
 *
 * Run: node tests/label-provenance-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-provenance-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'test.db');
const store = require('../database/db');
const ranking = require('../lib/ranking');
const proofGate = require('../lib/proof-gate');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const target = store.createTarget({ apexDomain: 'provenance.example', wildcardScope: false, blacklistCidrs: [] });
const scanA = 'scan_prov_a';
const scanB = 'scan_prov_b';

function finding({ scanId, templateId, title, triage = null }) {
  return store.addFinding({
    targetId: target.id,
    scanId,
    severity: 'Med',
    title,
    endpoint: `https://provenance.example/${title.replace(/\s+/g, '-')}`,
    rawProof: '{}',
    templateId,
    confidence: 'confirmed',
    triage,
  });
}

/* 1. Eligible confirmation, linked. This is the only shape that is both a
   training label and a reportable finding. */
const eligible = finding({ scanId: scanA, templateId: 'script:api-auth-missing', title: 'missing auth' });
store.addExperiment({
  scanId: scanA,
  targetId: target.id,
  findingId: eligible.id,
  stage: 'library',
  detector: 'api-auth-missing',
  detectorVersion: 'test/1',
  identity: 'user-a',
  egress: 'direct',
  outcome: 'proven',
});
store.setReview(eligible.id, { technical_assessment: 'confirmed', reporting_disposition: 'eligible', reason: 'fixture' });

/* 2. Confirmed informational, linked. A real hit, a label for ranking, never
   reportable. */
const info = finding({ scanId: scanA, templateId: 'script:clickjacking', title: 'frameable' });
store.addExperiment({
  scanId: scanA,
  targetId: target.id,
  findingId: info.id,
  stage: 'library',
  detector: 'clickjacking',
  detectorVersion: 'test/1',
  identity: 'user-a',
  egress: 'direct',
  outcome: 'proven',
});
store.setReview(info.id, { technical_assessment: 'confirmed', reporting_disposition: 'informational', reason: 'fixture' });

/* 3. Refuted, no direct link, but the scan carries an attempt for the same
   detector: recoverable, and the experiment id is offered - not applied. */
const recoverable = finding({ scanId: scanA, templateId: 'script:api-auth-missing', title: 'missing auth again' });
store.setReview(recoverable.id, { technical_assessment: 'refuted', reporting_disposition: 'excluded', reason: 'fixture' });

/* 4. Refuted, no link, no matching attempt anywhere: unrecoverable. */
const unrecoverable = finding({ scanId: scanB, templateId: 'script:request-smuggling', title: 'desync' });
store.setReview(unrecoverable.id, { technical_assessment: 'refuted', reporting_disposition: 'excluded', reason: 'fixture' });

/* 5. Automated triage closure: stored for coverage, no analyst verdict. */
const autoClosed = finding({ scanId: scanB, templateId: 'script:security-headers', title: 'headers', triage: 'closed:missing-headers' });

/* 6. Unreviewed candidate. */
finding({ scanId: scanB, templateId: 'script:ssti', title: 'ssti candidate' });

const corpus = store.learningCorpus();
const labels = ranking.labels(corpus);
const provenance = ranking.provenance(corpus);
const gate = ranking.eligible(labels);
const metrics = store.learningMetrics(3650);

console.log('\nlabels');
check('only verdict+attempt becomes a label', labels.length === 2, `labels=${labels.length}`);
check('label carries its disposition', labels.some((l) => l.finding_id === info.id && l.disposition === 'informational'));
check('informational confirmation still counts as proven for ranking',
  labels.some((l) => l.finding_id === info.id && l.outcome === 'proven'));
check('orphaned verdict is not a label', !labels.some((l) => l.finding_id === recoverable.id || l.finding_id === unrecoverable.id));

console.log('\nprovenance');
check('reviewed counts every verdict', provenance.reviewed === 4, `reviewed=${provenance.reviewed}`);
check('labelled count matches labels()', provenance.labelled === labels.length);
check('orphans are reported', provenance.orphaned === 2, `orphaned=${provenance.orphaned}`);
check('a same-scan attempt is flagged recoverable', provenance.recoverable === 1 && provenance.unrecoverable === 1,
  `recoverable=${provenance.recoverable} unrecoverable=${provenance.unrecoverable}`);
const rec = provenance.orphanedRows.find((row) => row.finding_id === recoverable.id);
check('candidate experiment id is offered but not applied', Boolean(rec && rec.candidate_experiment_id), JSON.stringify(rec));
check('unrecoverable row carries no candidate',
  provenance.orphanedRows.find((row) => row.finding_id === unrecoverable.id).candidate_experiment_id === null);
check('disposition split is visible', provenance.byDisposition.eligible === 1 && provenance.byDisposition.informational === 1,
  JSON.stringify(provenance.byDisposition));

console.log('\nmetrics');
check('informational confirmations are counted separately', metrics.reviewed.informational === 1, JSON.stringify(metrics.reviewed));
check('eligible confirmations are counted separately', metrics.reviewed.eligible === 1);
check('agreement rate uses all verdicts', metrics.reviewed.precision === 0.5, String(metrics.reviewed.precision));
check('vulnerability precision excludes informational',
  metrics.reviewed.vulnerabilityPrecision === Number((1 / 3).toFixed(3)), String(metrics.reviewed.vulnerabilityPrecision));
check('automated closure is not an analyst label', metrics.coverage.autoClosed === 1, JSON.stringify(metrics.coverage));
check('the auto-closed row has no assessment', store.getFinding(autoClosed.id).technical_assessment === null);

console.log('\nreportable gate');
check('eligible confirmation is reportable', proofGate.isReportable(store.getFinding(eligible.id)));
check('informational confirmation is not reportable', proofGate.isReportable(store.getFinding(info.id)) === false);

console.log('\ncounters');
/* Two identical sightings in one scan: the second is a dedupe, not a new row. */
const again = store.addFinding({
  targetId: target.id,
  scanId: scanA,
  severity: 'Med',
  title: 'frameable',
  endpoint: store.getFinding(info.id).endpoint,
  rawProof: '{}',
  templateId: 'script:clickjacking',
  confidence: 'confirmed',
});
check('dedupe is reported as not-created', again.created === false, JSON.stringify({ id: again.id, created: again.created }));
check('dedupe returns the existing row id', again.id === info.id, `${again.id} vs ${info.id}`);

check('gate still states what is missing', gate.ok === false && gate.missing.length > 0, JSON.stringify(gate));

console.log(`\n  ${passed} passed, ${failures.length} failed`);
try { store.close(); } catch (_) { /* already closed */ }
fs.rmSync(TMP, { recursive: true, force: true });
process.exit(failures.length ? 1 : 0);