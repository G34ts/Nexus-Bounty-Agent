'use strict';

/**
 * Proof gate regression.
 *
 * The contract this pins:
 *   - `findings.proof_state` is derived from the review columns, so it cannot
 *     drift when a review changes;
 *   - `candidate` (unreviewed) and `refuted`/`untestable` never reach a report;
 *   - only `verified` + `reporting_disposition = 'eligible'` is exportable;
 *   - the one-button verdict writes the same review row as the detailed form;
 *   - the queue can filter by proof state.
 *
 * Run: node tests/proof-gate-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-proof-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'proof.db');
process.env.NEXUS_LOG_DIR = path.join(TMP, 'logs');
const PORT = 4400 + Math.floor(Math.random() * 120);
process.env.PORT = String(PORT);
process.env.NEXUS_PORT = String(PORT);
process.env.BIND = '127.0.0.1';
fs.mkdirSync(process.env.NEXUS_LOG_DIR, { recursive: true });

const { server } = require('../server');
const store = require('../database/db');
const proofGate = require('../lib/proof-gate');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

function request(port, method, pathname, body) {
  return new Promise((resolve) => {
    const payload = body === undefined ? null : JSON.stringify(body);
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: pathname,
      method,
      timeout: 15_000,
      headers: payload
        ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) }
        : {},
    }, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        let parsed = null;
        try { parsed = JSON.parse(data); } catch (_) { parsed = { raw: data }; }
        resolve({ status: res.statusCode, body: parsed, text: data });
      });
    });
    req.on('error', (error) => resolve({ status: 0, body: { error: error.message }, text: '' }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: { error: 'timeout' }, text: '' }); });
    if (payload) req.write(payload);
    req.end();
  });
}

(async () => {
  const target = store.createTarget({ apexDomain: 'proof.invalid' });
  const scan = store.createScan('scan_proof_test', target.id, { fixture: true });
  const make = (title, extra = {}) => store.addFinding({
    targetId: target.id,
    scanId: scan.id,
    severity: 'High',
    title,
    endpoint: `https://proof.invalid/${encodeURIComponent(title.toLowerCase().replace(/\s+/g, '-'))}`,
    templateId: 'fixture',
    ...extra,
  });

  const candidate = make('Candidate candidate');
  const verified = make('Verified finding');
  const excluded = make('Excluded finding');
  const refuted = make('Refuted finding');
  const untestable = make('Untestable finding');

  store.setReview(verified.id, { technical_assessment: 'confirmed', reporting_disposition: 'eligible', reason: 'control passed' });
  store.setReview(excluded.id, { technical_assessment: 'confirmed', reporting_disposition: 'informational', reason: 'hardening only' });
  store.setReview(refuted.id, { technical_assessment: 'refuted', reporting_disposition: 'excluded', reason: 'soft-404' });
  store.setReview(untestable.id, { technical_assessment: 'inconclusive', reporting_disposition: 'not_assessed', reason: 'missing-control' });

  const fresh = (id) => store.getFinding(id);
  check('a new row is a candidate', fresh(candidate.id).proof_state === 'candidate', fresh(candidate.id).proof_state);
  check('confirmed + eligible derives verified', fresh(verified.id).proof_state === 'verified', fresh(verified.id).proof_state);
  check('refuted derives refuted', fresh(refuted.id).proof_state === 'refuted', fresh(refuted.id).proof_state);
  check('inconclusive derives untestable', fresh(untestable.id).proof_state === 'untestable', fresh(untestable.id).proof_state);
  check('confirmed + informational is verified but not reportable',
    fresh(excluded.id).proof_state === 'verified' && !proofGate.isReportable(fresh(excluded.id)),
    `${fresh(excluded.id).proof_state}/${fresh(excluded.id).reporting_disposition}`);

  const all = [candidate, verified, excluded, refuted, untestable].map((row) => fresh(row.id));
  const reportable = proofGate.reportable(all);
  check('the report gate admits only verified + eligible',
    reportable.length === 1 && reportable[0].id === verified.id,
    reportable.map((row) => `${row.id}:${row.proof_state}/${row.reporting_disposition}`).join(','));
  const localCounts = proofGate.counts(all);
  check('counts separate states', localCounts.candidate === 1 && localCounts.verified === 2
    && localCounts.refuted === 1 && localCounts.untestable === 1 && localCounts.reportable === 1,
    JSON.stringify(localCounts));

  await new Promise((resolve) => (server.listening ? resolve() : server.once('listening', resolve)));
  const port = server.address().port;

  const summary = await request(port, 'GET', `/api/proof/summary?targetId=${target.id}`);
  check('the proof summary route answers', summary.status === 200 && summary.body.ok === true, `HTTP ${summary.status}`);
  check('the summary counts the derived states',
    summary.body.counts.candidate === 1 && summary.body.counts.verified === 2
    && summary.body.counts.refuted === 1 && summary.body.counts.untestable === 1
    && summary.body.counts.reportable === 1,
    JSON.stringify(summary.body.counts));

  const queue = await request(port, 'GET', `/api/reviews/queue?scope=all&proof=candidate&limit=50`);
  check('the queue filters by proof state',
    queue.status === 200 && queue.body.candidates.length === 1 && queue.body.candidates[0].id === candidate.id,
    `${queue.body.candidates.length} row(s)`);

  const verifiedQueue = await request(port, 'GET', `/api/reviews/queue?scope=all&proof=verified&limit=50`);
  check('the queue can show reviewed proof states, not only candidates',
    verifiedQueue.status === 200 && verifiedQueue.body.candidates.length === 2
    && verifiedQueue.body.candidates.every((row) => row.proof_state === 'verified'),
    `${verifiedQueue.body.candidates.length} row(s)`);

  const badState = await request(port, 'POST', `/api/findings/${candidate.id}/proof`, { state: 'probably' });
  check('an unknown proof state is refused', badState.status === 400 && badState.body.error === 'INVALID_PROOF_STATE', `HTTP ${badState.status}`);

  const noReason = await request(port, 'POST', `/api/findings/${candidate.id}/proof`, { state: 'refuted' });
  check('a refutation without a reason is refused', noReason.status === 400 && noReason.body.error === 'REASON_REQUIRED', `HTTP ${noReason.status}`);

  const verifiedNow = await request(port, 'POST', `/api/findings/${candidate.id}/proof`, {
    state: 'verified',
    reason_code: 'manual-confirmation',
    reason: 'replayed the baseline and control by hand',
    reviewer: 'test',
  });
  check('the one-button verdict writes a review row',
    verifiedNow.status === 200 && verifiedNow.body.finding.proof_state === 'verified'
    && verifiedNow.body.finding.reporting_disposition === 'eligible',
    `HTTP ${verifiedNow.status} ${verifiedNow.body.finding?.proof_state}`);

  const refutedNow = await request(port, 'POST', `/api/findings/${refuted.id}/proof`, {
    state: 'verified',
    reason_code: 'manual-confirmation',
  });
  check('a verdict can replace a previous one', refutedNow.status === 200 && refutedNow.body.finding.proof_state === 'verified');

  const report = await request(port, 'GET', `/api/scans/${scan.id}/report`);
  check('the report payload answers', report.status === 200, `HTTP ${report.status}`);
  check('the report carries only reportable findings',
    report.body.findings.length === 3
    && report.body.findings.every((row) => row.proof_state === 'verified' && row.reporting_disposition === 'eligible')
    && report.body.total === 3,
    `${report.body.findings.length}/${report.body.total}`);
  check('the withheld candidates are counted, not printed',
    report.body.candidateTotal === 2 && report.body.allTotal === 5,
    `candidates=${report.body.candidateTotal} all=${report.body.allTotal}`);

  const writeup = await request(port, 'GET', `/api/scans/${scan.id}/writeup.md`);
  /* `Candidate candidate` was promoted to verified above, so it belongs in the
     writeup; the excluded and untestable rows must not. */
  const leaked = ['Excluded finding', 'Untestable finding'].filter((title) => writeup.text.includes(title));
  check('the writeup excludes informational and untestable rows',
    writeup.status === 200
    && writeup.text.includes('Verified finding')
    && writeup.text.includes('Candidate candidate')
    && leaked.length === 0,
    `HTTP ${writeup.status} bytes=${writeup.text.length} leaked=${leaked.join(',') || 'none'}`);

  /* ---- batch verdicts + control contract ---- */
  const batchA = make('Batch candidate A');
  const batchB = make('Batch candidate B');
  const batch = await request(port, 'POST', '/api/findings/proof/batch', {
    ids: [batchA.id, batchB.id],
    state: 'refuted',
    reason_code: 'soft-404',
    reason: 'same soft-404 body as the nonexistent path',
  });
  check('the batch endpoint applies one verdict to many rows',
    batch.status === 200 && batch.body.updated === 2
    && fresh(batchA.id).proof_state === 'refuted' && fresh(batchB.id).proof_state === 'refuted',
    `HTTP ${batch.status} updated=${batch.body.updated}`);

  const batchNoReason = await request(port, 'POST', '/api/findings/proof/batch', {
    ids: [make('Batch candidate C').id],
    state: 'refuted',
  });
  check('the batch endpoint enforces the reason rule', batchNoReason.status === 400 && batchNoReason.body.error === 'REASON_REQUIRED',
    `HTTP ${batchNoReason.status}`);

  const infoRow = make('Informational row');
  const info = await request(port, 'POST', '/api/findings/proof/batch', {
    ids: [infoRow.id],
    state: 'verified',
    disposition: 'informational',
    reason: 'hardening only',
  });
  check('a real-but-informational verdict needs no control and is not reportable',
    info.status === 200 && fresh(infoRow.id).proof_state === 'verified'
    && fresh(infoRow.id).reporting_disposition === 'informational'
    && proofGate.isReportable(fresh(infoRow.id)) === false,
    `HTTP ${info.status} ${fresh(infoRow.id).reporting_disposition}`);

  const controlRow = make('Control contract row');
  const noControl = await request(port, 'POST', `/api/findings/${controlRow.id}/proof`, { state: 'verified' });
  check('verified without a control or manual override is refused',
    noControl.status === 400 && noControl.body.error === 'CONTROL_REQUIRED', `HTTP ${noControl.status}`);

  store.addExperiment({
    scanId: scan.id,
    targetId: target.id,
    findingId: controlRow.id,
    stage: 'proof-lab',
    detector: 'fixture',
    detectorVersion: 'test/1',
    outcome: 'proven',
    baselineRef: 'baseline:contract',
    controlRef: 'control:contract',
  });
  const withControl = await request(port, 'POST', `/api/findings/${controlRow.id}/proof`, { state: 'verified' });
  check('verified is accepted once a control experiment exists',
    withControl.status === 200 && withControl.body.finding.proof_state === 'verified'
    && withControl.body.finding.reporting_disposition === 'eligible',
    `HTTP ${withControl.status}`);

  /* ---- experiment-backed labels ---- */
  check('a refuted verdict attaches a triage experiment', store.hasExperiment(batchA.id) === true);
  check('a manual-confirmation verify attaches a triage experiment', store.hasExperiment(candidate.id) === true);
  check('an informational verdict does not become a training label', store.hasExperiment(infoRow.id) === false);
  const training = store.trainingLabelRows();
  check('precision and ranking read the same experiment-backed labels',
    training.some((row) => row.template_id === 'fixture' && row.technical_assessment === 'refuted')
    && !training.some((row) => row.template_id === 'fixture' && row.reporting_disposition === 'informational'),
    `${training.length} training row(s)`);
  const precisionApi = await request(port, 'GET', '/api/precision');
  check('the precision API uses training labels', precisionApi.status === 200
    && precisionApi.body.rows.every((row) => row.labels === row.confirmed + row.refuted),
    `HTTP ${precisionApi.status}`);

  /* ---- status labels (TP / FP / candidate) ---- */
  check('verified+eligible is TP reportable', proofGate.statusLabel({ proof_state: 'verified', reporting_disposition: 'eligible' }).code === 'TP');
  check('verified+informational is TP informational', proofGate.statusLabel({ proof_state: 'verified', reporting_disposition: 'informational' }).text.includes('informational'));
  check('refuted is FP', proofGate.statusLabel({ proof_state: 'refuted' }).code === 'FP');
  check('untestable is labelled', proofGate.statusLabel({ proof_state: 'untestable' }).code === 'UNTESTABLE');
  check('closed candidate is hardening-only', proofGate.statusLabel({ proof_state: 'candidate', triage: 'closed:missing-headers' }).text.includes('hardening'));
  check('needs-control candidate is labelled', proofGate.statusLabel({ proof_state: 'candidate', triage: 'needs-control' }).text.includes('needs control'));
  check('plain candidate is unreviewed', proofGate.statusLabel({ proof_state: 'candidate' }).text.includes('unreviewed'));
  const scanReport = await request(port, 'GET', `/api/scans/${scan.id}/report`);
  check('report payload carries withheld candidates with status labels', scanReport.status === 200
    && Array.isArray(scanReport.body.candidates) && scanReport.body.candidates.length > 0
    && scanReport.body.candidates.every((c) => c.status && c.status.code),
    `HTTP ${scanReport.status}, ${(scanReport.body.candidates || []).length} candidate(s)`);

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  try { server.close(); } catch (_) { /* already closed */ }
  process.exit(failures.length ? 1 : 0);
})().catch((error) => {
  console.error(error.stack || error.message);
  try { server.close(); } catch (_) { /* ignore */ }
  process.exit(1);
});