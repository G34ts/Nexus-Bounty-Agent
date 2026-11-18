'use strict';

/**
 * NEXUS-BOUNTY :: experiment record tests (P2)
 * ---------------------------------------------------------------------------
 * The record has to answer "what was tried, with which code, and what came
 * back" without re-running the scan. That means:
 *
 *   - every attempt is stored, including clean misses and skips, and the two
 *     are distinguishable;
 *   - the detector version travels with the row;
 *   - the evidence blob reconstructs baseline/test/control references;
 *   - an unknown outcome is refused rather than silently stored.
 *
 * Run: node tests/experiment-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-exp-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'test.db');
const store = require('../database/db');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const target = store.createTarget({ apexDomain: 'exp.example', wildcardScope: false, blacklistCidrs: [] });
const scan = { id: 'scan_exp_test_1' };

const proven = store.addExperiment({
  scanId: scan.id,
  targetId: target.id,
  findingId: null,
  stage: 'family',
  detector: 'sqli',
  detectorVersion: 'nexus/0.7.3',
  endpoint: 'https://exp.example/item?id=1',
  method: 'GET',
  param: 'id',
  egress: 'proxy',
  responseClass: 'app',
  outcome: 'proven',
  reason: 'boolean pair agreed across two repeats',
  evidence: {
    baseline: { status: 200, length: 1420, ref: 'baseline#1' },
    test: { status: 200, length: 9811, ref: 'test#1', payload: "1' AND '1'='1" },
    control: { status: 200, length: 1421, ref: 'control#1', payload: "1' AND '1'='2" },
  },
  budget: { requests: 9, quota: 40 },
});

const clean = store.addExperiment({
  scanId: scan.id,
  targetId: target.id,
  stage: 'family',
  detector: 'ssrf',
  detectorVersion: 'nexus/0.7.3',
  endpoint: 'https://exp.example/fetch',
  outcome: 'no-signal',
  reason: 'clean',
  evidence: { status: 'clean', attempts: 4 },
});

let skipped;
try {
  skipped = store.addExperiment({
    scanId: scan.id,
    targetId: target.id,
    stage: 'library',
    detector: 'default-creds',
    detectorVersion: 'nexus/0.7.3',
    outcome: 'untested',
    reason: 'intrusive',
    evidence: { status: 'skipped' },
  });
} catch (err) {
  check('skipped attempt is storable', false, err.message);
}

check('a proven attempt is stored with its version', proven.detector_version === 'nexus/0.7.3',
  String(proven.detector_version));
check('the evidence blob reconstructs baseline/test/control',
  (() => {
    const ev = JSON.parse(proven.evidence_json || '{}');
    return ev.baseline?.ref && ev.test?.ref && ev.control?.ref && ev.test.payload;
  })());
check('timing/budget travels with the row', /"requests":9/.test(String(proven.budget_json)));

check('a clean miss is stored, not dropped', Boolean(clean.id) && clean.outcome === 'no-signal');
check('a skip is distinguishable from a clean miss',
  Boolean(skipped) && skipped.outcome === 'untested' && /intrusive/.test(skipped.reason || ''));

const scanRows = store.experimentsForScan(scan.id, 50);
check('the scan reconstructs every attempt in order', scanRows.length === 3, `rows=${scanRows.length}`);
check('the scan rows keep their outcomes', scanRows.map((r) => r.outcome).join(',') === 'proven,no-signal,untested');

const byDetector = store.experimentsForTarget(target.id, 'sqli', 10);
check('history is queryable per detector', byDetector.length === 1 && byDetector[0].id === proven.id);

let refused = null;
try { store.addExperiment({ targetId: target.id, stage: 'family', detector: 'xss', outcome: 'maybe' }); }
catch (err) { refused = err; }
check('an unknown outcome is refused', Boolean(refused) && refused.code === 'INVALID_OUTCOME');

let noTarget = null;
try { store.addExperiment({ stage: 'family', detector: 'xss', outcome: 'proven' }); }
catch (err) { noTarget = err; }
check('an attempt without a target is refused', Boolean(noTarget) && noTarget.code === 'TARGET_REQUIRED');

/* ------------------- P2 gate: context + reconstruction ------------------ */
const finding = store.addFinding({
  targetId: target.id,
  scanId: null,
  severity: 'High',
  title: 'reconstructable finding',
  endpoint: 'https://exp.example/item?id=1',
  rawProof: '{}',
  templateId: 'family:sqli',
  tags: 'sqli',
  confidence: 'confirmed',
  triage: null,
});

const linked = store.addExperiment({
  scanId: scan.id,
  targetId: target.id,
  findingId: finding.id,
  stage: 'family',
  detector: 'sqli',
  detectorVersion: 'nexus/0.7.3',
  endpoint: 'https://exp.example/item?id=1',
  method: 'GET',
  param: 'id',
  identity: 'user-b',
  egress: 'proxy',
  contentType: 'application/json',
  timingMs: 412,
  timeoutMs: 8000,
  baselineRef: 'baseline:https://exp.example/item?id=1',
  testRef: `finding:${finding.id}`,
  controlRef: 'control:benign-pair',
  outcome: 'proven',
  evidence: { baseline: { status: 200 }, test: { status: 200 }, control: { status: 200 } },
  budget: { requests: 9 },
});
check('content type, identity and timings are stored', linked.content_type === 'application/json'
  && linked.identity === 'user-b' && linked.timing_ms === 412 && linked.timeout_ms === 8000);
check('baseline/test/control references are stored',
  Boolean(linked.baseline_ref && linked.test_ref && linked.control_ref));

const doc = store.reconstructFinding(finding.id);
check('the finding is reconstructable from its experiment', doc.reconstructable === true,
  doc.missing.join(', ') || 'nothing missing');
check('reconstruction names the detector and its version', doc.primary.detector === 'sqli'
  && doc.primary.detector_version === 'nexus/0.7.3');
check('reconstruction carries the control reference', doc.primary.control_ref === 'control:benign-pair');

const bare = store.addFinding({
  targetId: target.id, scanId: null, severity: 'Med', title: 'bare finding',
  endpoint: 'https://exp.example/y', rawProof: '{}', templateId: 't', tags: 't', confidence: 'likely', triage: null,
});
store.addExperiment({ scanId: scan.id, targetId: target.id, findingId: bare.id, stage: 'library', detector: 'x', outcome: 'no-signal' });
const bareDoc = store.reconstructFinding(bare.id);
check('a record that cannot be reconstructed says what is missing',
  bareDoc.reconstructable === false && bareDoc.missing.includes('control reference'),
  bareDoc.missing.join(', '));

/* ----------------------------- redaction -------------------------------- */
const secret = store.addExperiment({
  scanId: scan.id,
  targetId: target.id,
  stage: 'family',
  detector: 'auth',
  detectorVersion: 'nexus/0.7.3',
  outcome: 'no-signal',
  evidence: {
    request: { headers: { Cookie: 'session=abc123', Authorization: 'Bearer xyz' }, password: 'hunter2' },
    body: 'x'.repeat(5000),
  },
});
const stored = JSON.parse(secret.evidence_json || '{}');
check('credentials never reach the evidence blob', !JSON.stringify(stored).includes('hunter2')
  && !JSON.stringify(stored).includes('abc123') && !JSON.stringify(stored).includes('Bearer xyz'));
check('the record is marked as redacted', secret.redacted === 1);
check('a long body is truncated, not stored whole', JSON.stringify(stored).length < 4000,
  `bytes=${JSON.stringify(stored).length}`);

/* String leaves are evidence too: a URL with userinfo, a Bearer token in a
   free-text reason, and an Authorization header inside a rawRequest were all
   stored verbatim while only object keys were stripped. */
const SENTINEL = 'S3NT1NEL-credential-value';
const edge = store.addExperiment({
  scanId: scan.id,
  targetId: target.id,
  stage: 'library',
  detector: 'edge-redaction',
  detectorVersion: 'nexus/0.7.3',
  outcome: 'no-signal',
  endpoint: `https://user:${SENTINEL}@edge.example/path?token=${SENTINEL}`,
  reason: `replayed with Authorization: Bearer ${SENTINEL}`,
  evidence: {
    rawRequest: `GET /path HTTP/1.1\r\nAuthorization: Bearer ${SENTINEL}\r\nCookie: sid=${SENTINEL}`,
    curl: `curl -H "Authorization: Bearer ${SENTINEL}" https://u:${SENTINEL}@edge.example/path`,
    snippet: `eyJhbGciOiJIUzI1NiJ9.${SENTINEL}.signature`,
    nested: [{ note: `api_key=${SENTINEL}` }],
  },
});
const edgeStored = JSON.stringify(store.getExperiment(edge.id));
check('endpoint, reason and string evidence are scrubbed', !edgeStored.includes(SENTINEL),
  edgeStored.slice(0, 240));
check('the endpoint keeps its host after userinfo redaction', edgeStored.includes('edge.example'));

/* --------------------------- release-rule metrics ----------------------- */
/* Judge the linked finding so precision has something to divide. */
store.setReview(finding.id, { technical_assessment: 'confirmed', reporting_disposition: 'eligible', reason: 'fixture' });
const metrics = store.learningMetrics(30);
check('precision counts judged findings only', metrics.reviewed.judged === 1 && metrics.reviewed.precision === 1,
  `judged=${metrics.reviewed.judged} precision=${metrics.reviewed.precision}`);
check('attempts are grouped by outcome', metrics.attempts.total >= 5 && metrics.attempts.byOutcome.proven >= 1,
  JSON.stringify(metrics.attempts.byOutcome));
check('requests per confirmed finding is reported', typeof metrics.requestsPerConfirmed === 'number',
  String(metrics.requestsPerConfirmed));
check('coverage counts distinct detectors', metrics.attempts.detectors >= 3, String(metrics.attempts.detectors));

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);