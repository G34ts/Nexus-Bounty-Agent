'use strict';

/**
 * NEXUS-BOUNTY :: nuclei ingest tests
 * ---------------------------------------------------------------------------
 * The nuclei producer was the one stage whose experiment row was written inline
 * inside the scan pipeline, so only a real nuclei run exercised it. The failure
 * mode was quiet: findings stored, experiment missing, and
 * `GET /api/findings/:id/reconstruct` reporting everything as missing.
 *
 * These tests drive the row builder directly with a fixture shaped like real
 * nuclei `-jsonl` output, then store it and reconstruct the finding, which is
 * the exact symptom that used to go unnoticed.
 *
 * Run: node tests/nuclei-ingest-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-nuclei-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'test.db');
const store = require('../database/db');
const nucleiIngest = require('../lib/nuclei-ingest');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* One realistic JSONL record: this is the shape nuclei writes for a match. */
const RECORD = {
  'template-id': 'CVE-2024-1234',
  'template-version': '3',
  info: {
    name: 'Example product RCE',
    severity: 'critical',
    tags: ['cve', 'rce'],
    'template-version': '3',
  },
  type: 'http',
  host: 'https://target.example',
  'matched-at': 'https://target.example/api/run?cmd=id',
  'matcher-name': 'body-match',
  'extracted-results': ['uid=0(root)'],
  'curl-command': 'curl -X GET https://target.example/api/run?cmd=id',
  timestamp: '2026-01-01T00:00:00Z',
};

const target = store.createTarget({ apexDomain: 'target.example', wildcardScope: false, blacklistCidrs: [] });
const scan = { id: 'scan_nuclei_test_1' };

/* ------------------------------------------------------ stored + linked */
const finding = store.addFinding({
  targetId: target.id,
  scanId: scan.id,
  severity: 'Critical',
  title: String(RECORD.info.name),
  endpoint: RECORD['matched-at'],
  verified: false,
  rawProof: '{}',
  templateId: RECORD['template-id'],
  tags: 'cve,rce',
  matcher: RECORD['matcher-name'],
  confidence: 'likely',
  triage: null,
});

const payload = nucleiIngest.experimentFor(RECORD, {
  scanId: scan.id,
  targetId: target.id,
  findingId: finding.id,
});
const row = store.addExperiment(payload);

check('the row names the template, not the scanner build',
  row.detector === 'nuclei:CVE-2024-1234', row.detector);
check('the template version travels with the row',
  row.detector_version === '3', String(row.detector_version));
check('the matched endpoint is stored',
  row.endpoint === RECORD['matched-at'], String(row.endpoint));
check('the match is stored as proven', row.outcome === 'proven', row.outcome);
check('the row points at the finding it produced',
  row.test_ref === `finding:${finding.id}`, String(row.test_ref));
check('the baseline reference names the endpoint',
  String(row.baseline_ref).startsWith('baseline:https://target.example'), String(row.baseline_ref));
check('a nuclei match claims no control request',
  row.control_ref === null, String(row.control_ref));
check('the budget records the one request nuclei made',
  /"requests":1/.test(String(row.budget_json)), String(row.budget_json));

const proxied = nucleiIngest.experimentFor(RECORD, { targetId: target.id, egress: 'proxy', identity: 'operator' });
check('the egress used by the attempt travels with the row', proxied.egress === 'proxy', String(proxied.egress));
check('the identity used by the attempt travels with the row', proxied.identity === 'operator', String(proxied.identity));

/* The point of the record: reconstruction must find it. Before this module the
   inline write could regress and every reference looked missing. */
const doc = store.reconstructFinding(finding.id);
check('reconstruction finds the attempt', Boolean(doc.primary) && doc.primary.detector === 'nuclei:CVE-2024-1234',
  doc.primary ? doc.primary.detector : 'no primary');
check('only the refs nuclei cannot supply are missing',
  doc.missing.join(',') === 'control reference,content type', doc.missing.join(', ') || 'nothing missing');
check('the finding itself is not reported unreconstructable for the wrong reason',
  !doc.missing.includes('no experiment record') && !doc.missing.includes('baseline reference') && !doc.missing.includes('test reference'),
  doc.missing.join(', '));

/* ------------------------------------------------ finding insert failed */
const orphan = nucleiIngest.experimentFor(RECORD, { scanId: scan.id, targetId: target.id, findingId: null });
const orphanRow = store.addExperiment(orphan);
check('an attempt is recorded even when the finding insert failed',
  Boolean(orphanRow.id) && orphanRow.test_ref === null, String(orphanRow.test_ref));
check('the orphan row still names its endpoint', orphanRow.endpoint === RECORD['matched-at']);

/* ------------------------------------------------------ shape tolerance */
const sparse = {
  templateID: 'tech-detect',
  host: 'https://target.example:8443',
  info: { name: 'tech detect', severity: 'info' },
};
const sparseRow = store.addExperiment(nucleiIngest.experimentFor(sparse, { scanId: scan.id, targetId: target.id }));
check('templateID is accepted when template-id is absent',
  sparseRow.detector === 'nuclei:tech-detect', sparseRow.detector);
check('a record with no template version is honest about it',
  sparseRow.detector_version === 'unknown', String(sparseRow.detector_version));
check('matched-at falls back to host', sparseRow.endpoint === 'https://target.example:8443', String(sparseRow.endpoint));

/* A matcher name is the reason when present; otherwise the triage verdict is,
   so an operator can tell a signature hit from a proven one. */
const triaged = nucleiIngest.experimentFor({ 'template-id': 't', 'matched-at': 'https://x/' }, { targetId: target.id, triage: 'closed:hardening-only' });
check('triage explains a match with no matcher name',
  triaged.reason === 'closed:hardening-only', triaged.reason);

/* The explicit template id wins: server.js already parsed it and the two must
   not drift apart. */
const explicit = nucleiIngest.experimentFor({ 'template-id': 'from-record' }, { targetId: target.id, templateId: 'parsed-earlier' });
check('an explicitly parsed template id is not re-derived',
  explicit.detector === 'nuclei:parsed-earlier', explicit.detector);

/* A real JSONL line (the parser is not ours, but the shape is). */
const jsonl = JSON.parse(JSON.stringify(RECORD));
check('a JSON round-trip keeps the row stable',
  nucleiIngest.experimentFor(jsonl, { targetId: target.id }).detector === 'nuclei:CVE-2024-1234');

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
