'use strict';

/**
 * NEXUS-BOUNTY :: coverage ledger test
 * ---------------------------------------------------------------------------
 * The ledger exists to stop four different outcomes from rendering as the same
 * number: never attempted, attempted but blocked, attempted but throttled, and
 * attempted against the app with no signal. This test seeds a throwaway DB with
 * one row of each shape, asserts the classification, then boots the real server
 * and reads the route the console/report will call.
 *
 * Run: node tests/coverage-ledger-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-coverage-'));
const DB = path.join(TMP, 'coverage.db');
const LOGS = path.join(TMP, 'logs');
fs.mkdirSync(LOGS, { recursive: true });
const PORT = 3980 + Math.floor(Math.random() * 80);

process.env.NEXUS_DB_PATH = DB;
process.env.NEXUS_LOG_DIR = LOGS;
const store = require('../database/db');
const coverage = require('../lib/coverage');
const reportExport = require('../lib/report-export');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* ------------------------------------------------------------- fixtures */
const target = store.createTarget({ apexDomain: 'coverage.example', wildcardScope: false, blacklistCidrs: [] });
const scanId = 'scan_cov_fixture';
store.createScan(scanId, target.id, {
  scriptStage: true,
  libraryStage: true,
  includeTags: 'xss,sqli',
  maxEndpoints: 150,
});

const empty = { apexDomain: 'other.example' };
void empty; // keep the fixture list explicit without a second target row

const confirmedFinding = store.addFinding({
  targetId: target.id,
  scanId,
  severity: 'High',
  title: 'xss proven on /search',
  endpoint: 'https://coverage.example/search?q=1',
  rawProof: '{"marker":"__nxFired"}',
  templateId: 'family-xss',
  tags: 'xss',
  confidence: 'confirmed',
  triage: null,
});
const unreviewedFinding = store.addFinding({
  targetId: target.id,
  scanId,
  severity: 'Med',
  title: 'signature-only candidate',
  endpoint: 'https://coverage.example/item?id=1',
  rawProof: '{}',
  templateId: 'family-sqli',
  tags: 'sqli',
  confidence: 'likely',
  triage: 'closed:signature-only',
});
store.setReview(confirmedFinding.id, {
  technical_assessment: 'confirmed',
  reporting_disposition: 'eligible',
  reason: 'reproduced on the lab fixture',
  reviewer: 'fixture',
});

function attempt(input) {
  return store.addExperiment({
    scanId: input.scanId || scanId,
    targetId: target.id,
    stage: input.stage || 'family',
    detector: input.detector,
    detectorVersion: 'test/1',
    endpoint: input.endpoint || 'https://coverage.example/search?q=1',
    identity: input.identity || null,
    egress: 'direct',
    outcome: input.outcome,
    reason: input.reason || null,
    baselineRef: input.baselineRef === undefined ? 'baseline:1' : input.baselineRef,
    testRef: input.testRef === undefined ? 'test:1' : input.testRef,
    controlRef: input.controlRef === undefined ? 'control:1' : input.controlRef,
    contentType: input.contentType === undefined ? 'text/html' : input.contentType,
    findingId: input.findingId || null,
  });
}

/* family-xss: the only proven attempt, linked to the reviewed finding. */
attempt({ detector: 'family-xss', outcome: 'proven', findingId: confirmedFinding.id, testRef: `finding:${confirmedFinding.id}` });
/* family-xss also had clean endpoints: a detector is not "proven" for all of them. */
attempt({ detector: 'family-xss', outcome: 'no-signal', endpoint: 'https://coverage.example/about' });
/* family-sqli: the app never answered, a block page did. Full evidence refs, */
/* because the gap is the block, not the record. */
attempt({ detector: 'family-sqli', outcome: 'filtered', reason: 'block page: 200 + 412-byte stub', findingId: unreviewedFinding.id });
/* jwt-kid: rate limited, which must never read as "class absent". */
attempt({ detector: 'jwt-kid', outcome: 'throttled', reason: '429 after 40 requests', controlRef: null });
/* graphql-bola: selected, but no id target existed; no request was sent. */
attempt({ detector: 'graphql-bola', outcome: 'untested', reason: 'no object id in the ranked endpoints', baselineRef: null, testRef: null, controlRef: null });
/* nuclei namespaced detector: outside the library registry. */
attempt({ detector: 'nuclei:cve-2025-0000', stage: 'nuclei', outcome: 'no-signal', controlRef: null, contentType: null });

/* A second scan of the same target, with a newer family-xss attempt. Target
   coverage must show the latest state, not the union of both scans. */
const scanId2 = 'scan_cov_fixture_2';
store.createScan(scanId2, target.id, {});
attempt({ scanId: scanId2, detector: 'family-xss', outcome: 'no-signal', endpoint: 'https://coverage.example/search?q=2' });

store.addAsset({ targetId: target.id, kind: 'subdomain', value: 'a.coverage.example', scanId });
store.addAsset({ targetId: target.id, kind: 'subdomain', value: 'b.coverage.example', scanId });
store.addAsset({ targetId: target.id, kind: 'url', value: 'https://coverage.example/search?q=1', scanId });

/* The crawl artifact: two URLs, one parameterised. The ranked list below holds
   three because ranking also merges seeds - the two numbers must stay distinct. */
fs.writeFileSync(path.join(LOGS, `${scanId}.katana.out`),
  'https://coverage.example/\nhttps://coverage.example/search?q=1\n', 'utf8');
fs.writeFileSync(path.join(LOGS, `${scanId}.endpoints.txt`),
  'https://coverage.example/\nhttps://coverage.example/search?q=1\nhttps://coverage.example/about\n', 'utf8');

/* ------------------------------------------------------------- ledger */
const raw = store.coverageForScan(scanId);
check('store returns the scan and its saved options', raw && raw.scan.id === scanId && raw.scan.options.scriptStage === true,
  raw ? JSON.stringify(raw.scan.options) : 'null');
check('store returns one row per attempt', raw.experiments.length === 6, String(raw.experiments.length));

const ledger = coverage.build({
  ...raw,
  crawlArtifact: { file: `${scanId}.katana.out`, total: 2, parameterised: 1 },
  endpointArtifact: { file: `${scanId}.endpoints.txt`, total: 3, parameterised: 1 },
  registryIds: ['family-xss', 'family-lfi', 'jwt-kid'],
  /* The asset-graph counts, in the shape store.edgeCounts() + the edge join
     produce: two nodes related by one edge. */
  graph: { nodes: 2, edges: 1, byRelation: [{ relation: 'page_calls_xhr', n: 1 }], note: 'nodes are the distinct assets this scan\'s edges touch; edges are graph rows' },
});

check('six attempts across five detectors', ledger.attempts.total === 6 && ledger.attempts.detectors === 5,
  `${ledger.attempts.total}/${ledger.attempts.detectors}`);
check('outcome counts keep every state separate',
  ledger.outcomes.byOutcome.proven === 1 && ledger.outcomes.byOutcome['no-signal'] === 2 &&
  ledger.outcomes.byOutcome.filtered === 1 && ledger.outcomes.byOutcome.throttled === 1 &&
  ledger.outcomes.byOutcome.untested === 1,
  JSON.stringify(ledger.outcomes.byOutcome));

const byId = new Map(ledger.detectors.map((row) => [row.id, row]));
check('a detector with one proof is "proven" even after clean attempts', byId.get('family-xss').state === 'proven');
check('a block page is "filtered", not a negative', byId.get('family-sqli').state === 'filtered');
check('a rate limit is "throttled", not a negative', byId.get('jwt-kid').state === 'throttled');
check('a missing precondition is "untested", not "clean"', byId.get('graphql-bola').state === 'untested');
check('an app answer with no signal is "tested-no-signal"', byId.get('nuclei:cve-2025-0000').state === 'tested-no-signal');
check('the proven detector carries its linked finding', byId.get('family-xss').findings === 1 &&
  byId.get('family-xss').confirmed === 1, `${byId.get('family-xss').findings}/${byId.get('family-xss').confirmed}`);

check('funnel candidates and confirmations are not the same number',
  ledger.findings.total === 2 && ledger.findings.confirmed === 1 && ledger.findings.reportable === 1,
  `${ledger.findings.total}/${ledger.findings.confirmed}/${ledger.findings.reportable}`);
check('funnel shows assets, crawled and ranked endpoint counts separately',
  ledger.funnel.find((f) => f.key === 'assets').value === 3 &&
  ledger.funnel.find((f) => f.key === 'crawled').value === 2 &&
  ledger.funnel.find((f) => f.key === 'endpoints').value === 3 &&
  ledger.funnel.find((f) => f.key === 'parameterised').value === 1);
check('a label requires a review joined to an experiment',
  ledger.learning.labelEligible === 2 && ledger.learning.labels === 1,
  `${ledger.learning.labelEligible}/${ledger.learning.labels}`);
/* Nodes and edges are separate numbers, and the funnel is not asked to carry
   either: "3 assets" cannot say whether anything was related to anything. */
check('the ledger reports graph nodes and edges separately',
  ledger.graph && ledger.graph.nodes === 2 && ledger.graph.edges === 1,
  JSON.stringify(ledger.graph));
check('the graph is its own field, not an extra funnel step',
  ledger.funnel.length === 8 && !ledger.funnel.some((f) => f.key === 'edges'),
  `${ledger.funnel.length} step(s)`);
check('evidence gaps are counted, not hidden',
  ledger.evidence.missingControl === 3 && ledger.evidence.missingContentType === 1 && ledger.evidence.complete === 3,
  JSON.stringify(ledger.evidence));
check('evidence splits reconstructable claims from clean misses',
  ledger.evidence.claims.total === 1 && ledger.evidence.claims.withControl === 1 &&
  ledger.evidence.claims.complete === 1,
  JSON.stringify(ledger.evidence.claims));
check('a closed triage row is reported separately from an unreviewed one',
  ledger.findings.closedByTriage === 1 && ledger.findings.unreviewed === 1);
check('gaps name the throttled/filtered/untested detectors',
  ledger.gaps.filtered.some((r) => r.id === 'family-sqli') &&
  ledger.gaps.throttled.some((r) => r.id === 'jwt-kid') &&
  ledger.gaps.untested.some((r) => r.id === 'graphql-bola'));
check('registry gaps are "no attempt recorded", never "clean"',
  ledger.gaps.notAttemptedFromRegistry.length === 1 && ledger.gaps.notAttemptedFromRegistry[0] === 'family-lfi',
  JSON.stringify(ledger.gaps.notAttemptedFromRegistry));
check('nuclei ids are reported as outside the library registry',
  ledger.gaps.outsideRegistry.some((id) => id === 'nuclei:cve-2025-0000'));
check('the headline describes the run without calling it clean',
  /filtered/.test(ledger.headline) && /unknown/.test(ledger.headline), ledger.headline);
check('stateOf with no attempts is "not-run"', coverage.stateOf({ proven: 0, refuted: 0, inconclusive: 0, 'no-signal': 0, filtered: 0, throttled: 0, untested: 0 }, 0) === 'not-run');

store.close();

/* ---------------------------------------------------------------- http */
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function req(pathname, { method = 'GET' } = {}) {
  return new Promise((resolve) => {
    const r = http.request({ host: '127.0.0.1', port: PORT, path: pathname, method, timeout: 15_000 }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => {
        try { resolve({ status: res.statusCode, body: JSON.parse(data || '{}') }); }
        catch (_) { resolve({ status: res.statusCode, body: { raw: data } }); }
      });
    });
    r.on('error', (err) => resolve({ status: 0, body: { error: String(err.message || err) } }));
    r.on('timeout', () => { r.destroy(); resolve({ status: 0, body: { error: 'timeout' } }); });
    r.end();
  });
}

async function waitForBoot(tries = 60) {
  for (let i = 0; i < tries; i += 1) {
    const res = await req('/api/health').catch(() => null);
    if (res && res.status === 200) return true;
    await sleep(300);
  }
  return false;
}

(async () => {
  const server = spawn(process.execPath, [path.join(ROOT, 'server.js')], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(PORT),
      NEXUS_PORT: String(PORT),
      BIND: '127.0.0.1',
      NEXUS_DB_PATH: DB,
      NEXUS_LOG_DIR: LOGS,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  server.stderr.on('data', (c) => { stderr += c.toString(); });
  server.stdout.on('data', () => {});

  try {
    const booted = await waitForBoot();
    check('server boots against the seeded DB', booted, booted ? '' : stderr.slice(0, 200));
    if (!booted) throw new Error('boot failed');

    const res = await req(`/api/scans/${scanId}/coverage`);
    check('the coverage route answers for the scan', res.status === 200 && res.body.ok === true, `HTTP ${res.status}`);
    check('the route reads the crawl and ranked artifacts from disk',
      res.body.funnel.find((f) => f.key === 'crawled').value === 2 &&
      res.body.funnel.find((f) => f.key === 'endpoints').value === 3 &&
      res.body.funnel.find((f) => f.key === 'parameterised').value === 1,
      JSON.stringify(res.body.funnel.map((f) => [f.key, f.value])));
    check('the route returns the same outcome split as the module',
      res.body.outcomes.byOutcome.filtered === 1 && res.body.outcomes.byOutcome.throttled === 1);
    check('the route exposes the saved selection snapshot',
      res.body.scan.options && res.body.scan.options.includeTags === 'xss,sqli');

    const missing = await req('/api/scans/scan_does_not_exist/coverage');
    check('an unknown scan is 404, not an empty ledger',
      missing.status === 404 && missing.body.error === 'SCAN_NOT_FOUND', `HTTP ${missing.status}`);

    const targetRes = await req(`/api/targets/${target.id}/coverage`);
    check('target coverage answers with scope=target', targetRes.status === 200 && targetRes.body.scope === 'target',
      `HTTP ${targetRes.status} scope=${targetRes.body.scope}`);
    const targetXss = (targetRes.body.detectors || []).find((row) => row.id === 'family-xss');
    check('target coverage uses the latest attempt per detector, not a sum',
      targetXss && targetXss.state === 'tested-no-signal' && targetXss.attempts === 1,
      targetXss ? `${targetXss.state}/${targetXss.attempts}` : 'missing');
    const badTarget = await req('/api/targets/banana/coverage');
    check('a non-integer target id is 400', badTarget.status === 400 && badTarget.body.error === 'INVALID_TARGET_ID',
      `HTTP ${badTarget.status}`);

    /* INPUT-03: a float query value and a NaN path id must be validation errors,
       not a 200 or a 404 from SQLite receiving NaN. */
    const floatTarget = await req('/api/experiments?detector=xss&targetId=1.5');
    check('a float targetId is 400', floatTarget.status === 400 && floatTarget.body.error === 'INVALID_TARGET_ID',
      `HTTP ${floatTarget.status}`);
    const badFinding = await req('/api/findings/abc/reviews');
    check('a non-integer finding path is 400', badFinding.status === 400 && badFinding.body.error === 'INVALID_FINDING_ID',
      `HTTP ${badFinding.status}`);

    check('applicability names covered and omitted classes',
      res.body.applicability && res.body.applicability.summary.covered >= 1 &&
      res.body.applicability.summary.classes >= 5,
      JSON.stringify(res.body.applicability && res.body.applicability.summary));

    check('every detector carries a proof mechanism',
      (res.body.detectors || []).some((row) => row.id === 'family-xss' && row.mechanism === 'browser-execution'),
      JSON.stringify(((res.body.detectors || []).find((row) => row.id === 'family-xss') || {}).mechanism));
    check('mechanism yield groups attempts and claims',
      res.body.mechanisms && (res.body.mechanisms.rows || []).some((row) => row.id === 'browser-execution' && row.claims >= 1),
      JSON.stringify((res.body.mechanisms && res.body.mechanisms.rows || []).map((row) => [row.id, row.attempts, row.claims])));

    const report = await req(`/api/scans/${scanId}/report`);
    check('the report payload carries the coverage ledger',
      report.status === 200 && report.body.coverage && report.body.coverage.funnel.length === 8,
      `HTTP ${report.status} funnel=${report.body.coverage ? report.body.coverage.funnel.length : 'none'}`);

    const pdfHtml = reportExport.renderHtml(report.body);
    check('the PDF template carries the coverage block',
      /Coverage/.test(pdfHtml) && /Classes with no attempt/.test(pdfHtml),
      `bytes=${pdfHtml.length}`);

    const writeup = await req(`/api/scans/${scanId}/writeup.md`);
    const markdown = writeup.body.raw || '';
    const deleted = await req(`/api/targets/${target.id}`, { method: 'DELETE' });
    check('deleting a target removes its evidence in one call',
      deleted.status === 200 && deleted.body.ok === true && deleted.body.removed.experiments >= 6,
      `HTTP ${deleted.status} removed=${JSON.stringify(deleted.body.removed || {})}`);
    const gone = await req(`/api/targets/${target.id}/coverage`);
    check('the deleted target has no coverage record', gone.status === 404, `HTTP ${gone.status}`);

    check('the writeup states coverage and omissions',
      writeup.status === 200 && markdown.includes('## Coverage') && /Classes with no attempt|Classes only partly attempted/.test(markdown),
      `HTTP ${writeup.status} bytes=${markdown.length}`);
  } catch (err) {
    check('coverage route test ran to completion', false, String(err.message || err).slice(0, 200));
  } finally {
    server.kill();
    await new Promise((resolve) => server.once('exit', resolve));
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exit(1);
});