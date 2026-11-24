'use strict';

/**
 * NEXUS-BOUNTY :: QA remediation acceptance tests (Phases 1-3)
 * ---------------------------------------------------------------------------
 * Pins every defect fixed from the QA audit:
 *   - D1/D2: learningCorpus() includes e.outcome and allFindings() includes closed
 *            rows so review-eval and label-provenance agree and count conflicts.
 *   - D3:    waf-block.isBlocked() ignores x-akamai-transformed / x-iinfo on HTTP 200
 *            while still blocking them on 403/429/503.
 *   - D4:    experiment_findings links multi-finding attempts without inflating
 *            experiment counts or creating orphan findings.
 *   - D5/D8: js-mine preserveQuery + expandTemplates + nextManifestRoutes, and
 *            body-inject adapters for body-form, graphql-variables, and path-id.
 *   - D9/D10/D11: engine records compact headers (retry-after) and cancels requests
 *            on runTimeoutMs timeout.
 *   - D12:   ranking.labels() preserves browser egress context.
 *
 * Run: node tests/qa-remediation-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-qa-rem-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'qa.db');
process.env.NEXUS_LOG_DIR = path.join(TMP, 'logs');
fs.mkdirSync(process.env.NEXUS_LOG_DIR, { recursive: true });

const store = require('../database/db');
const reviewEval = require('../lib/review-eval');
const ranking = require('../lib/ranking');
const coverage = require('../lib/coverage');
const wafBlock = require('../lib/waf-block');
const jsMine = require('../lib/js-mine');
const bodyInject = require('../lib/body-inject');
const engine = require('../lib/scripts/engine');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

(async () => {
  /* ---- D3: WAF 200 negative & 403 positive ---- */
  check('D3: normal HTTP 200 with x-akamai-transformed & x-iinfo is NOT blocked',
    wafBlock.isBlocked({ status: 200, body: '<html>ok</html>', headers: { 'x-akamai-transformed': '9-0', 'x-iinfo': '1-2-3' } }) === false);
  check('D3: HTTP 403 with x-akamai-transformed IS blocked',
    wafBlock.isBlocked({ status: 403, body: '<html>Access Denied</html>', headers: { 'x-akamai-transformed': '9-0' } }) === true);
  check('D3: HTTP 429 with x-iinfo IS blocked',
    wafBlock.isBlocked({ status: 429, body: '<html>Too Many Requests</html>', headers: { 'x-iinfo': '1-2-3' } }) === true);

  /* ---- D1/D2/D4: multi-finding experiment_findings + evaluator parity ---- */
  const target = store.createTarget({ apexDomain: 'qa-rem.example', wildcardScope: false, blacklistCidrs: [] });
  const scanId = 'scan_qa_rem_1';
  store.createScan(scanId, target.id, {});

  const f1 = store.addFinding({ targetId: target.id, scanId, severity: 'High', title: 'Multi hit 1', endpoint: 'https://qa-rem.example/a', templateId: 'script:multi', rawProof: '{}' });
  const f2 = store.addFinding({ targetId: target.id, scanId, severity: 'High', title: 'Multi hit 2', endpoint: 'https://qa-rem.example/b', templateId: 'script:multi', rawProof: '{}' });
  const f3 = store.addFinding({ targetId: target.id, scanId, severity: 'Low', title: 'Closed hardening', endpoint: 'https://qa-rem.example/c', templateId: 'script:headers', rawProof: '{}', triage: 'closed:missing-headers' });

  store.addExperiment({
    scanId,
    targetId: target.id,
    findingId: f1.id,
    findingIds: [f1.id, f2.id],
    stage: 'library',
    detector: 'multi',
    detectorVersion: 'multi:proof1',
    endpoint: 'https://qa-rem.example/a',
    outcome: 'proven',
    egress: 'browser',
    timingMs: 42,
    baselineRef: 'baseline:a',
    testRef: `finding:${f1.id}`,
    controlRef: 'control:a',
  });

  store.setReview(f1.id, { technical_assessment: 'confirmed', reporting_disposition: 'eligible', reason: 'verified' });
  store.setReview(f2.id, { technical_assessment: 'refuted', reporting_disposition: 'excluded', reason: 'fp on second hit', reason_code: 'status-only' });

  check('D4: one attempt links both findings without duplicating experiment rows',
    store.experimentsForScan(scanId).length === 1
    && store.experimentsForFinding(f1.id).length === 1
    && store.experimentsForFinding(f2.id).length === 1);
  check('D4: hasExperiment and hasControlEvidence resolve through experiment_findings',
    store.hasExperiment(f2.id) === true && store.hasControlEvidence(f2.id) === true);

  const corpus = store.learningCorpus();
  const labels = ranking.labels(corpus);
  check('D4/D12: ranking.labels produces 2 labels and preserves browser egress',
    labels.length === 2 && labels.every((l) => l.context === 'browser'),
    JSON.stringify(labels.map((l) => ({ id: l.finding_id, ctx: l.context }))));

  const evReport = reviewEval.evaluate({ findings: store.allFindings(100), corpus });
  check('D1: eval-reviews detects refuted finding with proven attempt as conflict',
    evReport.conflicts.count === 1, `conflicts=${evReport.conflicts.count}`);
  check('D2: allFindings includes triage-closed rows so closedByTriage is accurate',
    evReport.sample.findings === 3 && evReport.sample.closedByTriage === 1,
    JSON.stringify(evReport.sample));

  const cov = coverage.build(store.coverageForScan(scanId));
  check('D4: coverage reports 1 attempt and 2 label-eligible findings',
    cov.attempts.total === 1 && cov.learning.labelEligible === 2,
    JSON.stringify({ attempts: cov.attempts.total, eligible: cov.learning.labelEligible }));

  /* ---- D5: js-mine preserveQuery, expandTemplates, nextManifestRoutes ---- */
  const minedPaths = jsMine.extractPaths(
    'fetch(`/api/orders/${orderId}?expand=items`); const x = "/api/search?q=1";',
    { preserveQuery: true, expandTemplates: true },
  );
  check('D5: js-mine preserves query strings and expands template literals when opted in',
    minedPaths.includes('/api/orders/1?expand=items') && minedPaths.includes('/api/search?q=1'),
    JSON.stringify(minedPaths));
  const nextData = jsMine.nextManifestRoutes(
    '<script id="__NEXT_DATA__" type="application/json">{"page":"/checkout","buildId":"build_abc123"}</script>',
    'https://spa.example/',
  );
  check('D5: nextManifestRoutes extracts buildManifest URL and page route',
    nextData.routes.includes('/checkout')
    && nextData.manifests.includes('https://spa.example/_next/static/build_abc123/_buildManifest.js'));

  /* ---- D8: body-inject form, graphql-variables, and path-id adapters ---- */
  const formAdapter = bodyInject.adapterFor(
    { url: 'https://t.test/login', method: 'POST', in: 'body-form', param: 'username', sample: 'alice' },
    [
      { url: 'https://t.test/login', method: 'POST', in: 'body-form', param: 'username', sample: 'alice' },
      { url: 'https://t.test/login', method: 'POST', in: 'body-form', param: 'password', sample: 'secret' },
    ],
  );
  const formRw = formAdapter && formAdapter.rewrite('https://t.test/login?username=PAYLOAD');
  check('D8: body-form adapter rewrites urlencoded body cleanly',
    Boolean(formRw) && formRw.contentType === 'application/x-www-form-urlencoded' && /username=PAYLOAD/.test(formRw.body) && /password=secret/.test(formRw.body));

  const gqlAdapter = bodyInject.adapterFor(
    { url: 'https://t.test/graphql', method: 'POST', in: 'graphql-variables', param: 'input.id', sample: '1', operationName: 'GetOrder' },
    [{ url: 'https://t.test/graphql', method: 'POST', in: 'graphql-variables', param: 'input.id', sample: '1' }],
  );
  const gqlRw = gqlAdapter && gqlAdapter.rewrite('https://t.test/graphql?input.id=PAYLOAD');
  check('D8: graphql-variables adapter mutates variables.<leaf>',
    Boolean(gqlRw) && JSON.parse(gqlRw.body).variables.input.id === 'PAYLOAD');

  const pathAdapter = bodyInject.adapterFor(
    { url: 'https://t.test/api/orders/12345', method: 'GET', in: 'path-id', param: 'id', sample: '12345' },
    [],
  );
  const pathRw = pathAdapter && pathAdapter.rewrite('https://t.test/api/orders/12345?id=99999');
  check('D8: path-id adapter replaces path segment and removes query param',
    Boolean(pathRw) && pathRw.url === 'https://t.test/api/orders/99999');

  /* ---- D9/D10/D11: engine captures Retry-After & cancels after timeout ---- */
  let hitsAfterTimeout = 0;
  let timedOutAt = 0;
  const srv = http.createServer((req, res) => {
    if (timedOutAt && Date.now() > timedOutAt + 120) hitsAfterTimeout += 1;
    if (req.url === '/rate') {
      res.writeHead(429, { 'content-type': 'text/plain', 'retry-after': '2' });
      return res.end('slow down');
    }
    setTimeout(() => {
      try { res.writeHead(200); res.end('slow'); } catch (_) {}
    }, 600);
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const srvPort = srv.address().port;

  try {
    const rateRes = await engine.runTemplate({
      id: 'qa-rate-test',
      name: 'qa rate test',
      run: async (ctx) => { await ctx.http('/rate', { _noRetry: true }); },
    }, { target: `http://127.0.0.1:${srvPort}/rate`, maxRequests: 5, runTimeoutMs: 5000 });
    check('D11: engine preserves retry-after header on responses[]',
      rateRes.ok && rateRes.responses[0] && rateRes.responses[0].headers && rateRes.responses[0].headers['retry-after'] === '2',
      JSON.stringify(rateRes.responses[0]));

    const toRes = await engine.runTemplate({
      id: 'qa-timeout-test',
      name: 'qa timeout test',
      run: async (ctx) => {
        for (let i = 0; i < 6; i += 1) {
          await ctx.http(`/slow-${i}`);
        }
      },
    }, { target: `http://127.0.0.1:${srvPort}/slow-0`, maxRequests: 10, runTimeoutMs: 1000 });
    timedOutAt = Date.now();
    await new Promise((r) => setTimeout(r, 350));
    check('D10: timed-out template returns errorCode=TIMEOUT and stops issuing requests',
      !toRes.ok && toRes.errorCode === 'TIMEOUT' && hitsAfterTimeout === 0,
      `errorCode=${toRes.errorCode} afterTimeout=${hitsAfterTimeout}`);
  } finally {
    await new Promise((r) => srv.close(() => r()));
    store.close();
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exit(1);
});
