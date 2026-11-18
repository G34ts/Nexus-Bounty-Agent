'use strict';

/**
 * NEXUS-BOUNTY :: Script Library stage test
 * ---------------------------------------------------------------------------
 * Proves the stage that makes the library part of a scan, not a manual click:
 *
 *   - a safe template runs against a discovered endpoint with its path/param
 *     filled in automatically;
 *   - exposure and secret checks run against the site root;
 *   - findings are persisted with `script:<id>` and the scan id;
 *   - an intrusive template is not selected unless the operator opts in;
 *   - a template that needs a second identity is skipped, not failed.
 *
 * Run: node tests/library-stage-test.js
 */

const http = require('node:http');
const { runLibraryStage } = require('../lib/library-stage');

const results = [];
let failures = 0;
function ok(name, detail = '') {
  results.push('PASS');
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
}
function fail(name, detail = '') {
  failures += 1;
  results.push('FAIL');
  console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
}
function assert(name, condition, detail) {
  condition ? ok(name, detail) : fail(name, detail);
}

const AWS_KEY = 'AKIAABCDEFGHIJKLMNOP';
const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    return res.end(`<!doctype html><html><head><title>lab</title></head><body><h1>lab</h1><script src="/app.js"></script></body></html>`);
  }
  if (url.pathname === '/app.js') {
    res.writeHead(200, { 'Content-Type': 'application/javascript' });
    return res.end(`const key = "${AWS_KEY}";\n//# sourceMappingURL=app.js.map\n`);
  }
  if (url.pathname === '/app.js.map') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ version: 3, sources: ['src/app.ts'], sourcesContent: [`const key = "${AWS_KEY}";`] }));
  }
  if (url.pathname === '/.env') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    return res.end(`AWS_ACCESS_KEY_ID=${AWS_KEY}\nAWS_SECRET_ACCESS_KEY=secret\n`);
  }
  if (url.pathname === '/search') {
    const q = url.searchParams.get('q') || '';
    res.writeHead(200, { 'Content-Type': 'text/html' });
    return res.end(`<html><body><p>${q}</p></body></html>`);
  }
  res.writeHead(404, { 'Content-Type': 'text/html' });
  res.end('<html><body>not found</body></html>');
});

function mockStore() {
  const findings = [];
  const events = [];
  const audits = [];
  const experiments = [];
  return {
    findings,
    events,
    audits,
    experiments,
    addFinding(row) { findings.push(row); return row; },
    addEvents(scanId, stage, rows) { events.push({ scanId, stage, rows }); },
    audit(action, data) { audits.push({ action, data }); },
    addExperiment(row) { experiments.push(row); return { ...row, id: experiments.length }; },
  };
}

(async () => {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  const store = mockStore();
  const scan = { id: 'scan_library_test', killed: false, timedOut: false };
  const target = { id: 1, apex_domain: '127.0.0.1' };

  console.log('\ne2e: safe library templates run during a scan');
  const result = await runLibraryStage({
    scan,
    target,
    options: {
      headers: [],
      libraryScripts: ['security-headers', 'exposed-files', 'secret-in-js', 'source-map-exposure', 'xss-reflect'],
      libraryIntrusive: false,
    },
    logDir: __dirname,
    store,
    broadcast: () => {},
    endpoints: [`${base}/search?q=test`, `${base}/`],
    budget: 200,
  });

  assert('stage reports ok', result.ok === true, JSON.stringify(result.byStatus || {}));
  assert('every selected template ran', result.templates === 5, String(result.templates));
  assert('at least one finding was produced', result.findings > 0, String(result.findings));
  assert('findings were persisted', result.persisted > 0, String(result.persisted));
  assert('persisted rows carry the scan id', store.findings.every((row) => row.scanId === scan.id));
  assert('persisted rows are namespaced script:<id>', store.findings.every((row) => /^script:[a-z0-9-]+$/.test(row.templateId)), store.findings.map((row) => row.templateId).join(','));
  assert('the exposed .env is reported', store.findings.some((row) => row.templateId === 'script:exposed-files'), store.findings.map((row) => row.templateId).join(','));
  assert('the source map is reported', store.findings.some((row) => row.templateId === 'script:source-map-exposure'), store.findings.map((row) => row.templateId).join(','));
  assert('the reflected XSS is reported', store.findings.some((row) => row.templateId === 'script:xss-reflect'), store.findings.map((row) => row.templateId).join(','));
  assert('the audit row is written', store.audits.some((row) => row.action === 'scan.library_stage'));

  console.log('\nunit: intrusive and role-gated templates stay out');
  const safeStore = mockStore();
  const safe = await runLibraryStage({
    scan: { id: 'scan_library_safe', killed: false, timedOut: false },
    target,
    options: { headers: [], libraryScripts: ['cmd-injection', 'idor-cross-account'], libraryIntrusive: false },
    logDir: __dirname,
    store: safeStore,
    broadcast: () => {},
    endpoints: [`${base}/search?q=test`],
    budget: 50,
  });
  assert('intrusive template is skipped without the opt-in', safe.results.some((row) => row.id === 'cmd-injection' && row.status === 'skipped'), JSON.stringify(safe.results));
  assert('role-gated template is skipped without two roles', safe.results.some((row) => row.id === 'idor-cross-account' && row.status === 'skipped'), JSON.stringify(safe.results));
  /* A skipped template must still leave an attempt row: otherwise coverage
     cannot distinguish "selected but skipped" from "never considered". */
  assert('a skipped template writes an untested attempt row',
    safeStore.experiments.some((row) => row.detector === 'cmd-injection' && row.outcome === 'untested' && /intrusive/.test(row.reason || '')),
    JSON.stringify(safeStore.experiments.map((row) => [row.detector, row.outcome, row.reason])));
  assert('a role-gated skip records why it did not run',
    safeStore.experiments.some((row) => row.detector === 'idor-cross-account' && row.outcome === 'untested'),
    JSON.stringify(safeStore.experiments.map((row) => [row.detector, row.outcome])));
  /* The response metadata the engine now exposes: a clean run must say what
     answered, not just that nothing matched. */
  assert('a completed template records the response content type',
    store.experiments.some((row) => row.contentType && /text\/html|application\//.test(row.contentType)),
    JSON.stringify(store.experiments.map((row) => [row.detector, row.contentType, row.responseClass]).slice(0, 6)));
  assert('a template that ran a control records the reference',
    store.experiments.some((row) => row.detector === 'xss-reflect' && /control:/.test(row.controlRef || '')),
    JSON.stringify(store.experiments.map((row) => [row.detector, row.controlRef]).filter(([, ref]) => ref)));
  assert('a completed template records the response class',
    store.experiments.some((row) => row.responseClass === 'app'),
    JSON.stringify(store.experiments.map((row) => [row.detector, row.responseClass]).slice(0, 6)));

  server.close();
  console.log(`\n  ${results.filter((r) => r === 'PASS').length} passed, ${failures} failed\n`);
  process.exitCode = failures ? 1 : 0;
})().catch((err) => {
  console.error(err.stack || err.message);
  server.close();
  process.exitCode = 1;
});