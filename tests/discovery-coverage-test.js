'use strict';

/**
 * Discovery coverage: extracted routes are not tested routes.
 *
 * The mining log reports "N new endpoint(s)". That number cannot say whether
 * the paths were reachable or whether any detector ever tried them. This pins
 * the distinction and the honest null when a pre-column run has no path list.
 *
 * Run: node tests/discovery-coverage-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-discovery-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'test.db');

const store = require('../database/db');
const coverage = require('../lib/coverage');
const discovery = require('../lib/discovery-telemetry');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

console.log('\npath matching');
check('trailing slash is the same route', discovery.routeKey('https://t.example/api/') === 'https://t.example/api');
check('a query does not change the route', discovery.routeKey('https://t.example/api?x=1') === 'https://t.example/api');
check('a deeper path is a different route', discovery.routeKey('https://t.example/api/2') !== 'https://t.example/api');
check('garbage has no key', discovery.routeKey('not a url') === null);

const recorded = {
  source: 'recorded',
  extracted: 3,
  paths: ['https://t.example/a', 'https://t.example/b', 'https://t.example/c?x=1'],
  pages: 2,
  bundles: 4,
  maps: 1,
  requests: 7,
  bytes: 900,
  budget: { exhausted: false, reason: null, requests: 7, limitRequests: 18 },
};
const experiments = [
  { endpoint: 'https://t.example/a', outcome: 'proven' },
  { endpoint: 'https://t.example/b?x=9', outcome: 'no-signal' },
  { endpoint: 'https://t.example/other', outcome: 'no-signal' },
  { endpoint: 'https://t.example/c', outcome: 'untested' },
];
const view = discovery.describe({ recorded }, experiments);
check('extracted comes from the summary', view.extracted === 3, String(view.extracted));
check('exact origin+pathname attempts count as tested', view.tested === 2, String(view.tested));
check('a query variant is the same route', view.tested === 2);
check('untested is extracted minus tested', view.untested === 1, String(view.untested));
check('pages and bundles stay separate', view.pages === 2 && view.bundles === 4);
check('the budget snapshot is preserved', view.budget.limitRequests === 18);

const noPaths = discovery.describe({ recorded: { extracted: 230, paths: [] } }, experiments);
check('a summary without paths reports extracted but not tested',
  noPaths.extracted === 230 && noPaths.tested === null && noPaths.untested === null, JSON.stringify(noPaths));
check('the note says why tested is unknown', /no stored path list/.test(noPaths.note), noPaths.note);

console.log('\nlegacy log lines');
const legacyLine = '[nexus] js mining · 12 script(s), 8 source map(s) · 230 new endpoint(s) from 11,065,942 byte(s) of JavaScript';
const legacy = discovery.parseLine(legacyLine);
check('the old line still parses', legacy && legacy.extracted === 230 && legacy.scripts === 12 && legacy.maps === 8, JSON.stringify(legacy));
const legacyView = discovery.describe({ legacyLine }, []);
check('a legacy summary is labelled and cannot claim tested',
  legacyView.source === 'legacy-log' && legacyView.tested === null && legacyView.extracted === 230);
check('missing legacy counters stay unknown, not zero',
  legacyView.requests === null && legacyView.pages === null && legacyView.bundles === null, JSON.stringify(legacyView));
check('a skipped line keeps its reason',
  /nothing to mine/.test(discovery.parseLine('[nexus] js mining · skipped · nothing to mine: the crawl returned no URL').skipped || ''));

console.log('\ncoverage ledger');
const ledger = coverage.build({
  scan: { id: 'scan_fixture', status: 'completed' },
  findings: [],
  experiments,
  discovery: { recorded },
});
check('discovery is its own field', ledger.discovery && ledger.discovery.extracted === 3);
check('it does not become a funnel step', !ledger.funnel.some((step) => step.key === 'discovery' || /mined javascript/i.test(step.label)));
check('no discovery means no block', coverage.build({ findings: [], experiments: [] }).discovery === null);

console.log('\nexports');
const reportExport = require('../lib/report-export');
const writeup = require('../lib/writeup-export');
const data = {
  version: 'test',
  scan: { id: 'scan_fixture', status: 'completed' },
  target: { apex_domain: 't.example' },
  findings: [],
  counts: { Critical: 0, High: 0, Med: 0, Low: 0 },
  total: 0,
  candidateTotal: 0,
  coverage: ledger,
  stages: [],
  diagnoses: [],
  logTail: [],
};
check('the PDF shows extracted vs tested', /Discovery: 3 extracted · 2 tested by an attempt/.test(reportExport.renderHtml(data)));
check('the writeup shows the same split', /\*\*Discovery:\*\* 3 extracted · 2 tested/.test(writeup.renderMarkdown(data)));

console.log('\ndatabase');
const target = store.createTarget({ apexDomain: 'discovery.example', wildcardScope: false, blacklistCidrs: [] });
store.createScan('scan_discovery', target.id);
store.addEvents('scan_discovery', 'jsmine', [{ stream: 'operator', line: legacyLine }]);
const legacyBundle = store.scanDiscovery('scan_discovery');
check('a pre-column run reads its last mining line',
  legacyBundle && legacyBundle.recorded === null && /230 new endpoint/.test(legacyBundle.legacyLine));

store.setScanDiscovery('scan_discovery', { paths: ['https://discovery.example/a'], extracted: 1, pages: 1, bundles: 0, maps: 0, requests: 1, bytes: 40 });
const bundle = store.scanDiscovery('scan_discovery');
check('recorded discovery wins over the log line', bundle.recorded && bundle.recorded.extracted === 1 && bundle.legacyLine === null);
check('the persisted summary survives a fresh read',
  store.getScan('scan_discovery').discovery_json.includes('"extracted":1'));

console.log(`\n  ${passed} passed, ${failures.length} failed`);
try { store.close(); } catch (_) { /* already closed */ }
fs.rmSync(TMP, { recursive: true, force: true });
process.exit(failures.length ? 1 : 0);