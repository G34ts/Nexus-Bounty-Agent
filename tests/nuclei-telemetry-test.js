'use strict';

/**
 * Nuclei telemetry: requests, matches, errors and estimated completion belong
 * next to a zero-match summary.
 *
 * New runs persist the closing stats on the scan row. Runs recorded before that
 * column existed fall back to their final `nuclei finished · ...` event, and the
 * reader labels the source. Unparseable or absent input is `null`, never zeros.
 *
 * Run: node tests/nuclei-telemetry-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-telemetry-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'test.db');

const store = require('../database/db');
const coverage = require('../lib/coverage');
const toolTelemetry = require('../lib/tool-telemetry');
const reportExport = require('../lib/report-export');
const writeup = require('../lib/writeup-export');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const LINE = '[nexus] nuclei finished · 7,630 request(s) · 0 matched · 4,970 error(s) · 3% of its request estimate';

console.log('\nparser');
const parsed = toolTelemetry.parseSummaryLine(LINE);
check('comma-separated counters parse', parsed && parsed.requests === 7630 && parsed.matches === 0
  && parsed.errors === 4970 && parsed.percent === 3, JSON.stringify(parsed));
check('an unrelated line yields null', toolTelemetry.parseSummaryLine('[nexus] nuclei · 55% · 100 request(s)') === null);
check('an empty line yields null', toolTelemetry.parseSummaryLine('') === null);

const legacy = toolTelemetry.describe({ legacyLine: LINE });
check('legacy source is labelled', legacy && legacy.source === 'legacy-log', JSON.stringify(legacy));
check('legacy carries all four values', legacy.requests === 7630 && legacy.errors === 4970
  && legacy.matches === 0 && legacy.percent === 3);
check('legacy exit code is unknown, not zero', legacy.exitCode === null);
check('the percent is explained as the tool estimate', /not application coverage/.test(legacy.note || ''), legacy.note);

const recorded = toolTelemetry.describe({
  recorded: { requests: 100, matches: 0, errors: 0, percent: 100, exitCode: 0, interrupted: false, recordedAt: '2026-11-23T00:00:00Z' },
});
check('recorded source is labelled', recorded && recorded.source === 'recorded');
check('recorded exit code survives', recorded.exitCode === 0);
check('a complete run has no interruption note', !/stopped before/.test(recorded.note || ''), recorded.note);

const interrupted = toolTelemetry.describe({
  recorded: { requests: 10, matches: 0, errors: 2, percent: 4, exitCode: null, interrupted: true },
});
check('an interrupted run keeps its numbers and says so',
  interrupted.interrupted === true && /stopped before it finished/.test(interrupted.note || ''), interrupted.note);

const missing = toolTelemetry.describe({ recorded: { requests: null, matches: null, errors: null, percent: null, exitCode: 1 } });
check('missing statistics stay unknown', missing.requests === null && /statistics unavailable/.test(missing.note || ''), missing.note);
check('nothing at all yields null', toolTelemetry.describe(null) === null);

console.log('\ncoverage ledger');
const ledger = coverage.build({
  scan: { id: 'scan_fixture', status: 'completed' },
  findings: [],
  experiments: [],
  telemetry: { legacyLine: LINE },
});
check('tooling is its own field, not a funnel step', ledger.tooling && ledger.tooling.nuclei
  && !ledger.funnel.some((step) => /nuclei/i.test(step.label)));
check('coverage carries the four values', ledger.tooling.nuclei.requests === 7630
  && ledger.tooling.nuclei.matches === 0 && ledger.tooling.nuclei.errors === 4970
  && ledger.tooling.nuclei.percent === 3, JSON.stringify(ledger.tooling.nuclei));
check('no telemetry means no block', coverage.build({ findings: [], experiments: [] }).tooling === null);

console.log('\ndatabase');
const target = store.createTarget({ apexDomain: 'telemetry.example', wildcardScope: false, blacklistCidrs: [] });
store.createScan('scan_telemetry', target.id);
store.addEvents('scan_telemetry', 'nuclei', [{ stream: 'operator', line: LINE }]);

const legacyBundle = store.scanTelemetry('scan_telemetry');
check('a pre-column run reads its final summary event',
  legacyBundle && legacyBundle.recorded === null && legacyBundle.legacyLine === LINE,
  JSON.stringify(legacyBundle));
check('the ledger resolves the legacy line to numbers',
  coverage.build({ findings: [], experiments: [], telemetry: legacyBundle }).tooling.nuclei.errors === 4970);

store.setScanTelemetry('scan_telemetry', {
  requests: 120, matches: 1, errors: 3, percent: 90, exitCode: 0, interrupted: false, recordedAt: '2026-11-23T00:00:00Z',
});
const recordedBundle = store.scanTelemetry('scan_telemetry');
check('recorded telemetry wins over the log line', recordedBundle.recorded
  && recordedBundle.recorded.requests === 120 && recordedBundle.legacyLine === null);
check('the persisted counters survive a fresh read',
  store.getScan('scan_telemetry').nuclei_json.includes('"requests":120'));

console.log('\nexports');
const data = {
  version: 'test',
  scan: { id: 'scan_fixture', status: 'completed' },
  target: { apex_domain: 'target.example' },
  findings: [],
  counts: { Critical: 0, High: 0, Med: 0, Low: 0 },
  total: 0,
  candidateTotal: 0,
  coverage: ledger,
  stages: [],
  diagnoses: [],
  logTail: [],
};
const html = reportExport.renderHtml(data);
check('the PDF carries a tool telemetry block', html.includes('Tool telemetry · Nuclei'));
check('the PDF shows requests, errors and the estimate share',
  html.includes('7630') && html.includes('4970') && html.includes('3%'));
check('the PDF says where the legacy numbers came from',
  html.includes('final summary event of a run recorded before telemetry was stored'));
const markdown = writeup.renderMarkdown(data);
check('the writeup carries the same four values',
  markdown.includes('7630 request(s) · 0 matched · 4970 error(s) · 3% of its own request estimate'), '');
check('the writeup labels the legacy source', markdown.includes('recorded before telemetry was stored'));

console.log(`\n  ${passed} passed, ${failures.length} failed`);
try { store.close(); } catch (_) { /* already closed */ }
fs.rmSync(TMP, { recursive: true, force: true });
process.exit(failures.length ? 1 : 0);