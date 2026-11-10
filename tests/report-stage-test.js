'use strict';

/**
 * Report stage summary test.
 *
 * The bug: buildScanReport() called store.getEvents(scanId, 8000), which is
 * ORDER BY id LIMIT 8000 — the *earliest* rows. On a real crawl katana alone
 * produced 20,001 lines, so the report timeline stopped at katana and the
 * operator saw no script or nuclei row even though both stages ran. The scan
 * looked like a five-stage run that ended at the crawler.
 *
 * This locks the SQL-side aggregate: a 8,500-line katana stage must not hide
 * the script/nuclei rows that came after it.
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = path.join(os.tmpdir(), `nexus-report-stage-${process.pid}.db`);
process.env.NEXUS_DB_PATH = TMP;

const store = require('../database/db');

try {
  const target = store.createTarget({ apexDomain: 'report-stage.invalid' });
  const scan = store.createScan('scan_report_stage_limit', target.id);

  const flood = Array.from({ length: 8500 }, (_, i) => ({ stream: 'stdout', line: `https://report-stage.invalid/p/${i}` }));
  store.addEvents(scan.id, 'katana', flood);
  store.addEvents(scan.id, 'script', [{ stream: 'operator', line: '[script] active probe done · 0 finding(s)' }]);
  store.addEvents(scan.id, 'nuclei', [
    { stream: 'stdout', line: '{"template-id":"exposed-panel","matched-at":"https://report-stage.invalid/admin"}' },
    { stream: 'operator', line: '[nexus] diagnosis · clean run · 0 matches · 17 endpoint(s)' },
  ]);

  const stages = store.stageSummary(scan.id);
  const names = stages.map((s) => s.stage);
  assert.equal(stages.length, 3, `expected 3 stages, got ${names.join(',')}`);
  assert.deepEqual(names, ['katana', 'script', 'nuclei'], `stage order: ${names.join(',')}`);
  assert.equal(stages[0].lines, 8500, `katana lines: ${stages[0].lines}`);
  assert.equal(stages[2].lines, 2, `nuclei lines: ${stages[2].lines}`);

  const tail = store.tailEvents(scan.id, 5);
  assert.ok(tail.some((e) => e.stage === 'nuclei'), 'tail must reach the last stage');
  assert.ok(tail[tail.length - 1].line.includes('diagnosis'), 'tail is chronological and ends on the diagnosis');

  const diagnoses = store.diagnosesForScan(scan.id);
  assert.equal(diagnoses.length, 1, `diagnoses: ${diagnoses.length}`);
  assert.ok(diagnoses[0].line.includes('clean run'), diagnoses[0]?.line);

  console.log('NEXUS report stage summary test');
  console.log(`  PASS  stage aggregate survives 8,500 earlier lines  (${names.join(' -> ')})`);
  console.log('  PASS  tail reads the end of the run, not the start');
  console.log('  PASS  diagnosis query scans the whole run');
  console.log('\n  3 passed, 0 failed');
} catch (err) {
  console.error('NEXUS report stage summary test');
  console.error(`  FAIL  ${err.message}`);
  process.exitCode = 1;
} finally {
  store.close();
  for (const suffix of ['', '-wal', '-shm']) {
    try { fs.rmSync(TMP + suffix, { force: true }); } catch (_) {}
  }
}