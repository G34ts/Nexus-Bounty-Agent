'use strict';

/**
 * Scan resume.
 *
 * The rule under test: an artifact is reusable only when the stage that writes
 * it is recorded as COMPLETED. A file whose stage was killed is truncated, and a
 * truncated host list is worse than no list - the scan looks complete and
 * silently omits every host after the cut.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const resume = require('../lib/resume');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-resume-'));
const SCAN = 'scan_test1';

function write(scanId, name, body) {
  fs.writeFileSync(path.join(TMP, `${scanId}.${name}`), body, 'utf8');
}
function events(...pairs) {
  return pairs.map(([stage, status]) => ({ stage, status }));
}

try {
  console.log('\nreusability gate');

  const goodFile = path.join(TMP, 'x.txt');
  fs.writeFileSync(goodFile, 'a\nb\n');
  check('a completed stage with a non-empty artifact is reusable', resume.isReusable('completed', goodFile));
  check('a killed stage is NOT reusable', !resume.isReusable('killed', goodFile));
  check('a failed stage is NOT reusable', !resume.isReusable('failed', goodFile));
  check('a running stage is NOT reusable', !resume.isReusable('running', goodFile));
  check('an absent stage is NOT reusable', !resume.isReusable('absent', goodFile));

  const emptyFile = path.join(TMP, 'empty.txt');
  fs.writeFileSync(emptyFile, '');
  check('an empty artifact is NOT reusable', !resume.isReusable('completed', emptyFile));

  const missingFile = path.join(TMP, 'nope.txt');
  check('a missing artifact is NOT reusable', !resume.isReusable('completed', missingFile));
  check('a stage with no artifact at all is reusable when completed',
    resume.isReusable('completed', null));

  console.log('\nplanning');

  write(SCAN, 'subs.txt', 'a.example\nb.example\n');
  write(SCAN, 'hosts.txt', 'a.example\n');
  write(SCAN, 'live.txt', 'https://a.example\n');

  const partial = resume.plan({
    scanId: SCAN,
    logDir: TMP,
    events: events(
      ['subfinder', 'completed'],
      ['dnsx', 'completed'],
      ['httpx', 'completed'],
      ['katana', 'killed'],
    ),
  });
  check('it resumes at the first unusable stage', partial.startAt === 'katana', partial.startAt);
  check('the completed stages are skipped', partial.skip.length === 3, partial.skip.join(','));
  check('the artifacts are listed for reuse',
    Object.keys(partial.artifacts).length === 3, Object.keys(partial.artifacts).join(','));
  check('the plan is not complete', partial.complete === false);
  check('the reason names the restart point', /katana/.test(partial.reason || ''), partial.reason);

  console.log('\ntruncated artifact is not reused');

  write('scan_cut', 'subs.txt', 'a.example\n');
  /* dnsx was killed, so its file (if any) cannot be trusted */
  write('scan_cut', 'hosts.txt', 'a.example\n');
  const cut = resume.plan({
    scanId: 'scan_cut',
    logDir: TMP,
    events: events(['subfinder', 'completed'], ['dnsx', 'killed']),
  });
  check('a killed stage forces the resume there', cut.startAt === 'dnsx', cut.startAt);
  check('the killed stage is not skipped', !cut.skip.includes('dnsx'));
  check('and everything after it is not skipped either',
    !cut.skip.includes('httpx') && !cut.skip.includes('katana'), cut.skip.join(','));

  console.log('\nnothing completed');

  const fresh = resume.plan({ scanId: 'scan_new', logDir: TMP, events: [] });
  check('a scan with no events starts at the first stage', fresh.startAt === 'subfinder', fresh.startAt);
  check('nothing is skipped', fresh.skip.length === 0);
  check('the reason says full scan', /full scan/i.test(fresh.reason || ''));

  console.log('\nforced restart');

  const forced = resume.plan({
    scanId: SCAN,
    logDir: TMP,
    events: events(['subfinder', 'completed'], ['dnsx', 'completed']),
    from: 'dnsx',
  });
  check('a forced restart point is honoured', forced.startAt === 'dnsx', forced.startAt);
  check('stages before it are still skipped', forced.skip.includes('subfinder'));
  check('the stage named is not skipped', !forced.skip.includes('dnsx'));

  const forcedFirst = resume.plan({
    scanId: SCAN, logDir: TMP, events: events(['subfinder', 'completed']), from: 'subfinder',
  });
  check('forcing the first stage skips nothing', forcedFirst.skip.length === 0, forcedFirst.skip.join(','));

  console.log('\ncomplete');

  /* katana's artifact has to exist too: a completed stage whose file is missing
     is not reusable, which is the whole gate. Writing it here keeps the
     assertion about "all stages completed" rather than about this omission. */
  write(SCAN, 'endpoints.txt', 'https://a.example/login\n');

  const all = resume.plan({
    scanId: SCAN,
    logDir: TMP,
    events: events(
      ['subfinder', 'completed'], ['dnsx', 'completed'],
      ['httpx', 'completed'], ['katana', 'completed'],
    ),
  });
  check('everything completed means the scan is complete', all.complete === true);
  check('all four artifact stages are skipped', all.skip.length === 4, all.skip.join(','));

  console.log('\nstatus gate');

  check('a failed scan is resumable', resume.resumable({ status: 'failed' }));
  check('a killed scan is resumable', resume.resumable({ status: 'killed' }));
  check('a completed scan is not resumable', !resume.resumable({ status: 'completed' }));
  check('a running scan is not resumable', !resume.resumable({ status: 'running' }));
  check('a queued scan is not resumable', !resume.resumable({ status: 'queued' }));
  check('null is not resumable', !resume.resumable(null));

  console.log('\nevidence reading');

  check('an artifact reads as a list', resume.readEvidence(path.join(TMP, `${SCAN}.subs.txt`)).length === 2);
  check('a missing file yields an empty list', resume.readEvidence(path.join(TMP, 'gone.txt')).length === 0);

  /* last-status-wins: a stage that ran, was killed, then retried and completed */
  const retried = resume.plan({
    scanId: SCAN,
    logDir: TMP,
    events: [
      { stage: 'subfinder', status: 'running' },
      { stage: 'subfinder', status: 'killed' },
      { stage: 'subfinder', status: 'completed' },
    ],
  });
  check('the latest status per stage wins', retried.skip.includes('subfinder'), retried.skip.join(','));

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exitCode = 1;
} finally {
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
}