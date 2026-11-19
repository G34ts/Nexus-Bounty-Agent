'use strict';

/**
 * control_ref backfill.
 *
 * The dangerous failure mode is not "fails to recover" — it is "invents a
 * reference". A fabricated control_ref turns an unverified claim into a
 * training label and teaches the ranking a lie. These assertions pin both
 * directions on a throwaway DB.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-ctrlback-'));
const DB = path.join(TMP, 'cb.db');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

process.env.NEXUS_DB_PATH = DB;
const store = require(path.join(ROOT, 'database/db'));
const db = store.raw;

const target = db.prepare("INSERT INTO targets (apex_domain, wildcard_scope) VALUES ('cb.nexus.test', 0) RETURNING id").get().id;
db.prepare("INSERT INTO scans (id, target_id, status, stage, options_json) VALUES ('scan_cb', ?, 'completed', 'done', '{}')").run(target);

const addFinding = (title, template, endpoint, proof) => db.prepare(
  'INSERT INTO findings (target_id, scan_id, severity, title, endpoint, template_id, raw_proof) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id'
).get(target, 'scan_cb', 'High', title, endpoint, template, proof ? JSON.stringify(proof) : null).id;

const addExp = (detector, findingId, evidence, endpoint = 'https://cb.nexus.test/x') => db.prepare(
  "INSERT INTO experiments (scan_id, target_id, finding_id, stage, detector, endpoint, outcome, evidence_json) VALUES ('scan_cb', ?, ?, 'library', ?, ?, 'proven', ?) RETURNING id"
).get(target, findingId, detector, endpoint, evidence ? JSON.stringify(evidence) : null).id;

/* 1. control in the experiment's own evidence → recoverable */
const f1 = addFinding('F1', 'script:ssti', 'https://cb.nexus.test/x', null);
const e1 = addExp('ssti', f1, { control: 'product absent from baseline' });

/* 2. control only in the linked finding's evidence → recoverable */
const f2 = addFinding('F2', 'script:clickjacking', 'https://cb.nexus.test/x', { evidence: { control: { repeated: true, meaning: 'absence reproduces' } } });
const e2 = addExp('clickjacking', f2, { status: 200 });

/* 3. computed value in the finding → recoverable */
const f3 = addFinding('F3', 'script:cmd-injection', 'https://cb.nexus.test/x', { evidence: { computation: { expression: '4813*7291', result: '35091583' } } });
const e3 = addExp('cmd-injection', f3, { status: 200 });

/* 4. race sequential control → recoverable */
const f4 = addFinding('F4', 'script:race-condition', 'https://cb.nexus.test/x', null);
const e4 = addExp('race-condition', f4, { sequential: { first: 200, second: 409, exactlyOne: true } });

/* 5. NO control anywhere → must NOT be backfilled */
const f5 = addFinding('F5', 'script:secret-in-js', 'https://cb.nexus.test/x', { evidence: { status: 200, sample: 'abc' } });
const e5 = addExp('secret-in-js', f5, { status: 200, findings: 1 });

/* 6. no finding at all → must NOT be backfilled */
const e6 = addExp('api-key-leak', null, { status: 200 });

/* 7. finding_id null but joinable by scan+detector+endpoint → recoverable */
const f7 = addFinding('F7', 'script:ssrf-internal', 'https://cb.nexus.test/join', { evidence: { control: 'dead host did not produce the marker' } });
const e7 = addExp('ssrf-internal', null, { status: 200 }, 'https://cb.nexus.test/join');

/* 8. an empty control object is not a control */
const f8 = addFinding('F8', 'script:cors-misconfig', 'https://cb.nexus.test/x', { evidence: { control: {} } });
const e8 = addExp('cors-misconfig', f8, { status: 200 });

const refOf = (id) => db.prepare('SELECT control_ref FROM experiments WHERE id=?').get(id).control_ref;

/* ---- dry run must change nothing ---- */
const dry = execFileSync(process.execPath, [path.join(ROOT, 'scripts/backfill-control-refs.js')], {
  cwd: ROOT, env: { ...process.env, NEXUS_DB_PATH: DB }, encoding: 'utf8',
});
check('dry run reports it is a dry run', /DRY RUN/.test(dry));
check('dry run finds the recoverable rows', /recoverable from stored evidence\s*:\s*5/.test(dry), (dry.match(/recoverable.*\d+/) || [''])[0]);
check('dry run writes nothing', [e1, e2, e3, e4, e5, e6, e7, e8].every((id) => !refOf(id)));

/* ---- write applies only the recoverable ones ---- */
const wet = execFileSync(process.execPath, [path.join(ROOT, 'scripts/backfill-control-refs.js'), '--write'], {
  cwd: ROOT, env: { ...process.env, NEXUS_DB_PATH: DB }, encoding: 'utf8',
});
check('write mode reports applied', /Applied 5 reference/.test(wet), (wet.match(/Applied.*/) || [''])[0]);

check('experiment-evidence control is attached', Boolean(refOf(e1)), refOf(e1));
check('finding-evidence control is attached', Boolean(refOf(e2)), refOf(e2));
check('a computed value counts as a control', refOf(e3) === 'control:computed-value', refOf(e3));
check('a race sequential control is recognised', refOf(e4) === 'control:one-use-value', refOf(e4));
check('a null finding_id is joined by scan+detector+endpoint', Boolean(refOf(e7)), refOf(e7));

check('NO control in evidence is left untouched', !refOf(e5), refOf(e5));
check('an attempt with no finding is left untouched', !refOf(e6), refOf(e6));
check('an empty control object is not a control', !refOf(e8), refOf(e8));

const audit = db.prepare("SELECT detail FROM audit_log WHERE event='experiments.control_backfill' ORDER BY id DESC LIMIT 1").get();
check('the backfill is audited with its sources', Boolean(audit) && /applied/.test(audit.detail), String(audit?.detail).slice(0, 120));

/* ---- idempotent: a second run has nothing left to do ---- */
const again = execFileSync(process.execPath, [path.join(ROOT, 'scripts/backfill-control-refs.js'), '--write'], {
  cwd: ROOT, env: { ...process.env, NEXUS_DB_PATH: DB }, encoding: 'utf8',
});
check('a second write is a no-op', /Applied 0 reference/.test(again), (again.match(/Applied.*/) || [''])[0]);

try { db.close(); } catch (_) {}
fs.rmSync(TMP, { recursive: true, force: true });
console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);