'use strict';

/**
 * Withheld-candidates appendix.
 *
 * The report is empty until triage. An empty report on its own reads as "the
 * target is clean", so there must be a way to hand over what was withheld —
 * WITHOUT putting unverified rows into the findings report.
 *
 * Both halves are asserted: the appendix lists the withheld rows with a reason,
 * and the writeup still excludes them.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-cand-'));
const PORT = 4500 + Math.floor(Math.random() * 200);
const env = {
  ...process.env,
  PORT: String(PORT),
  NEXUS_PORT: String(PORT),
  BIND: '127.0.0.1',
  NEXUS_DB_PATH: path.join(TMP, 'cand.db'),
  NEXUS_LOG_DIR: path.join(TMP, 'logs'),
  NEXUS_ALLOW_MOCK_TOOLS: '1',
  NEXUS_TICK_MS: '400',
};

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const server = spawn(process.execPath, [path.join(ROOT, 'server.js')], { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
let bootLog = '';
server.stdout.on('data', (d) => (bootLog += d));
server.stderr.on('data', (d) => (bootLog += d));
const base = `http://127.0.0.1:${PORT}`;

async function raw(p) {
  const res = await fetch(base + p);
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch (_) { json = null; }
  return { status: res.status, text, json, headers: res.headers };
}

(async () => {
  let db = null;
  try {
    let up = false;
    for (let i = 0; i < 100; i += 1) {
      try { const r = await raw('/api/health'); if (r.status === 200) { up = true; break; } } catch (_) { /* booting */ }
      await new Promise((r) => setTimeout(r, 150));
    }
    check('server boots with the candidates route', up, up ? '' : bootLog.slice(-250));
    if (!up) throw new Error('server did not boot');

    const Database = require('better-sqlite3');
    db = new Database(env.NEXUS_DB_PATH);
    process.on('exit', () => { try { db.close(); } catch (_) {} });

    const target = db.prepare("INSERT INTO targets (apex_domain, wildcard_scope) VALUES ('cand.nexus.test', 0) RETURNING id").get().id;
    db.prepare("INSERT INTO scans (id, target_id, status, stage, started_at, finished_at, options_json) VALUES ('scan_cand', ?, 'completed', 'done', '2026-01-02 10:00:00', '2026-01-02 10:05:00', '{}')").run(target);

    const add = (title, assessment, disposition, reason) => db.prepare(
      `INSERT INTO findings (target_id, scan_id, severity, title, endpoint, raw_proof, technical_assessment, reporting_disposition, review_reason)
       VALUES (?, 'scan_cand', 'High', ?, 'https://cand.nexus.test/x', 'proof', ?, ?, ?)`
    ).run(target, title, assessment, disposition, reason);

    add('CANDIDATE-ROW unreviewed', null, null, null);
    add('INCONCLUSIVE-ROW', 'inconclusive', null, null);
    add('REFUTED-ROW', 'refuted', null, 'reflection-not-execution');
    add('CONFIRMED-BUT-EXCLUDED', 'confirmed', 'informational', null);
    add('REPORTABLE-ROW', 'confirmed', 'eligible', null);

    const md = await raw('/api/scans/scan_cand/candidates.md');
    check('candidates appendix answers as markdown',
      md.status === 200 && /text\/markdown/.test(md.headers.get('content-type') || ''),
      `HTTP ${md.status} ${md.headers.get('content-type')}`);
    check('the appendix is downloadable',
      /attachment/.test(md.headers.get('content-disposition') || '') && /candidates\.md/.test(md.headers.get('content-disposition') || ''),
      md.headers.get('content-disposition'));

    check('it states plainly that it is not a findings report', /not a findings report/i.test(md.text));
    check('it counts reportable and withheld separately',
      /\*\*Reportable findings:\*\* 1/.test(md.text) && /\*\*Withheld:\*\* 4/.test(md.text),
      (md.text.match(/\*\*Reportable findings:\*\*.*/) || [''])[0]);

    for (const [title, label] of [
      ['CANDIDATE-ROW', 'unreviewed'],
      ['INCONCLUSIVE-ROW', 'inconclusive'],
      ['REFUTED-ROW', 'refuted'],
      ['CONFIRMED-BUT-EXCLUDED', 'not reportable'],
    ]) {
      const line = md.text.split('\n').find((l) => l.includes(title));
      check(`appendix lists ${title} with its reason`, Boolean(line) && line.includes(label), (line || 'missing').slice(0, 110));
    }
    check('the refutation reason is carried through', /reflection-not-execution/.test(md.text));
    check('the reportable row is NOT in the appendix', !md.text.includes('REPORTABLE-ROW'));

    /* The other half: the writeup must still exclude every withheld row. */
    const writeup = await raw('/api/scans/scan_cand/writeup.md');
    if (writeup.status === 200) {
      check('the writeup excludes unreviewed candidates', !writeup.text.includes('CANDIDATE-ROW'));
      check('the writeup excludes refuted rows', !writeup.text.includes('REFUTED-ROW'));
      check('the writeup excludes confirmed-but-excluded rows', !writeup.text.includes('CONFIRMED-BUT-EXCLUDED'));
    } else {
      /* A program profile may be required; the report payload is the same model. */
      const report = await raw('/api/scans/scan_cand/report');
      const titles = (report.json?.findings || []).map((f) => f.title).join(' | ');
      check('the report payload carries only the reportable finding',
        report.status === 200 && !titles.includes('CANDIDATE-ROW') && !titles.includes('REFUTED-ROW'),
        titles || `HTTP ${report.status}`);
    }

    const missing = await raw('/api/scans/scan_nope/candidates.md');
    check('an unknown scan is a JSON 404', missing.status === 404 && missing.json?.error === 'SCAN_NOT_FOUND', `HTTP ${missing.status}`);

    const audit = await raw('/api/audit?limit=60');
    check('the appendix export is audited',
      (audit.json?.entries || []).some((e) => e.event === 'report.export' && /candidates\.md/.test(String(e.detail || ''))));
  } catch (err) {
    failures.push(`harness: ${err.message}`);
    console.log(`  FAIL  harness: ${err.message}`);
  } finally {
    server.kill('SIGTERM');
    await new Promise((r) => setTimeout(r, 400));
    try { server.kill('SIGKILL'); } catch (_) {}
    try { if (db) { db.close(); db = null; } } catch (_) {}
    fs.rmSync(TMP, { recursive: true, force: true });
    console.log(`\n  ${passed} passed, ${failures.length} failed`);
    if (failures.length) process.exit(1);
  }
})();