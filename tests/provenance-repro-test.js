'use strict';

/**
 * Proof provenance + reproduction export regression.
 *
 * Pins:
 *   - a template's proof identity is `<id>:proof<N>`; an experiment recorded under
 *     a superseded identity is stale, a current one is not, and family/nuclei
 *     detectors are never flagged;
 *   - the stale queue surfaces only superseded-proof findings (read-only);
 *   - repro export reconstructs the request from stored evidence and is honest
 *     about what was NOT retained (no invented bodies/headers).
 *
 * Run: node tests/provenance-repro-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-prov-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'prov.db');
process.env.NEXUS_LOG_DIR = path.join(TMP, 'logs');
const PORT = 4520 + Math.floor(Math.random() * 120);
process.env.PORT = String(PORT);
process.env.NEXUS_PORT = String(PORT);
process.env.BIND = '127.0.0.1';
fs.mkdirSync(process.env.NEXUS_LOG_DIR, { recursive: true });

const { server } = require('../server');
const store = require('../database/db');
const registry = require('../lib/scripts/registry');
const provenance = require('../lib/proof-provenance');
const repro = require('../lib/repro');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}
function request(port, method, pathname) {
  return new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port, path: pathname, method, timeout: 15000 }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => {
        let parsed = null; try { parsed = JSON.parse(data); } catch (_) { parsed = { raw: data }; }
        resolve({ status: res.statusCode, body: parsed, text: data, type: res.headers['content-type'] || '' });
      });
    });
    req.on('error', (e) => resolve({ status: 0, body: { error: e.message }, text: '', type: '' }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: { error: 'timeout' }, text: '', type: '' }); });
    req.end();
  });
}

(async () => {
  /* ---- pure provenance ---- */
  const cmd = registry.get('cmd-injection');
  check('cmd-injection proof logic is revision 2', cmd && cmd.proofVersion === 2, `proofVersion=${cmd && cmd.proofVersion}`);
  check('proof identity is id:proofN', provenance.proofIdentity(cmd) === 'cmd-injection:proof2', provenance.proofIdentity(cmd));
  check('legacy app-version experiment is stale', provenance.isStale({ detector: 'cmd-injection', detector_version: 'nexus/0.7.3' }) === true);
  check('script: prefix normalizes', provenance.isStale({ detector: 'script:cmd-injection', detector_version: 'nexus/0.7.3' }) === true);
  check('current identity is not stale', provenance.isStale({ detector: 'cmd-injection', detector_version: 'cmd-injection:proof2' }) === false);
  const unchanged = registry.get('cors-misconfig');
  check('a never-changed template is not flagged', unchanged && unchanged.proofVersion === 1
    && provenance.isStale({ detector: 'cors-misconfig', detector_version: 'nexus/0.7.3' }) === false);
  check('family detectors are not template-tracked', provenance.isStale({ detector: 'family:jndi', detector_version: 'nexus/0.7.3' }) === false);
  check('nuclei detectors are not template-tracked', provenance.isStale({ detector: 'nuclei:CVE-2022-40624', detector_version: 'x' }) === false);

  /* ---- pure repro ---- */
  const getFinding = { id: 1, title: 'Cmd injection in "host"', severity: 'Critical', endpoint: "https://x.test/?host=127.0.0.1%20$(echo%20hi)", template_id: 'script:cmd-injection' };
  const r1 = repro.buildRepro(getFinding, null);
  check('GET repro builds a curl of the stored endpoint', r1.curls.length === 1 && r1.curls[0].startsWith('curl -i ') && r1.curls[0].includes('x.test'));
  check('no-experiment repro declares the retention limit', r1.limitations.some((l) => /not stored|Re-run/.test(l)));
  const postExp = { method: 'POST', detector: 'script:cmd-injection', evidence_json: JSON.stringify({ responses: [{ status: 200, url: 'https://x.test/api' }] }), baseline_ref: 'baseline:x', test_ref: 'finding:1', control_ref: 'control:x' };
  const r2 = repro.buildRepro({ ...getFinding, endpoint: 'https://x.test/api' }, postExp);
  check('non-GET repro flags the missing body', r2.limitations.some((l) => /body and headers/.test(l)));
  check('retained proof-lab responses are surfaced', r2.observed.length === 1 && r2.observed[0].status === 200);
  check('control ref is carried into the repro', r2.evidence.control === 'control:x');
  const md = repro.toMarkdown(r1);
  check('markdown carries a bash block and steps', md.includes('```bash') && md.includes('## Steps'));
  check('shellQuote escapes embedded single quotes', repro.shellQuote("a'b") === "'a'\\''b'");

  /* ---- store + API on a throwaway DB ---- */
  const target = store.createTarget({ apexDomain: 'prov.invalid' });
  const scan = store.createScan('scan_prov_test', target.id, { fixture: true });
  const staleFinding = store.addFinding({ targetId: target.id, scanId: scan.id, severity: 'Critical', title: 'Stale proof lead', endpoint: 'https://prov.invalid/?host=1', templateId: 'script:cmd-injection' });
  const freshFinding = store.addFinding({ targetId: target.id, scanId: scan.id, severity: 'Critical', title: 'Fresh proof lead', endpoint: 'https://prov.invalid/?host=2', templateId: 'script:cmd-injection' });
  store.addExperiment({ scanId: scan.id, targetId: target.id, findingId: staleFinding.id, stage: 'library', detector: 'cmd-injection', detectorVersion: 'nexus/0.7.3', outcome: 'proven', baselineRef: 'baseline:https://prov.invalid' });
  store.addExperiment({ scanId: scan.id, targetId: target.id, findingId: freshFinding.id, stage: 'proof-lab', detector: 'script:cmd-injection', detectorVersion: 'cmd-injection:proof2', outcome: 'proven', baselineRef: 'baseline:https://prov.invalid', controlRef: 'control:computation' });

  const rows = store.findingExperimentRows();
  check('store join returns latest experiment per finding', rows.length === 2, `${rows.length} rows`);

  const stale = await request(PORT, 'GET', '/api/proof/stale');
  check('stale queue endpoint responds', stale.status === 200 && stale.body.ok === true, `HTTP ${stale.status}`);
  check('stale queue flags the legacy-proof finding only', stale.body.count === 1
    && stale.body.rows[0].findingId === staleFinding.id
    && stale.body.rows[0].current_version === 'cmd-injection:proof2',
    `count=${stale.body.count}`);
  /* The queue must be actionable, not a list of ids: an operator has to know
     whether a re-run alone is enough (control already earned) or not. */
  check('stale rows report whether a control exists',
    typeof stale.body.rows[0].has_control === 'boolean', `has_control=${stale.body.rows[0].has_control}`);
  check('a stale row with no control says so in its reason',
    stale.body.rows[0].has_control === false && /no control/.test(stale.body.rows[0].reason),
    stale.body.rows[0].reason);

  const rep = await request(PORT, 'GET', `/api/findings/${staleFinding.id}/repro`);
  check('repro endpoint responds with a curl', rep.status === 200 && rep.body.ok === true && rep.body.curls.length >= 1, `HTTP ${rep.status}`);
  check('repro carries markdown', typeof rep.body.markdown === 'string' && rep.body.markdown.includes('curl'));
  const repMd = await request(PORT, 'GET', `/api/findings/${staleFinding.id}/repro?format=md`);
  check('repro markdown format is text/markdown', repMd.status === 200 && repMd.type.includes('text/markdown') && repMd.text.includes('```bash'));
  const repMissing = await request(PORT, 'GET', '/api/findings/999999/repro');
  check('repro 404s an unknown finding', repMissing.status === 404);

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  try { server.close(); } catch (_) { /* ignore */ }
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err.stack || err.message);
  try { server.close(); } catch (_) { /* ignore */ }
  process.exit(1);
});