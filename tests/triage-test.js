'use strict';

/**
 * NEXUS-BOUNTY :: triage gate test
 * ---------------------------------------------------------------------------
 * The gate exists because the scan path stored every finding, so the 24
 * false-positive classes in the writeups KB never influenced what reached the
 * table. Each assertion here is a way that failure could come back:
 *
 *   - a heuristic guess must not keep a Critical rating;
 *   - a hardening-only class must be closed, not reported as a bug;
 *   - a class that needs a chain must stand when the chain is proven;
 *   - nothing may be silently discarded - closed rows are still returned;
 *   - confidence must survive the round-trip into SQLite.
 *
 * Run: node tests/triage-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-triage-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'triage.db');

const triage = require('../lib/triage');
const store = require('../database/db');

let passed = 0;
let failed = 0;
function assert(name, cond, detail = '') {
  if (cond) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failed += 1; console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

console.log('triage gate');

/* ------------------------------------------------------------- verdicts */

const heuristic = triage.triage({
  severity: 'Critical', confidence: 'heuristic', endpoint: 'https://t/a', evidence: {},
});
assert('a heuristic with no control is capped at Low', heuristic.severity === 'Low', heuristic.severity);
assert('a heuristic with no control is labelled unproven', heuristic.triage === 'unproven', heuristic.triage);
assert('a heuristic is kept, not dropped', heuristic.verdict === 'keep');

const capped = triage.triage({
  severity: 'High', confidence: 'heuristic', endpoint: 'https://t/a', evidence: {},
});
assert('capping never promotes (High -> Low, not High)', capped.severity === 'Low', capped.severity);

const confirmed = triage.triage({
  severity: 'High', confidence: 'confirmed', endpoint: 'https://t/a',
  evidence: { controlDiffers: true },
});
assert('a confirmed differential keeps its severity', confirmed.severity === 'High', confirmed.severity);
assert('a confirmed differential is not triaged', confirmed.triage === null);

const headers = triage.triage(
  { severity: 'Low', confidence: 'confirmed', endpoint: 'https://t/a', evidence: {} },
  { templateId: 'security-headers' },
);
assert('missing headers close as informative', headers.verdict === 'close', headers.triage);
assert('the closed class is named', String(headers.triage).includes('missing-headers'), headers.triage);

const tls = triage.triage(
  { severity: 'Low', confidence: 'confirmed', endpoint: 'https://t/a', evidence: {} },
  { templateId: 'tls-certificate-audit' },
);
assert('a TLS config finding closes', tls.verdict === 'close', tls.triage);

const redirectAlone = triage.triage(
  { severity: 'Low', confidence: 'confirmed', endpoint: 'https://t/a', evidence: {} },
  { templateId: 'open-redirect' },
);
assert('open redirect alone closes', redirectAlone.verdict === 'close', redirectAlone.triage);

const redirectChained = triage.triage(
  { severity: 'Low', confidence: 'confirmed', endpoint: 'https://t/a', evidence: { controlDiffers: true } },
  { templateId: 'open-redirect' },
);
assert('open redirect with a chain stands', redirectChained.verdict === 'keep');

const sqli = triage.triage(
  { severity: 'Critical', confidence: 'confirmed', endpoint: 'https://t/a', evidence: { dbError: 'SQL syntax' } },
  { templateId: 'sqli-error' },
);
assert('a proven SQL injection is never closed', sqli.verdict === 'keep' && sqli.severity === 'Critical');

const noEndpoint = triage.triage({ severity: 'Med', confidence: 'confirmed', evidence: {} });
assert('a finding with no endpoint is dropped', noEndpoint.verdict === 'drop');

/* ---------------------------------------------------------------- batch */

const batch = triage.triageAll([
  { severity: 'Low', confidence: 'confirmed', endpoint: 'https://t/a', evidence: {}, title: 'headers' },
  { severity: 'Critical', confidence: 'heuristic', endpoint: 'https://t/b', evidence: {}, title: 'guess' },
  { severity: 'High', confidence: 'confirmed', endpoint: 'https://t/c', evidence: { controlDiffers: true }, title: 'real' },
], { templateId: 'security-headers' });

assert('batch summary counts every input', batch.summary.in === 3, JSON.stringify(batch.summary));
assert('closed rows are returned, not discarded', batch.closed.length >= 1, String(batch.closed.length));
assert('kept + closed + dropped equals the input', batch.kept.length + batch.closed.length + batch.dropped.length === 3);
assert('closed classes are listed for the log', Array.isArray(batch.summary.closedClasses));

/* ------------------------------------------------------- persistence */

const target = store.createTarget({ apexDomain: 'triage.test', wildcardScope: false });
const stored = store.addFinding({
  targetId: target.id,
  severity: sqli.severity,
  title: 'SQL injection',
  endpoint: 'https://triage.test/a?id=1',
  confidence: sqli.confidence,
  triage: sqli.triage,
  templateId: 'script:sqli-error',
});
assert('confidence survives into the row', stored.confidence === 'confirmed', String(stored.confidence));

const storedClosed = store.addFinding({
  targetId: target.id,
  severity: headers.severity,
  title: 'Missing security headers',
  endpoint: 'https://triage.test/',
  confidence: headers.confidence,
  triage: headers.triage,
  templateId: 'script:security-headers',
});
assert('the triage class survives into the row', String(storedClosed.triage).startsWith('closed:'), String(storedClosed.triage));

const noConfidence = store.addFinding({
  targetId: target.id,
  severity: 'Med',
  title: 'manual',
  endpoint: 'https://triage.test/manual',
  templateId: 'script:manual',
});
assert('a caller that supplies no confidence stores null, not a fake', noConfidence.confidence === null, String(noConfidence.confidence));

const rows = store.findingsForTarget(target.id);
assert('listFindings exposes confidence', rows.every((row) => 'confidence' in row));
assert('listFindings exposes triage', rows.every((row) => 'triage' in row));

/* ------------------------------------------------- edge responses (the real FPs) */
/*
 * Every case below is a shape taken from a real two-scan run where 11 findings
 * were produced and roughly 8 were false. The gate must refuse to treat an edge
 * response as evidence about the application, and must NOT over-close: a
 * finding with no status and no blocking evidence keeps its confidence rules.
 */

const cfChallenge = '<!DOCTYPE html><html><head><title>Just a moment...</title></head><body></body></html>';

const challenged = triage.triage({
  severity: 'Critical', confidence: 'confirmed', endpoint: 'https://cf.test/a',
  status: 403, evidence: { status: 403, sample: cfChallenge },
}, { templateId: 'cmd-injection' });
assert('a Cloudflare challenge body closes the finding', challenged.verdict === 'close', challenged.triage);
assert('the triage names the challenge', String(challenged.triage).includes('challenge'), challenged.triage);

const bare403 = triage.triage({
  severity: 'High', confidence: 'confirmed', endpoint: 'https://w.test/a',
  status: 403, evidence: { status: 403 },
}, { templateId: 'ssrf-internal' });
assert('a bare 403 closes the finding', bare403.verdict === 'close', bare403.triage);
assert('a bare 403 is classed as a block', String(bare403.triage).includes('waf-block'), bare403.triage);

const assessed404 = triage.triage({
  severity: 'Low', confidence: 'confirmed', endpoint: 'https://n.test/',
  status: 404, evidence: { status: 404 },
}, { templateId: 'clickjacking' });
assert('a finding measured on a 404 page closes', assessed404.verdict === 'close', assessed404.triage);
assert('the 404 case is named', String(assessed404.triage).includes('not-found'), assessed404.triage);

const real200 = triage.triage({
  severity: 'High', confidence: 'confirmed', endpoint: 'https://ok.test/a',
  status: 200, evidence: { status: 200, controlDiffers: true },
}, { templateId: 'sqli-error' });
assert('a real 200 with a control still stands', real200.verdict === 'keep' && real200.severity === 'High');

const unstated = triage.triage({
  severity: 'High', confidence: 'likely', endpoint: 'https://u.test/a',
  evidence: { baselineMs: 404, payloadMs: 2629, deltaMs: 2225 },
}, { templateId: 'sqli-time' });
assert('a finding with no status is not closed as blocked', unstated.verdict === 'keep', unstated.triage);

const expectOk = triage.triage({
  severity: 'High', confidence: 'confirmed', endpoint: 'https://e.test/.env',
  status: 200, expectStatus: 200, evidence: { status: 200, controlDiffers: true },
}, { templateId: 'exposed-env-file' });
assert('a check that expects a 200 is not closed for seeing one', expectOk.verdict === 'keep');

/* ------------------------------------------------------- classifier units */

const waf = require('../lib/waf-detect');
assert('detects a Cloudflare interstitial', waf.classify({ status: 403, body: cfChallenge }).kind === 'challenge');
const akamai = waf.classify({ status: 403, body: 'Access Denied. Reference #18.abc' });
assert('an Akamai reference block is refused, not reached', akamai.reached === false, `${akamai.kind}:${akamai.id}`);
assert('the edge response kind is one of the known gates', ['challenge', 'waf-block', 'not-found', 'error'].includes(akamai.kind), akamai.kind);
assert('a normal 200 is reached', waf.classify({ status: 200, body: 'hello' }).reached === true);
assert('a 500 counts as reached (payload may have caused it)', waf.classify({ status: 500, body: 'err' }).reached === true);
assert('a transport error is not reached', waf.classify({ error: 'ECONNRESET', status: 0 }).reached === false);

const timing = waf.allReached([
  { status: 404, body: 'not found' },
  { status: 200, body: 'ok' },
]);
assert('allReached flags a mixed run', timing.ok === false && timing.blocked.length === 1, timing.detail);

/* ---- nuclei shares the same gate ----
 * The library and probe stages consult triage; nuclei used to store whatever a
 * template reported. These assertions pin the contract that makes one rule
 * govern every source, including the two directions that matter: a hardening
 * template closes, and an unknown template is capped rather than promoted. */

const nucHardening = triage.triage(
  { severity: 'High', confidence: 'likely', title: 'Missing headers', endpoint: 'https://x/', evidence: { matched: '' } },
  { templateId: 'security-headers' }
);
assert('a nuclei hardening template is closed', nucHardening.verdict === 'close', nucHardening.verdict);
assert('and capped to Low', nucHardening.severity === 'Low', nucHardening.severity);
assert('with a closed: triage tag', /^closed:/.test(nucHardening.triage || ''), nucHardening.triage);

const nucUnknown = triage.triage(
  { severity: 'Critical', confidence: 'likely', title: 'Some CVE', endpoint: 'https://x/', evidence: { matched: 'x' } },
  { templateId: 'CVE-2021-1234' }
);
assert('an unknown nuclei template is not closed by a guess',
  nucUnknown.verdict !== 'close', nucUnknown.verdict);
assert('an unknown nuclei template is capped to Med without a control',
  nucUnknown.severity === 'Med', nucUnknown.severity);

try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) { /* temp */ }

console.log(`\n  ${passed} passed, ${failed} failed\n`);
process.exitCode = failed ? 1 : 0;