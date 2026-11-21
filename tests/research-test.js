'use strict';

/**
 * NEXUS-BOUNTY :: research candidate store
 * ---------------------------------------------------------------------------
 * The dangerous failure mode is not "fails to store" — it is "promotes a lead
 * that was never proven". A research candidate that reaches the registry
 * without a fixture becomes a detector nobody can falsify, which is how
 * `prototype-pollution` shipped a regex matching `"polluted":false`.
 *
 * So most of these assertions are about REFUSALS: no source, no licence, no
 * false-positive guard, no fixture, no control. All of them must block.
 *
 * Run: node tests/research-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-research-'));
process.env.NEXUS_RESEARCH_DIR = path.join(TMP, 'candidates');
const research = require('../lib/research');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const BASE = {
  id: 'oauth-redirect-userinfo',
  class: 'oauth-redirect',
  source: { url: 'https://example.invalid/research/oauth', title: 'OAuth redirect bypass', license: 'vendor-blog' },
  precondition: 'redirect_uri compared by prefix',
  expectedSignal: '3xx to the attacker host carrying a code',
  falsePositiveGuard: 'the registered uri must still land on the app',
};

(async () => {
  console.log('\nvalidation refuses an unusable lead');

  check('no source url is refused',
    research.add({ ...BASE, source: { license: 'x' } }).error === 'MISSING_SOURCE_URL');
  check('a non-http source is refused',
    research.add({ ...BASE, source: { url: 'ftp://x', license: 'x' } }).error === 'MISSING_SOURCE_URL');
  check('no licence is refused',
    research.add({ ...BASE, source: { url: 'https://x.invalid/a' } }).error === 'MISSING_LICENSE');
  /* The intake policy's rule: an entry with no reject condition is a hunch. */
  check('no false-positive guard is refused',
    research.add({ ...BASE, falsePositiveGuard: '' }).error === 'MISSING_FP_GUARD');
  check('no class is refused', research.add({ ...BASE, class: '' }).error === 'MISSING_CLASS');
  check('a typo status is refused',
    research.add({ ...BASE, status: 'aproved' }).error === 'BAD_STATUS');

  console.log('\nadd and read back');

  const added = research.add(BASE);
  check('a valid candidate is stored', added.ok === true, added.error || '');
  check('it starts as a candidate', added.candidate.status === 'candidate');
  check('the source hash is recorded', /^[0-9a-f]{32}$/.test(added.candidate.source.contentHash));
  check('the retrieval date is stamped', /^\d{4}-\d{2}-\d{2}$/.test(added.candidate.source.retrievedAt));
  check('a fixture and control start empty',
    added.candidate.fixture === null && added.candidate.control === null);
  check('get() returns the record', research.get('oauth-redirect-userinfo')?.class === 'oauth-redirect');
  check('list() shows it', research.list().some((row) => row.id === 'oauth-redirect-userinfo'));
  check('counts() reports one candidate', research.counts().total === 1);
  check('a re-add is marked as replaced', research.add(BASE).replaced === true);

  console.log('\nthe promotion gate');

  const early = research.setStatus('oauth-redirect-userinfo', 'promoted', { reason: 'looks good' });
  check('promoting an unproven candidate is refused',
    early.ok === false && early.error === 'PROMOTION_GATE', early.error || 'allowed');
  /* Even fixture-proven is not enough without BOTH artifacts. */
  check('the refusal names the ladder',
    /fixture-proven/.test(String(early.detail)), early.detail);

  const fixture = research.setStatus('oauth-redirect-userinfo', 'needs-fixture', { fixture: 'tests/scripts-test.js#oauth' });
  check('a fixture can be recorded', fixture.ok === true && fixture.candidate.fixture.includes('scripts-test'));

  const control = research.setStatus('oauth-redirect-userinfo', 'fixture-proven', { control: 'control:registered-uri-still-honoured' });
  check('a control can be recorded', control.ok === true && control.candidate.control.startsWith('control:'));

  const promoted = research.setStatus('oauth-redirect-userinfo', 'promoted', { reason: 'fixture and control proven' });
  check('a fixture-proven candidate promotes', promoted.ok === true, promoted.error || '');
  check('the promotion is audited on the record',
    promoted.candidate.review?.status === 'promoted' && Boolean(promoted.candidate.review?.at));
  check('counts() now reports it promoted', research.counts().promoted === 1);

  console.log('\nrejection and removal');

  research.add({ ...BASE, id: 'weak-lead', class: 'headers' });
  const rejected = research.setStatus('weak-lead', 'rejected', { reason: 'no reproducible request shape' });
  check('a candidate can be rejected with a reason',
    rejected.ok === true && rejected.candidate.review.reason.includes('no reproducible'));
  check('a rejected candidate is not promotable',
    research.setStatus('weak-lead', 'promoted', {}).error === 'PROMOTION_GATE');
  check('an unknown id is NOT_FOUND',
    research.setStatus('nope', 'candidate', {}).error === 'NOT_FOUND');
  check('remove() deletes one candidate', research.remove('weak-lead').ok === true);
  check('and it is gone from the store', research.get('weak-lead') === null);
  check('removing twice is NOT_FOUND', research.remove('weak-lead').error === 'NOT_FOUND');

  console.log('\nslug hygiene');

  const weird = research.add({ ...BASE, id: 'OAuth Redirect / UserInfo!!' });
  check('a messy id is slugified', weird.ok === true && weird.candidate.id === 'oauth-redirect-userinfo');
  check('path traversal in an id cannot escape the directory',
    research.add({ ...BASE, id: '../../etc/passwd' }).candidate?.id === 'etc-passwd');

  /* Files are real, readable JSON — the store must survive a hand edit. */
  const onDisk = path.join(process.env.NEXUS_RESEARCH_DIR, 'oauth-redirect-userinfo.json');
  check('a candidate is one readable file', fs.existsSync(onDisk));
  check('the file is valid JSON', (() => {
    try { return JSON.parse(fs.readFileSync(onDisk, 'utf8')).id === 'oauth-redirect-userinfo'; } catch (_) { return false; }
  })());

  console.log('\nthe fp rule surface');

  /* The API returns the enforced-rule count AND the rule list. Spreading
     counts() and then reusing its `rules` key for the list replaced the number
     with the array, so the count was unreadable — a collision a status-code
     check would not have caught. */
  const { rules: enforced, classes } = require('../lib/fp-rules').counts();
  check('the rule count is a number', typeof enforced === 'number' && enforced >= 7, String(enforced));
  check('it exceeds the plan\'s five-rule criterion', enforced >= 5, String(enforced));
  check('each enforced class is named', classes >= 5, String(classes));

  fs.rmSync(TMP, { recursive: true, force: true });
  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exit(1);
});