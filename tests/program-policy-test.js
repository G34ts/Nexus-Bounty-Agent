'use strict';

/**
 * NEXUS-BOUNTY :: program policy intake tests
 * ---------------------------------------------------------------------------
 * The parser is a mapping from prose to limits. What must never regress:
 *
 *   - the ALSCO scope (2FA brute-force wording) resolves to a capped logical
 *     test, not an automated credential attack;
 *   - the upload detector, its allowed extension list and its content marker
 *     are all extracted, because that is the intended test surface;
 *   - the report section list matches the program's Required Reporting Format;
 *   - the scan patch is conservative (rate, intrusive off, active probe off);
 *   - profiles survive a save/load/delete round-trip in the configured dir.
 *
 * Run: node tests/program-policy-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-program-'));
process.env.NEXUS_PROGRAMS_DIR = path.join(TMP, 'programs');

const policy = require('../lib/program-policy');

let passed = 0;
let failed = 0;
function test(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.log(`  FAIL  ${name}`);
    console.log(`        ${err.message}`);
  }
}
function ok(name, cond, detail = '') {
  if (cond) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failed += 1; console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const TEXT = fs.readFileSync(path.join(__dirname, 'fixtures', 'alsco-policy.txt'), 'utf8');
const parsed = policy.parse(TEXT, { name: 'ALSCO / Secure Gateway' });
const profile = parsed.profile;

console.log('\nprogram policy · intake');

ok('policy parses', parsed.ok === true, parsed.error || '');
ok('name comes from the operator when supplied', profile.name === 'ALSCO / Secure Gateway', profile.name);
ok('primary asset is the scoped host', profile.assets.primaryAsset === 'sandbox.securegateway.com', profile.assets.primaryAsset);
ok('test site is separated from the primary asset', profile.assets.testSite === 'checksw.com', profile.assets.testSite || '');
ok('upload allowed extensions extracted', profile.uploads.allowedExtensions.length === 19, String(profile.uploads.allowedExtensions.length));
ok('upload detector marker extracted', profile.uploads.contentMarker === 'php_uname', profile.uploads.contentMarker);
ok('2FA surface detected', profile.auth.twoFactor === true);
ok('code guessing is recorded', profile.auth.codeGuessingRequested === true);

test('brute-force conflict is resolved conservatively', () => {
  const conflict = profile.conflicts.find((row) => row.id === 'bruteforce-vs-code-test');
  if (!conflict) throw new Error('no brute-force conflict recorded');
  if (!/cap at 5/i.test(conflict.resolution)) throw new Error('resolution does not cap attempts');
});

ok('DoS prohibition detected', profile.prohibitions.some((row) => row.id === 'dos'));
ok('shell/backdoor prohibition detected', profile.prohibitions.some((row) => row.id === 'shells'));
ok('social-engineering prohibition detected', profile.prohibitions.some((row) => row.id === 'social'));
ok('exfiltration prohibition detected', profile.prohibitions.some((row) => row.id === 'exfil'));

const exclusionIds = new Set(profile.exclusions.map((row) => row.id));
for (const id of ['clickjacking', 'csrf', 'cors', 'open_redirect', 'version_disclosure', 'dos', 'scanner_only']) {
  ok(`exclusion detected: ${id}`, exclusionIds.has(id));
}

ok('required reporting format is the six published sections', profile.report.sections.length === 6, profile.report.sections.join(' | '));
ok('video requirement detected', profile.report.videoRequired === true);
ok('safe harbour detected', profile.report.safeHarbor === true);
ok('CVSS basis detected', profile.report.cvss === true);

const config = profile.config;
ok('rate is low for a program that forbids DoS', config.scanOptions.rateLimit <= 20, String(config.scanOptions.rateLimit));
ok('library stage stays non-intrusive', config.scanOptions.libraryIntrusive === false);
ok('active probe is off until the operator opts in', config.scanOptions.activeProbe === false);
ok('credential template is blocked', config.blockedTemplates.includes('default-creds'));
ok('race and smuggling are blocked under the DoS clause', config.blockedTemplates.includes('race-condition') && config.blockedTemplates.includes('request-smuggling'));
ok('clickjacking template is blocked by the exclusion', config.blockedTemplates.includes('clickjacking'));
ok('two manual checks are produced', config.manualChecks.length === 2, config.manualChecks.map((row) => row.id).join(','));
ok('upload check carries the allowed list', (config.manualChecks.find((row) => row.id === 'upload-filter-bypass')?.allowedExtensions || []).includes('html'));
ok('2FA check is capped, not automated', (config.manualChecks.find((row) => row.id === '2fa-bypass')?.limits || []).some((line) => /maximum 5/i.test(line)));
ok('plan covers scope, auth, recon, evidence, report', ['scope', 'auth', 'recon', 'evidence', 'report'].every((id) => profile.plan.some((step) => step.id === id)));

test('a short paste is refused', () => {
  const short = policy.parse('sandbox.example.com');
  if (short.ok) throw new Error('accepted a hostname as a policy');
  if (short.error !== 'POLICY_TOO_SHORT') throw new Error(`wrong error ${short.error}`);
});

test('profile round-trips through config/programs', () => {
  const named = policy.parse(TEXT, { name: 'ALSCO / Secure Gateway' });
  const stored = policy.saveProfile(named.profile);
  if (!stored.ok) throw new Error(stored.error);
  const loaded = policy.load(named.profile.slug);
  if (!loaded.ok || loaded.profile.name !== named.profile.name) throw new Error('load did not return the saved profile');
  const list = policy.list();
  if (!list.some((row) => row.slug === named.profile.slug)) throw new Error('saved profile is not listed');
  const removed = policy.remove(named.profile.slug);
  if (!removed.ok) throw new Error('remove failed');
  if (policy.load(named.profile.slug).ok) throw new Error('removed profile still loads');
});

test('platform hosts never appear as scoped assets', () => {
  /* hackerone.com rendered in the SCOPE box as if it were a target. A report
     platform, an app store and a download page are references, never assets:
     the matcher must drop them from `assets` and keep them visible in
     `references`, and the primary asset must not be one of them. */
  const text = `Scope
firewallgateway.com is in scope.
Report all findings via https://hackerone.com/example/reports
iOS app: apps.apple.com/us/app/secure-gateway/id123
Android: play.google.com/store/apps/details?id=com.securegateway
`;
  const parsed = policy.parse(text);
  if (!parsed.ok) throw new Error('parse failed');
  const found = (parsed.profile.assets.assets || []).map((row) => row.host);
  const refs = parsed.profile.assets.references || [];
  const checks = [
    [found.includes('firewallgateway.com'), 'the scoped host is an asset'],
    [!found.includes('hackerone.com'), 'hackerone.com is not an asset'],
    [!found.includes('apps.apple.com'), 'apps.apple.com is not an asset'],
    [!found.includes('play.google.com'), 'play.google.com is not an asset'],
    [refs.includes('hackerone.com'), 'hackerone.com is reported as a reference'],
    [refs.includes('apps.apple.com'), 'apps.apple.com is reported as a reference'],
    [parsed.profile.assets.primaryAsset === 'firewallgateway.com',
      `primary asset is the scoped host (got ${parsed.profile.assets.primaryAsset})`],
    [found.every((host) => !/hackerone|apple\.com|google\.com/.test(host)),
      'no reference host leaks into the asset list'],
  ];
  const bad = checks.filter((c) => !c[0]);
  if (bad.length) throw new Error(bad.map((c) => c[1]).join('; '));
});

test('the policy decides which classes are worth testing', () => {
  /* includeTags is the intake telling the scan what to look for. Before this,
     every program got the same 25 default templates and a report full of
     hardening findings the program does not pay for. */
  const text = fs.readFileSync(path.join(__dirname, 'fixtures', 'alsco-policy.txt'), 'utf8');
  const parsed = policy.parse(text);
  if (!parsed.ok) throw new Error('parse failed');
  const tags = String(parsed.profile.config?.scanOptions?.includeTags || '').split(',').filter(Boolean);
  const checks = [
    [tags.includes('upload'), 'an upload surface proposes the upload class'],
    [tags.includes('deserialization'), 'upload implies deserialization'],
    [tags.includes('xss'), 'upload implies stored XSS'],
    [tags.includes('access-control'), 'a named asset list proposes access control'],
    [tags.includes('auth-manual'), 'a brute-force ban proposes a capped manual auth check'],
    /* ALSCO excludes version_disclosure, and CLASS_TAGS maps that class to
       `recon`, so recon being absent here is the exclusion rule working - not
       a missing derivation. The positive case is asserted separately below. */
    [!tags.includes('recon'), 'recon is dropped because the policy excludes version disclosure'],
    [!tags.includes('cors'), 'an excluded class is not proposed'],
    [!tags.includes('redirect'), 'excluded redirect is not proposed'],
    [parsed.profile.config?.scanOptions?.excludeTags === 'intrusive,dos', 'intrusive and dos stay excluded'],
  ];
  const bad = checks.filter((c) => !c[0]);
  if (bad.length) throw new Error(bad.map((c) => c[1]).join('; '));

  /* Same shape but no version-disclosure exclusion: recon must come back, so
     its absence above is the exclusion rule and not a missing derivation. */
  const open = policy.parse([
    'Scope',
    'firewallgateway.com is in scope, including all subdomains of firewallgateway.com.',
    'The API at api.firewallgateway.com is in scope for authentication and authorisation testing.',
    'Report all findings with steps to reproduce, a proof of concept and the impact of the issue.',
  ].join(String.fromCharCode(10)));
  if (!open.ok) throw new Error('open policy failed to parse');
  const openTags = String(open.profile.config?.scanOptions?.includeTags || '').split(',').filter(Boolean);
  if (!openTags.includes('recon')) throw new Error('a policy without the exclusion should propose recon');
});

try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) { /* temp dir */ }
console.log(`\n${passed} assertion(s) passed${failed ? `, ${failed} failed` : ''}\n`);
process.exit(failed ? 1 : 0);