'use strict';

/**
 * Tests for ARTEX LLM-Assisted Program Intake (YesWeHack URL fetcher, SSRF
 * guardrails, ARTEX conversation integration, fallback parser, and safe
 * application of in-scope enforcement + out-of-scope exclusions).
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const express = require('express');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-prog-intake-'));
process.env.NEXUS_SCOPE_TARGETS = path.join(tmpDir, 'scope-targets.json');
process.env.NEXUS_PROGRAMS_DIR = path.join(tmpDir, 'programs');

const intake = require('../lib/program-intake-llm');
const scopeTargets = require('../lib/scope-targets');
const programPolicy = require('../lib/program-policy');
const artexClient = require('../lib/artex-client');
const { registerProgramIntakeRoutes } = require('../routes/program-intake');

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  ok  ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  FAIL ${name}: ${err && err.stack ? err.stack : err}`);
  }
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg || 'assertion failed');
}

function mockResponse(status, body, contentType = 'application/json', headers = {}) {
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  const hdrs = new Map([['content-type', contentType], ...Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])]);
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (k) => hdrs.get(String(k).toLowerCase()) || null },
    text: async () => text,
    body: null,
  };
}

const SAMPLE_YWH_JSON = {
  title: 'Acme Payments EU',
  slug: 'acme-payments-eu',
  bounty: true,
  max_requests_per_second: 8,
  custom_header: 'X-YesWeHack: researcher-handle',
  scopes: [
    { scope: '*.acme-pay.eu', scope_type: 'web-application', bounty: true, asset_value: 'Critical' },
    { scope: 'https://api.acme-pay.eu/v2', scope_type: 'api', bounty: true, asset_value: 'High' },
    { scope: 'com.acme.pay.android', scope_type: 'mobile-application-android', bounty: true },
  ],
  out_of_scope: [
    { scope: 'staging.acme-pay.eu', scope_type: 'web-application' },
    { scope: '*.internal.acme-pay.eu', scope_type: 'web-application' },
    { scope: 'https://app.acme-pay.eu/logout', scope_type: 'web-application' },
    { scope: 'Third-party Stripe checkout and marketing blog blog.acme-pay.eu', scope_type: 'other' },
  ],
  non_qualifying_vulnerability: [
    'Clickjacking on public pages',
    'Denial of service (DoS)',
    'Self-XSS',
  ],
  rules: 'Do not brute force credentials. Do not perform Denial of Service attacks. Focus on IDOR/BOLA and account takeover in API v2. Include X-YesWeHack: researcher-handle on all requests.',
};

(async () => {
  console.log('\nNEXUS-BOUNTY :: program-intake-llm tests');

  await test('parses YesWeHack web & API URLs and extracts URLs from chat prose', async () => {
    const a = intake.parseYesWeHackUrl('https://yeswehack.com/programs/acme-payments-eu');
    assert(a && a.platform === 'yeswehack' && a.slug === 'acme-payments-eu', 'web URL should parse');
    assert(a.apiUrl === 'https://api.yeswehack.com/programs/acme-payments-eu', 'apiUrl mismatch');

    const b = intake.parseYesWeHackUrl('https://api.yeswehack.com/programs/acme-payments-eu');
    assert(b && b.slug === 'acme-payments-eu', 'api URL should parse');

    const c = intake.extractUrlFromText('Please check https://yeswehack.com/programs/acme-payments-eu and set low noise.');
    assert(c === 'https://yeswehack.com/programs/acme-payments-eu', `expected extracted URL, got ${c}`);
  });

  await test('parses YesWeHack JSON into structured in-scope, out-of-scope, headers & conservative scan/ARTEX settings', async () => {
    const parsed = intake.parseYesWeHackProgramJson(SAMPLE_YWH_JSON, 'https://yeswehack.com/programs/acme-payments-eu');
    assert(parsed.programName === 'Acme Payments EU', 'programName mismatch');
    assert(parsed.inScopeAssets.length === 3, 'should keep 3 in-scope assets');
    assert(parsed.outOfScope.hosts.includes('staging.acme-pay.eu'), 'staging host must be excluded');
    assert(parsed.outOfScope.hosts.includes('*.internal.acme-pay.eu'), 'wildcard internal host must be excluded');
    assert(parsed.outOfScope.hosts.includes('blog.acme-pay.eu'), 'embedded prose out-of-scope host must be extracted');
    assert(parsed.outOfScope.paths.includes('app.acme-pay.eu/logout'), 'out-of-scope path must be extracted');
    assert(parsed.customHeaders.some((h) => h.includes('X-YesWeHack')), 'custom header must be preserved');

    const { recommendation } = intake.buildDeterministicRecommendation({ structured: parsed });
    assert(recommendation.scanSettings.rateLimit === 8, `expected rateLimit 8, got ${recommendation.scanSettings.rateLimit}`);
    assert(recommendation.scanSettings.wildcard === true, 'wildcard should be enabled');
    assert(recommendation.artexSettings.focus === 'auth-bola', `expected auth-bola focus, got ${recommendation.artexSettings.focus}`);
    assert(recommendation.artexSettings.goalAddendum.includes('staging.acme-pay.eu'), 'ARTEX goalAddendum must carry out-of-scope host');
  });

  await test('blocks SSRF (http://, private host, embedded credentials, redirect to private host)', async () => {
    const rejectPrivate = async (host) => (
      host === '127.0.0.1' || host === 'internal.local'
        ? { ok: false, reason: 'private IP blocked' }
        : { ok: true }
    );

    const rHttp = await intake.fetchProgramUrl('http://yeswehack.com/programs/acme', { assertPublicHost: rejectPrivate });
    assert(!rHttp.ok && rHttp.error === 'HTTPS_REQUIRED', `expected HTTPS_REQUIRED, got ${rHttp.error}`);

    const rCred = await intake.fetchProgramUrl('https://user:pass@yeswehack.com/programs/acme', { assertPublicHost: rejectPrivate });
    assert(!rCred.ok && rCred.error === 'CREDENTIALS_FORBIDDEN', `expected CREDENTIALS_FORBIDDEN, got ${rCred.error}`);

    const rPriv = await intake.fetchProgramUrl('https://127.0.0.1/programs/acme', { assertPublicHost: rejectPrivate });
    assert(!rPriv.ok && rPriv.error === 'SSRF_BLOCKED', `expected SSRF_BLOCKED, got ${rPriv.error}`);

    const rRedir = await intake.fetchProgramUrl('https://public.example/policy', {
      assertPublicHost: rejectPrivate,
      fetchImpl: async () => mockResponse(302, '', 'text/plain', { location: 'https://127.0.0.1/secret' }),
    });
    assert(!rRedir.ok && rRedir.error === 'SSRF_BLOCKED', `expected redirect SSRF_BLOCKED, got ${rRedir.error}`);
  });

  await test('handles auth-walled / CAPTCHA YesWeHack programs cleanly with needs-paste (no bypass)', async () => {
    const res = await intake.chatWithArtexIntake({
      url: 'https://yeswehack.com/programs/private-invite-only',
      assertPublicHost: async () => ({ ok: true }),
      fetchImpl: async () => mockResponse(403, { message: 'Authentication required' }),
    });
    assert(res.ok && res.mode === 'needs-paste', `expected needs-paste, got ${res.mode}`);
    assert(res.fetched && res.fetched.needsPaste === true, 'fetched.needsPaste should be true');
    assert(/paste/i.test(res.reply), 'reply should guide user to paste scope text');
  });

  await test('runs full ARTEX LLM conversation turn, merges JSON conservatively, and strips newly excluded hosts from inScope', async () => {
    const calls = [];
    const mockFetch = async (url, init = {}) => {
      const u = String(url);
      const method = (init.method || 'GET').toUpperCase();
      calls.push(`${method} ${u}`);
      if (u === 'https://api.yeswehack.com/programs/acme-payments-eu') {
        return mockResponse(200, SAMPLE_YWH_JSON);
      }
      if (u.endsWith('/api/llm/profiles')) {
        return mockResponse(200, {
          profiles: [
            { id: 10, name: 'Opus', model: 'Opus 5.5', is_default: false },
            { id: 11, name: 'Sonnet', model: 'Sonnet-5.5', is_default: true },
          ],
        });
      }
      if (u.endsWith('/api/agents')) {
        return mockResponse(200, {
          agents: [
            { key: 'auto', enabled: true, interactive_shell: true, llm_profile_id: 12 },
            { key: 'retester', enabled: true, interactive_shell: false, llm_profile_id: 11 },
            { key: 'pentest', enabled: true, interactive_shell: true, llm_profile_id: 11 },
          ],
        });
      }
      if (method === 'POST' && u.endsWith('/api/conversations')) {
        const body = JSON.parse(init.body);
        assert(body.agent_key === 'pentest', `expected conversational agent bound to Sonnet (pentest), skipping retester, got ${body.agent_key}`);
        return mockResponse(200, { id: 77, agent_key: body.agent_key, llm_profile_id: 11 });
      }
      if (method === 'POST' && u.endsWith('/api/conversations/77/messages')) {
        return mockResponse(202, { status: 'accepted' });
      }
      if (method === 'GET' && u.includes('/api/conversations/77/messages?since=')) {
        return mockResponse(200, {
          running: false,
          cursor: 2,
          items: [
            { id: 1, seq: 1, kind: 'user', summary: 'prompt' },
            { id: 2, seq: 2, kind: 'text', summary: 'Analyzed Acme Payments EU...' },
          ],
        });
      }
      if (method === 'GET' && u.endsWith('/api/conversations/77/messages/2')) {
        return mockResponse(200, {
          detail: [
            'Configured Acme Payments EU for low-noise API testing.',
            '```json',
            JSON.stringify({
              outOfScope: { hosts: ['legacy.acme-pay.eu'] },
              scanSettings: { rateLimit: 5, maxEndpoints: 80, excludeTags: 'brute' },
              artexSettings: { focus: 'auth-bola', timeoutSeconds: 14400 },
            }),
            '```',
          ].join('\n'),
        });
      }
      return mockResponse(404, { error: 'not found' });
    };

    const artexUpstream = artexClient.createClient({
      url: 'http://127.0.0.1:8787',
      token: 'test-token',
      fetchImpl: mockFetch,
    });

    const res = await intake.chatWithArtexIntake({
      artexUpstream,
      url: 'https://yeswehack.com/programs/acme-payments-eu',
      llmProfileId: 11,
      assertPublicHost: async () => ({ ok: true }),
      fetchImpl: mockFetch,
      pollIntervalMs: 10,
      pollTimeoutMs: 5000,
    });

    assert(res.ok && res.mode === 'artex-llm', `expected artex-llm mode, got ${res.mode} (${res.llmNote || ''})`);
    assert(res.conversationId === '77', 'conversationId should be 77');
    assert(res.model === 'Sonnet-5.5', `expected Sonnet-5.5, got ${res.model}`);
    assert(!res.reply.includes('```json'), 'display reply should strip raw JSON fence');
    assert(res.recommendation.scanSettings.rateLimit === 5, 'LLM rateLimit 5 should apply');
    assert(res.recommendation.scanSettings.excludeTags.includes('intrusive') && res.recommendation.scanSettings.excludeTags.includes('dos') && res.recommendation.scanSettings.excludeTags.includes('brute'), 'excludeTags must preserve intrusive,dos + add brute');
    assert(res.recommendation.outOfScope.hosts.includes('staging.acme-pay.eu'), 'baseline out-of-scope must remain');
    assert(res.recommendation.outOfScope.hosts.includes('legacy.acme-pay.eu'), 'LLM out-of-scope must be unioned');
    assert(res.recommendation.artexSettings.timeoutSeconds === 14400, 'ARTEX 4h timeout should apply');
  });

  await test('falls back cleanly to deterministic parser when ARTEX is unconfigured', async () => {
    const res = await intake.chatWithArtexIntake({
      artexUpstream: null,
      url: 'https://yeswehack.com/programs/acme-payments-eu',
      assertPublicHost: async () => ({ ok: true }),
      fetchImpl: async () => mockResponse(200, SAMPLE_YWH_JSON),
    });
    assert(res.ok && res.mode === 'fallback', `expected fallback mode, got ${res.mode}`);
    assert(res.recommendation.outOfScope.hosts.includes('staging.acme-pay.eu'), 'fallback must still exclude staging');
  });

  await test('routes: /models, /chat, and /apply persist enforced in-scope + out-of-scope hosts without weakening defaults', async () => {
    const scopeFile = path.join(tmpDir, 'scope.json');
    fs.writeFileSync(scopeFile, JSON.stringify({
      outOfScope: ['*.gov', '*.mil', 'localhost'],
      blockedCidrs: ['127.0.0.0/8', '10.0.0.0/8'],
      privateAllowlist: ['192.168.3.0/24'],
    }, null, 2));

    const app = express();
    app.use(express.json({ limit: '2mb' }));
    const audits = [];
    registerProgramIntakeRoutes(app, {
      artexUpstream: null,
      scopeTargets,
      programPolicy,
      store: { audit: (evt, data) => audits.push({ evt, data }) },
      assertPublicHost: async () => ({ ok: true }),
      scopeFilePath: scopeFile,
      fetchImpl: async () => mockResponse(200, SAMPLE_YWH_JSON),
    });

    const srv = http.createServer(app);
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    try {
      const mRes = await fetch(`${base}/api/program-intake/models`).then((r) => r.json());
      assert(mRes.ok === true && mRes.artexConnected === false, 'models route should report offline cleanly');

      const cRes = await fetch(`${base}/api/program-intake/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'https://yeswehack.com/programs/acme-payments-eu' }),
      }).then((r) => r.json());
      assert(cRes.ok && cRes.recommendation, 'chat route should return recommendation');

      const aRes = await fetch(`${base}/api/program-intake/apply`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ recommendation: cRes.recommendation, profile: cRes.profile }),
      }).then((r) => r.json());

      assert(aRes.ok && aRes.applied.scopeEnforced === true, 'scope must be enforced');
      assert(aRes.applied.inScopeCount === 2, `expected 2 scannable in-scope assets, got ${aRes.applied.inScopeCount}`);
      assert(aRes.applied.outOfScopeAdded.includes('staging.acme-pay.eu'), 'staging must be added to scope.json');

      /* Verify scope.json preserved defaults, blockedCidrs, and privateAllowlist */
      const writtenScope = JSON.parse(fs.readFileSync(scopeFile, 'utf8'));
      assert(writtenScope.outOfScope.includes('*.gov') && writtenScope.outOfScope.includes('localhost'), 'default outOfScope must be preserved');
      assert(writtenScope.outOfScope.includes('staging.acme-pay.eu') && writtenScope.outOfScope.includes('*.internal.acme-pay.eu'), 'YesWeHack outOfScope hosts must be persisted');
      assert(writtenScope.blockedCidrs.length === 2 && writtenScope.privateAllowlist[0] === '192.168.3.0/24', 'blockedCidrs & privateAllowlist must be untouched');

      /* Verify scope-targets.json enforces in-scope assets */
      assert(scopeTargets.enforced() === true, 'scopeTargets should be enforced');
      assert(scopeTargets.allows('https://api.acme-pay.eu/v2/users').ok === true, 'in-scope API URL should be allowed');
      assert(scopeTargets.allows('https://other-company.com').ok === false, 'unrelated domain should be denied');

      /* Verify program profile saved */
      const savedProg = programPolicy.load(aRes.applied.programSlug);
      assert(savedProg.ok && savedProg.profile.artexSettings.focus === 'auth-bola', 'saved profile should carry artexSettings');
      assert(audits.some((e) => e.evt === 'program.intake.applied'), 'audit event should be recorded');
    } finally {
      srv.close();
    }
  });

  await test('specific in-scope hosts (m.dana.id) beat parent wildcard out-of-scope (*.dana.id) and prune stale shadowing rules', async () => {
    const danaJson = {
      title: 'DANA Bug Bounty Program',
      slug: 'dana-bug-bounty-program',
      bounty: true,
      scopes: [
        { scope: 'm.dana.id', scope_type: 'web-application', bounty: true },
        { scope: 'mgs-gw.dana.id', scope_type: 'api', bounty: true },
      ],
      out_of_scope: [
        { scope: 'webdev.dana.id', scope_type: 'web-application' },
        { scope: 'wp.dana.id', scope_type: 'web-application' },
        { scope: '*.dana.id', scope_type: 'web-application' },
      ],
      non_qualifying_vulnerability: [
        'Clickjacking',
        'Open redirect',
        'Lack of HTTP security headers',
        'HTTP Host Header XSS',
        'Denial of Service (DoS)',
        'Software version disclosure',
        'Directory listing',
      ],
      rules: 'Do not perform DoS. Only m.dana.id and mgs-gw.dana.id are in scope; all other *.dana.id hosts are out of scope.',
    };

    const parsed = intake.parseYesWeHackProgramJson(danaJson, 'https://yeswehack.com/programs/dana-bug-bounty-program');
    const { recommendation } = intake.buildDeterministicRecommendation({ structured: parsed });
    /* Also simulate an LLM reply adding descriptive excluded classes + *.dana.id */
    const merged = intake.mergeRecommendations(recommendation, {
      outOfScope: {
        hosts: ['*.dana.id', 'cmsdev.dana.id'],
        classes: ['clickjacking', 'open_redirect', 'missing_security_headers', 'host_header_xss', 'dos', 'version_disclosure'],
      },
      scanSettings: { cveYears: '>=2021', cveKevOnly: true, cveMaxFamilies: 8 },
    });

    assert(merged.inScope.assets.some((a) => a.identifier === 'm.dana.id'), 'm.dana.id must remain in-scope');
    assert(merged.inScope.assets.some((a) => a.identifier === 'mgs-gw.dana.id'), 'mgs-gw.dana.id must remain in-scope');
    assert(merged.scanSettings.target === 'm.dana.id', `expected primary target m.dana.id, got ${merged.scanSettings.target}`);
    assert(merged.scanSettings.seedUrls.includes('https://m.dana.id'), 'seedUrls must include primary host m.dana.id');
    assert(!merged.scanSettings.seedUrls.some((u) => u.includes('mgs-gw.dana.id')), `sibling mgs-gw.dana.id must not be seeded under target m.dana.id: ${JSON.stringify(merged.scanSettings.seedUrls)}`);
    assert(merged.scanSettings.scopeExact === true && merged.scanSettings.wildcard === false, 'must force exact-host-only when parent wildcard is out-of-scope');
    assert(!merged.outOfScope.hosts.includes('*.dana.id'), '*.dana.id must NOT remain in outOfScope.hosts');
    assert(merged.outOfScope.shadowedWildcards.includes('*.dana.id'), '*.dana.id should be tracked in shadowedWildcards');
    assert(merged.outOfScope.hosts.includes('webdev.dana.id') && merged.outOfScope.hosts.includes('cmsdev.dana.id'), 'specific out-of-scope hosts must stay excluded');

    /* Script, vulnerability class & CVE/KEV filtering assertions */
    const scripts = merged.scanSettings.libraryScripts;
    assert(!scripts.includes('clickjacking'), 'clickjacking script must be filtered out');
    assert(!scripts.includes('security-headers'), 'security-headers script must be filtered out');
    assert(!scripts.includes('open-redirect'), 'open-redirect script must be filtered out');
    assert(!scripts.includes('host-header-injection'), 'host-header-injection script must be filtered out');
    assert(!scripts.includes('directory-listing'), 'directory-listing script must be filtered out');
    assert(!scripts.includes('request-smuggling'), 'request-smuggling script must be filtered out under DoS');
    assert(merged.scanSettings.blockedScripts.includes('clickjacking') && merged.scanSettings.blockedScripts.includes('open-redirect'), 'blockedScripts must record filtered templates');
    assert(!merged.scanSettings.libraryClasses.includes('Recon') && !merged.scanSettings.libraryClasses.includes('Browser'), 'libraryClasses must not re-enable categories with excluded templates');
    assert(merged.scanSettings.cveYears === '>=2021' && merged.scanSettings.cveKevOnly === true && merged.scanSettings.cveMaxFamilies === 8, 'CVE/KEV settings must apply');
    const cveFams = merged.scanSettings.cveFamily.split(',');
    assert(!cveFams.includes('open_redirect') && !cveFams.includes('host_header'), 'excluded CVE families must be stripped');
    assert(cveFams.includes('sqli') && cveFams.includes('ssrf'), 'high-signal KEV families must remain');

    /* Verify stale *.dana.id in scope.json gets pruned while defaults & specific OOS stay */
    const scopeFile = path.join(tmpDir, 'scope-dana.json');
    fs.writeFileSync(scopeFile, JSON.stringify({
      outOfScope: ['*.gov', '*.mil', 'localhost', '*.dana.id', 'webdev.dana.id'],
      blockedCidrs: ['127.0.0.0/8'],
      privateAllowlist: [],
    }, null, 2));

    const applied = intake.applyProgramRecommendation({
      recommendation: merged,
      scopeTargets,
      programPolicyModule: programPolicy,
      scopeFilePath: scopeFile,
    });
    assert(applied.ok && applied.applied.scopeEnforced === true, 'DANA scope must be enforced');
    assert(applied.applied.inScopeCount === 2, `expected 2 in-scope DANA hosts, got ${applied.applied.inScopeCount}`);
    assert(applied.applied.outOfScopePruned.includes('*.dana.id'), 'stale *.dana.id must be pruned from scope.json');

    const finalScopeJson = JSON.parse(fs.readFileSync(scopeFile, 'utf8'));
    assert(!finalScopeJson.outOfScope.includes('*.dana.id'), 'scope.json must no longer contain *.dana.id');
    assert(finalScopeJson.outOfScope.includes('webdev.dana.id') && finalScopeJson.outOfScope.includes('cmsdev.dana.id'), 'specific OOS hosts must be in scope.json');
    assert(finalScopeJson.outOfScope.includes('*.gov') && finalScopeJson.outOfScope.includes('localhost'), 'protected defaults must stay');
    assert(scopeTargets.allowsHost('m.dana.id').ok === true, 'm.dana.id must be allowed by enforced scope-targets');
    assert(scopeTargets.allowsHost('other.dana.id').ok === false, 'other.dana.id must be denied by enforced scope-targets');
  });

  await test('handles YesWeHack mid-label globs (swiss-backup*.infomaniak.com) and schemeless paths (manager.infomaniak.com/v3/*) cleanly without invalid seeds', async () => {
    const infoJson = {
      title: 'Infomaniak Bug Bounty Program',
      slug: 'infomaniak-bug-bounty-program',
      bounty: true,
      scopes: [
        { scope: 'login.infomaniak.com', scope_type: 'web-application', bounty: true },
        { scope: 'manager.infomaniak.com/v3/*', scope_type: 'web-application', bounty: true },
        { scope: 'swiss-backup*.infomaniak.com', scope_type: 'web-application', bounty: true },
        { scope: 'storage*.infomaniak.com', scope_type: 'web-application', bounty: true },
        { scope: 'kdrive.infomaniak.com/app/*/preview/*', scope_type: 'web-application', bounty: true },
        { scope: '*.infomaniak.com', scope_type: 'web-application', bounty: true },
        { scope: 'www.swisstransfer.com', scope_type: 'web-application', bounty: true },
      ],
      out_of_scope: [],
      rules: 'Respect scope and rate limits. Do not perform DoS.',
    };

    const parsed = intake.parseYesWeHackProgramJson(infoJson, 'https://yeswehack.com/programs/infomaniak-bug-bounty-program');
    const { recommendation } = intake.buildDeterministicRecommendation({ structured: parsed });
    const merged = intake.mergeRecommendations(recommendation, {
      inScope: {
        seedUrls: [
          'https://swiss-backup*.infomaniak.com',
          'https://storage*.infomaniak.com',
          'https://login.infomaniak.com',
          'https://manager.infomaniak.com/v3/*',
        ],
      },
      /* Simulate LLM picking subdomain target even though *.infomaniak.com is in scope */
      scanSettings: { target: 'login.infomaniak.com' },
    });

    assert(merged.scanSettings.target === 'infomaniak.com', `with *.infomaniak.com in scope and sibling seeds, target should promote to infomaniak.com, got ${merged.scanSettings.target}`);
    assert(!merged.scanSettings.target.includes('*'), `target must never contain '*': ${merged.scanSettings.target}`);
    assert(merged.scanSettings.seedUrls.every((u) => !u.includes('*')), `seedUrls must never contain '*': ${JSON.stringify(merged.scanSettings.seedUrls)}`);
    assert(merged.scanSettings.seedUrls.includes('https://login.infomaniak.com'), 'concrete host seed must stay');
    assert(merged.scanSettings.seedUrls.includes('https://manager.infomaniak.com/v3'), 'schemeless path glob should trim to concrete prefix seed');
    assert(!merged.scanSettings.seedUrls.some((u) => u.includes('swisstransfer.com')), 'cross-apex host should not pollute infomaniak.com seedUrls');

    /* Verify scope-targets classifies & matches mid-label globs and schemeless path globs accurately */
    const applied = intake.applyProgramRecommendation({
      recommendation: merged,
      scopeTargets,
      programPolicyModule: programPolicy,
      scopeFilePath: path.join(tmpDir, 'scope-info.json'),
    });
    assert(applied.ok && applied.applied.scopeEnforced === true, 'Infomaniak scope should be enforced');
    const sbEntry = applied.applied.importedEntries.find((e) => e.raw === 'swiss-backup*.infomaniak.com');
    const stEntry = applied.applied.importedEntries.find((e) => e.raw === 'storage*.infomaniak.com');
    assert(sbEntry && sbEntry.type === 'WILDCARD' && sbEntry.glob === 'swiss-backup*.infomaniak.com', 'mid-label glob must classify as WILDCARD with glob');
    assert(stEntry && stEntry.type === 'WILDCARD' && stEntry.glob === 'storage*.infomaniak.com', 'second mid-label glob must not be deduplicated away');
    assert(scopeTargets.hostMatches(sbEntry, 'swiss-backup01.infomaniak.com') === true, 'glob must match swiss-backup01.infomaniak.com');
    assert(scopeTargets.hostMatches(sbEntry, 'evil.infomaniak.com') === false, 'glob must not match unrelated subdomain');
    const mgrEntry = applied.applied.importedEntries.find((e) => e.raw === 'manager.infomaniak.com/v3/*');
    assert(mgrEntry && mgrEntry.type === 'URL' && mgrEntry.host === 'manager.infomaniak.com' && mgrEntry.path === '/v3', 'schemeless URL glob must classify cleanly');
    assert(scopeTargets.urlMatches(mgrEntry, 'https://manager.infomaniak.com/v3/accounts/1') === true, 'URL glob must match /v3/accounts/1');
    assert(scopeTargets.urlMatches(mgrEntry, 'https://manager.infomaniak.com/v1/legacy') === false, 'URL glob must reject /v1/legacy');
  });

  await test('prevents SEED_OUT_OF_SCOPE when sibling subdomains exist without a parent *.domain wildcard (discrete subdomain program)', async () => {
    const discreteJson = {
      title: 'Infomaniak Discrete Subdomains',
      slug: 'infomaniak-discrete',
      bounty: true,
      scopes: [
        { scope: 'login.infomaniak.com', scope_type: 'web-application', bounty: true },
        { scope: 'ksuite.infomaniak.com', scope_type: 'web-application', bounty: true },
        { scope: 'shop.infomaniak.com', scope_type: 'web-application', bounty: true },
        { scope: 'swiss-backup*.infomaniak.com', scope_type: 'web-application', bounty: true },
        { scope: 'storage*.infomaniak.com', scope_type: 'web-application', bounty: true },
        { scope: '*.kdrive.infomaniak.com', scope_type: 'web-application', bounty: true },
      ],
      out_of_scope: [],
      rules: 'Respect scope and rate limits.',
    };

    const parsed = intake.parseYesWeHackProgramJson(discreteJson, 'https://yeswehack.com/programs/infomaniak-discrete');
    const { recommendation } = intake.buildDeterministicRecommendation({ structured: parsed });
    assert(recommendation.scanSettings.target === 'login.infomaniak.com', `must pick concrete in-scope host login.infomaniak.com (not unauthorized apex infomaniak.com), got ${recommendation.scanSettings.target}`);
    assert(recommendation.scanSettings.seedUrls.includes('https://login.infomaniak.com'), 'login.infomaniak.com seed must stay');
    assert(!recommendation.scanSettings.seedUrls.some((u) => u.includes('ksuite.infomaniak.com') || u.includes('shop.infomaniak.com')), `sibling subdomains must not leak into login.infomaniak.com seedUrls: ${JSON.stringify(recommendation.scanSettings.seedUrls)}`);

    /* Even if LLM merges sibling seedUrls while target stays login.infomaniak.com, they are stripped */
    const merged = intake.mergeRecommendations(recommendation, {
      inScope: { seedUrls: ['https://login.infomaniak.com', 'https://ksuite.infomaniak.com', 'https://shop.infomaniak.com'] },
      scanSettings: { target: 'login.infomaniak.com' },
    });
    assert(merged.scanSettings.target === 'login.infomaniak.com', 'target must stay login.infomaniak.com without *.infomaniak.com');
    assert(merged.scanSettings.seedUrls.every((u) => {
      const h = new URL(u).hostname;
      return h === 'login.infomaniak.com' || h.endsWith('.login.infomaniak.com');
    }), `every seed must pass validateDiscoveredHost against target: ${JSON.stringify(merged.scanSettings.seedUrls)}`);
  });

  fs.rmSync(tmpDir, { recursive: true, force: true });
  console.log(`\n${passed} passed, ${failed} failed\n`);
  process.exit(failed ? 1 : 0);
})();
