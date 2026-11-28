'use strict';

/**
 * NEXUS-BOUNTY :: GitHub Repo Integrations Test Suite (Phases 0-5)
 * ---------------------------------------------------------------------------
 * Offline deterministic verification of:
 *   - Phase 0: Optional toolchain registry & graceful missing-binary skip
 *   - Phase 1A: lc/gau passive URL stage + strict scope firewall
 *   - Phase 1B: BishopFox/jsluice offline AST enricher -> surface & $0 playbooks
 *   - Phase 2: TruffleHog verified secret stage + strict redaction + policy gate
 *   - Phase 3: arkadiyt/bounty-targets-data Target Radar sync, diff, filter, draft
 *   - Phase 4: projectdiscovery/interactsh OOB poller -> correlated OOB inbox
 *   - Phase 5: SecLists optional parameter slice merge in lib/param-mine.js
 */

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const MOCKS = path.join(__dirname, 'mocks');

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  FAIL  ${name}\n        ${err.stack || err.message}`);
  }
}

async function main() {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-gh-int-'));
  const prevAllowMocks = process.env.NEXUS_ALLOW_MOCK_TOOLS;
  process.env.NEXUS_ALLOW_MOCK_TOOLS = '1';

  try {
    /* ---------------- Phase 0: Optional Toolchain ---------------- */
    await test('Phase 0: optional toolchain resolves mock binaries and degrades cleanly when absent', () => {
      process.env.NEXUS_BIN_GAU = path.join(MOCKS, 'gau.js');
      process.env.NEXUS_BIN_JSLUICE = path.join(MOCKS, 'jsluice.js');
      process.env.NEXUS_BIN_TRUFFLEHOG = path.join(MOCKS, 'trufflehog.js');
      process.env.NEXUS_BIN_INTERACTSH_CLIENT = path.join(MOCKS, 'interactsh-client.js');

      const { createToolchain } = require('../lib/toolchain');
      const tc = createToolchain({ ROOT });
      assert.equal(tc.toolReport().length, 5, 'core toolReport keeps 5 required entries');
      const opt = tc.optionalToolReport();
      assert.ok(opt.length >= 4, 'optionalToolReport lists optional enrichers');
      for (const name of ['gau', 'jsluice', 'trufflehog', 'interactsh-client']) {
        const row = opt.find((r) => r.tool === name);
        assert.ok(row && row.available === true && row.required === false, `${name} should resolve as optional`);
      }
      delete process.env.NEXUS_BIN_GAU;
      delete process.env.NEXUS_BIN_JSLUICE;
      delete process.env.NEXUS_BIN_TRUFFLEHOG;
      delete process.env.NEXUS_BIN_INTERACTSH_CLIENT;
    });

    /* ---------------- Phase 1A: lc/gau Passive Stage ---------------- */
    await test('Phase 1A: gau enforces scope firewall, drops OOS hosts, and skips --subs on exactHost', async () => {
      const { runGauStage } = require('../lib/gau-stage');
      const tool = { ok: true, cmd: process.execPath, baseArgs: [path.join(MOCKS, 'gau.js')] };
      const outFile = path.join(tmpRoot, 'scan.gau.txt');

      const exactRes = await runGauStage({
        tool,
        hosts: ['app.example.com'],
        apex: 'app.example.com',
        exactHost: true,
        wildcard: false,
        validateDiscoveredHost: (h) => ({ ok: h === 'app.example.com' }),
        allowUrl: (u) => !u.includes('blocked.'),
        outFile,
      });
      assert.equal(exactRes.ok, true);
      assert.equal(exactRes.usedSubs, false, '--subs must NOT be used when exactHost=true');
      assert.equal(exactRes.accepted, 2);
      assert.ok(exactRes.rejected >= 2, 'OOS and blocked URLs must be dropped');
      assert.ok(fs.existsSync(outFile), 'gau output file written');

      const wildRes = await runGauStage({
        tool,
        hosts: ['example.com'],
        apex: 'example.com',
        exactHost: false,
        wildcard: true,
        validateDiscoveredHost: (h) => ({ ok: h === 'example.com' || h.endsWith('.example.com') }),
        allowUrl: (u) => !u.includes('blocked.'),
      });
      assert.equal(wildRes.usedSubs, true, '--subs enabled for wildcard scope');
      assert.ok(wildRes.urls.some((u) => u.includes('api.example.com/v2/users/101')));
      assert.ok(!wildRes.urls.some((u) => u.includes('evil-oos.example.net')));
    });

    /* ---------------- Phase 1B: BishopFox/jsluice Enricher ---------------- */
    await test('Phase 1B: jsluice extracts AST methods/params, masks secrets, and feeds $0 Playbooks', async () => {
      const { runJsluiceEnricher } = require('../lib/jsluice-enricher');
      const { generatePlaybooks } = require('../lib/attack-playbooks');
      const tool = { ok: true, cmd: process.execPath, baseArgs: [path.join(MOCKS, 'jsluice.js')] };

      const res = await runJsluiceEnricher({
        tool,
        bundles: [{ url: 'https://app.example.com/static/main.js', text: 'fetch("/api/v2/profile/update",{method:"PATCH"})' }],
        apex: 'example.com',
        exactHost: false,
        validateDiscoveredHost: (h) => ({ ok: h === 'app.example.com' }),
        allowUrl: () => true,
      });
      assert.equal(res.ok, true);
      assert.equal(res.bundlesAnalyzed, 1);
      assert.deepEqual(res.endpoints, ['https://app.example.com/api/v2/profile/update']);
      assert.ok(res.points.some((p) => p.method === 'PATCH' && p.in === 'body_json' && p.param === 'role'));
      assert.ok(res.points.some((p) => p.in === 'query' && p.param === 'locale'));
      assert.equal(res.secrets.length, 1);
      assert.ok(!JSON.stringify(res.secrets).includes('AKIAIOSFODNN7EXAMPLE99'), 'raw secret must NEVER appear');

      const pb = generatePlaybooks({
        scan: { target: 'app.example.com' },
        surface: { endpoints: res.endpoints, points: res.points, liveHosts: ['app.example.com'] },
      });
      assert.ok(pb.playbooks.some((p) => p.id === 'mass-assignment-hidden-fields'), 'jsluice PATCH points unlock Mass Assignment playbook');
    });

    /* ---------------- Phase 2: TruffleHog Verified Secret Stage ---------------- */
    await test('Phase 2: trufflehog persists only verified secrets, redacts raw values, and honors exclusions', async () => {
      const { runTrufflehogStage } = require('../lib/trufflehog-stage');
      const tool = { ok: true, cmd: process.execPath, baseArgs: [path.join(MOCKS, 'trufflehog.js')] };
      const bundles = [{ url: 'https://app.example.com/assets/chunk.js', text: 'const k = "sk_live_SUPERSECRETKEYVALUE9876543210";' }];

      const res = await runTrufflehogStage({ tool, bundles, onlyVerified: true, excludedClasses: [] });
      assert.equal(res.ok, true);
      assert.equal(res.findings.length, 1, 'unverified hit must be filtered out when onlyVerified=true');
      const f = res.findings[0];
      assert.equal(f.severity, 'high');
      assert.equal(f.verified, true);
      assert.equal(f.endpoint, 'https://app.example.com/assets/chunk.js');
      assert.ok(!JSON.stringify(f).includes('SUPERSECRETKEYVALUE9876543210'), 'raw secret value must NEVER leak into finding');

      const skipped = await runTrufflehogStage({ tool, bundles, onlyVerified: true, excludedClasses: ['api_key_disclosure'] });
      assert.ok(skipped.skipped && skipped.findings.length === 0, 'program exclusion skips trufflehog cleanly');
    });

    /* ---------------- Phase 3: Bounty Target Radar ---------------- */
    await test('Phase 3: bounty-radar syncs, diffs new programs/wildcards, filters, and drafts intake', async () => {
      const radar = require('../lib/bounty-radar');
      const radarDir = path.join(tmpRoot, 'radar');

      let call = 0;
      const mockFetch = async (url) => {
        call += 1;
        if (url.includes('yeswehack')) {
          const data = call <= 2
            ? [{ id: 'acme-ywh', name: 'Acme YWH', min_bounty: 50, max_bounty: 3000, targets: { in_scope: [{ target: '*.acme.eu', type: 'web' }] } }]
            : [
                { id: 'acme-ywh', name: 'Acme YWH', min_bounty: 50, max_bounty: 3000, targets: { in_scope: [{ target: '*.acme.eu', type: 'web' }, { target: '*.api.acme.eu', type: 'web' }] } },
                { id: 'fresh-ywh', name: 'Fresh Launch', min_bounty: 100, max_bounty: 5000, targets: { in_scope: [{ target: '*.fresh.io', type: 'web' }] } },
              ];
          return { ok: true, status: 200, json: async () => data };
        }
        return { ok: true, status: 200, json: async () => [{ id: 'vdp-only', name: 'VDP Only', offers_bounties: false, targets: { in_scope: [{ target: 'vdp.org', type: 'web' }] } }] };
      };

      const s1 = await radar.syncFeeds({ platforms: ['yeswehack', 'intigriti'], fetchImpl: mockFetch, dir: radarDir });
      assert.equal(s1.ok, true);
      assert.equal(s1.totalPrograms, 2);
      assert.equal(s1.diff.hadPrevious, false);

      const s2 = await radar.syncFeeds({ platforms: ['yeswehack', 'intigriti'], fetchImpl: mockFetch, dir: radarDir });
      assert.equal(s2.ok, true);
      assert.equal(s2.diff.hadPrevious, true);
      assert.equal(s2.diff.newProgramsCount, 1);
      assert.equal(s2.diff.newWildcardsCount, 2);

      const qNew = radar.queryOpportunities({ dir: radarDir, platforms: ['yeswehack'], wildcardOnly: true, paysBounty: true, onlyNew: true });
      assert.equal(qNew.items.length, 2);
      assert.equal(qNew.items[0].slug, 'fresh-ywh', 'brand-new program sorted first');

      const draft = radar.buildIntakeDraft('yeswehack:fresh-ywh', radarDir);
      assert.ok(draft && draft.briefText.includes('*.fresh.io'));
    });

    /* ---------------- Phase 4: Interactsh OOB Poller ---------------- */
    await test('Phase 4: interactsh poller captures domain, correlates nx<hex> callback, and stops cleanly', async () => {
      const prevOobStore = process.env.NEXUS_OOB_STORE;
      process.env.NEXUS_OOB_STORE = path.join(tmpRoot, 'oob.json');
      const oobInbox = require('../lib/oob-inbox');
      const { createInteractshPoller } = require('../lib/interactsh-poller');

      const issued = oobInbox.issueToken({
        scanId: 'scan_oob_1',
        target: 'app.example.com',
        endpoint: 'https://app.example.com/api/fetch',
        param: 'url',
        artexTaskId: 19,
      });
      process.env.MOCK_INTERACTSH_NONCE = issued.token;

      const poller = createInteractshPoller({
        resolveTool: () => ({ ok: true, cmd: process.execPath, baseArgs: [path.join(MOCKS, 'interactsh-client.js')], version: 'v1.2.4' }),
        oobInbox,
      });

      const started = poller.start({ pollIntervalSec: 2 });
      assert.equal(started.ok, true);

      await new Promise((r) => setTimeout(r, 450));
      const st = poller.status();
      assert.equal(st.domain, 'c8mock1234567890ab.oast.fun');
      assert.ok(st.eventsIngested >= 1, 'poller ingested OOB callback');
      assert.ok(st.correlatedEvents >= 1, 'poller correlated nx<hex> token');

      const events = oobInbox.listEvents({ scanId: 'scan_oob_1', correlatedOnly: true });
      assert.equal(events.length, 1);
      assert.equal(events[0].correlation.endpoint, 'https://app.example.com/api/fetch');

      poller.stop();
      assert.equal(poller.status().running, false);

      delete process.env.MOCK_INTERACTSH_NONCE;
      if (prevOobStore === undefined) delete process.env.NEXUS_OOB_STORE;
      else process.env.NEXUS_OOB_STORE = prevOobStore;
    });

    /* ---------------- Phase 5: SecLists Param Merge ---------------- */
    await test('Phase 5: param-mine merges synced SecLists parameter slice within cap', () => {
      const prevSec = process.env.NEXUS_SECLISTS_PARAMS;
      const secFile = path.join(tmpRoot, 'seclists-params.json');
      fs.writeFileSync(secFile, JSON.stringify({ params: ['custom_tenant_uuid', 'x_preview_id'] }), 'utf8');
      process.env.NEXUS_SECLISTS_PARAMS = secFile;

      const paramMine = require('../lib/param-mine');
      const list = paramMine.candidates({ max: 120, groups: ['id'] });
      assert.ok(list.includes('custom_tenant_uuid'), 'synced SecLists param merged into candidate list');

      if (prevSec === undefined) delete process.env.NEXUS_SECLISTS_PARAMS;
      else process.env.NEXUS_SECLISTS_PARAMS = prevSec;
    });

    console.log(`\nGitHub integrations: ${passed} passed, ${failed} failed.`);
    if (failed > 0) process.exitCode = 1;
  } finally {
    if (prevAllowMocks === undefined) delete process.env.NEXUS_ALLOW_MOCK_TOOLS;
    else process.env.NEXUS_ALLOW_MOCK_TOOLS = prevAllowMocks;
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch (_) {}
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
