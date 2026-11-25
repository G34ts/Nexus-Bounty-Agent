'use strict';

/**
 * Bidirectional Nexus <-> ARTEX intelligence tests:
 *   1. Scanner -> ARTEX: robots.txt/sitemap.xml & framework/external-API mining
 *      (lib/js-mine.js) + trait extraction/application (lib/traits.js) +
 *      enriched handoff bundle architecture guidance.
 *   2. ARTEX -> Scanner: lib/artex-feedback.js scope-guarded asset ingestion,
 *      trait extraction (`tech.stack`, `app.architecture`, `api.external_origins`,
 *      `artex.not_applicable`, `artex.covered`), and zero finding mutation.
 */

const assert = require('node:assert');
const jsMine = require('../lib/js-mine');
const traits = require('../lib/traits');
const artexClient = require('../lib/artex-client');
const artexFeedback = require('../lib/artex-feedback');

let passed = 0;
let failed = 0;

function check(name, cond, detail = '') {
  if (cond) {
    passed += 1;
    console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
  } else {
    failed += 1;
    console.error(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
  }
}

/* 1. robots.txt + sitemap.xml parsing */
const robotsSample = `
User-agent: *
Disallow: /admin/panel
Allow: /login
Sitemap: https://shop.example/sitemap.xml
`;
const robotsParsed = jsMine.extractSitemapRoutes(robotsSample, 'https://shop.example/robots.txt');
check('extractSitemapRoutes parses robots.txt Allow/Disallow and Sitemap URL',
  robotsParsed.routes.includes('https://shop.example/admin/panel')
  && robotsParsed.routes.includes('https://shop.example/login')
  && robotsParsed.sitemaps.includes('https://shop.example/sitemap.xml'));

const sitemapXml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset>
  <url><loc>https://shop.example/products</loc></url>
  <url><loc>https://shop.example/checkout</loc></url>
  <url><loc>https://shop.example/static/logo.png</loc></url>
</urlset>`;
const smParsed = jsMine.extractSitemapRoutes(sitemapXml, 'https://shop.example/sitemap.xml');
check('extractSitemapRoutes parses sitemap.xml <loc> routes and filters static image noise',
  smParsed.routes.includes('https://shop.example/products')
  && smParsed.routes.includes('https://shop.example/checkout')
  && !smParsed.routes.some((r) => r.endsWith('.png')));

/* 2. Framework & external API origin extraction */
const nuxtHtml = `
<html><body>
<script>window.__NUXT__={config:{ex_api_url:"https://api-backend.external-vendor.net/v2",base_url:"https://shop.example"}}</script>
<script src="/_nuxt/app.1234.js"></script>
</body></html>`;
const fwIntel = jsMine.extractFrameworkIntel(nuxtHtml, 'https://shop.example/');
check('extractFrameworkIntel identifies Nuxt 2 SSR, LICENSES probe, and external API origin',
  fwIntel.frameworks.includes('Nuxt 2 SSR')
  && fwIntel.externalApiOrigins.includes('https://api-backend.external-vendor.net')
  && !fwIntel.externalApiOrigins.some((o) => o.includes('shop.example'))
  && fwIntel.extraProbes.includes('https://shop.example/_nuxt/LICENSES'));

/* 3. traits.extract & traits.apply with new scanner + ARTEX traits */
const extractedTraits = traits.extract({
  scan: { id: 'scan_test_1' },
  host: 'shop.example',
  jsIntel: {
    frameworks: ['Nuxt 2 SSR'],
    externalApiOrigins: ['https://api-backend.external-vendor.net'],
    architecture: 'frontend-only-ssr (external API backend)',
  },
  egress: 'direct',
});
check('traits.extract emits tech.stack, app.architecture, and api.external_origins',
  extractedTraits.some((r) => r.trait === traits.TRAITS.TECH_STACK && r.value === 'Nuxt 2 SSR')
  && extractedTraits.some((r) => r.trait === traits.TRAITS.APP_ARCHITECTURE && /frontend-only-ssr/.test(r.value))
  && extractedTraits.some((r) => r.trait === traits.TRAITS.API_EXTERNAL_ORIGINS && r.value.includes('api-backend.external-vendor.net')));

const applied = traits.apply([
  { trait: traits.TRAITS.ARTEX_NOT_APPLICABLE, value: 'jwt-weak-secret, race-condition', expires_at: '2099-01-01T00:00:00Z' },
  { trait: traits.TRAITS.ARTEX_COVERED, value: 'cve-inventory', expires_at: '2099-01-01T00:00:00Z' },
]);
check('traits.apply turns artex.not_applicable and artex.covered into advisory order-later hints',
  applied.hints.some((h) => h.kind === 'order' && h.direction === 'later' && h.classes.includes('jwt-weak-secret'))
  && applied.hints.some((h) => h.kind === 'order' && h.direction === 'later' && h.classes.includes('cve-inventory')));

/* 4. Handoff bundle includes architecture intelligence guidance */
const bundle = artexClient.buildHandoffBundle({
  scan: { id: 'scan_1', status: 'completed' },
  target: { apex_domain: 'shop.example' },
  coverage: { headline: 'ok', gaps: { untested: ['jwt-weak-secret'], filtered: [], throttled: [] } },
  surface: { liveHosts: ['https://shop.example'], endpoints: ['https://shop.example/login'], points: [] },
  candidates: { counts: { total: 0, reportable: 0, withheld: 0 }, withheld: [] },
  architecture: {
    techStack: 'Nuxt 2 SSR',
    appArchitecture: 'frontend-only-ssr (external API backend)',
    externalApiOrigins: 'https://api-backend.external-vendor.net',
    artexNotApplicable: 'jwt-weak-secret, race-condition',
  },
});
check('buildHandoffBundle includes architecture block and step-5 dead-end guidance in goal',
  bundle.architecture && bundle.architecture.techStack === 'Nuxt 2 SSR'
  && bundle.goal.includes('Known target intelligence')
  && bundle.goal.includes('jwt-weak-secret'));

/* 5. ARTEX -> Nexus feedback parser (scope-guarded + zero finding writes) */
const fb = artexFeedback.extractFeedback({
  taskId: '11',
  targetHost: 'shop.example',
  nodesData: {
    assets: {
      40: [
        { id: '9', type: 'endpoint', label: 'GET https://shop.example/login' },
        { id: '11', type: 'endpoint', label: 'POST https://shop.example/api/cart' },
        { id: '99', type: 'endpoint', label: 'GET https://out-of-scope.evil.org/secret' },
      ],
    },
    nodes: [
      {
        kind: 'fact',
        payload: {
          summary: 'Frontend-only Nuxt 2 SSR behind Cloudflare; ex_api_url host on api-backend.external-vendor.net is out of scope.',
        },
      },
    ],
  },
  coverageData: {
    entries: [
      { risk_area: 'bfla-method-version', outcome: 'not_applicable', surface: '/api', reason: 'No Nuxt server API route' },
      { risk_area: 'cve-inventory', outcome: 'no_issue_found', surface: '/_nuxt/LICENSES', reason: 'No reachable CVE' },
    ],
  },
  allowUrl: (u) => {
    try { return new URL(u).hostname === 'shop.example'; } catch (_) { return false; }
  },
});

check('extractFeedback ingests only in-scope endpoints and skips out-of-scope hosts',
  fb.inScopeAssets.length === 2
  && fb.outOfScopeSkipped === 1
  && fb.inScopeAssets.some((a) => a.url === 'https://shop.example/login' && a.method === 'GET')
  && fb.inScopeAssets.some((a) => a.url === 'https://shop.example/api/cart' && a.method === 'POST')
  && !fb.inScopeAssets.some((a) => a.url.includes('evil.org')));

check('extractFeedback extracts tech stack, architecture, WAF, external origins, and coverage verdicts',
  fb.techStack.includes('Nuxt 2 SSR')
  && fb.techStack.includes('Cloudflare')
  && fb.architecture && fb.architecture.includes('frontend-only-ssr')
  && fb.externalOrigins.includes('https://api-backend.external-vendor.net')
  && fb.notApplicable.includes('bfla-method-version')
  && fb.covered.includes('cve-inventory'));

const fakeStore = {
  assets: [],
  traits: [],
  audits: [],
  addAsset(a) { this.assets.push(a); },
  addTrait(t) { this.traits.push(t); },
  audit(ev, d) { this.audits.push({ ev, d }); },
};
const persisted = artexFeedback.persistFeedback(fakeStore, fb, { targetId: 7 });
check('persistFeedback writes assets, traits, and audit row without touching findings',
  persisted.assetsAdded === 2
  && persisted.traitsWritten >= 5
  && fakeStore.assets.length === 2
  && fakeStore.assets[0].meta.source === 'artex'
  && fakeStore.traits.every((t) => t.confidence === 'artex-observed')
  && fakeStore.audits.length === 1 && fakeStore.audits[0].ev === 'artex.learn');

assert.strictEqual(failed, 0, `${failed} assertion(s) failed`);
console.log(`\n  ${passed} passed, ${failed} failed`);
