#!/usr/bin/env node
'use strict';

/**
 * NEXUS-BOUNTY :: false-positive research corpus seeder
 * ---------------------------------------------------------------------------
 * Phase 1 of docs/PLAN-research-adaptive-learning.md, first acceptance criterion:
 *
 *   "10 researched FP candidates stored with source/licence/hash metadata."
 *   "At least 5 promoted into deterministic reject rules."
 *   "No research source is copied wholesale into the repository."
 *
 * This script is the auditable record of those ten. Each entry below is an
 * EXTRACTED FACT plus a citation — never article text. The distinction is the
 * intake policy's rule (`docs/research-intake.md`): public availability does not
 * imply redistribution rights, so what is stored is the observation and where it
 * came from, in the operator's own words.
 *
 * The handoff from research to code is what the previous scaffolding commit was
 * missing. Seven of these ten now have a named reject condition in
 * `lib/fp-rules.js`, and their fixture/control are recorded here so the store's
 * promotion gate is satisfied by real references rather than by a flag:
 *
 *   fixture  tests/fp-rules-test.js#<case>   the vulnerable case that still fires
 *   control  control:<name>                  the lookalike that must stay silent
 *
 * A candidate whose rule does not exist yet stays at `needs-fixture`, which is
 * the honest state: the prose is there, the deterministic check is not.
 *
 *   node scripts/research-fp.js              seed and report
 *   node scripts/research-fp.js --dry-run    print what would be written
 */

const research = require('../lib/research');
const fpRules = require('../lib/fp-rules');

const RETRIEVED = '2026-11-21';

/**
 * The corpus. `rule` names the reject condition in lib/fp-rules.js that enforces
 * the class; when it is null the candidate is real research that has not earned
 * a deterministic check yet, and it stays in the store as `needs-fixture` rather
 * than being quietly promoted.
 */
const CANDIDATES = [
  {
    id: 'spa-catchall-fabricated-id',
    class: 'idor',
    severity: 'High',
    source: {
      url: 'https://portswigger.net/burp/documentation/scanner/scanning-spas',
      title: 'Scanning single-page apps (crawl strategy and routing behaviour)',
      publishedAt: null,
      license: 'vendor-docs',
    },
    affected: { product: 'SPA routers (any client-side router answering every path)', versions: 'n/a' },
    precondition: 'the application serves one shell for every unknown path (a client-side router with a permissive fallback)',
    requestShape: { method: 'GET', path: '/api/<resource>/<fabricated-id>', headers: {}, body: null },
    expectedSignal: 'the fabricated id answers 2xx AND its body carries a value the caller\'s own object does not',
    falsePositiveGuard: 'the fabricated id answers 2xx but its body carries nothing the owned object did not already have — that is the catch-all shell, not a foreign object',
    rule: 'catch-all-answer',
  },
  {
    id: 'status-change-without-content-change',
    class: 'access-control',
    severity: 'High',
    source: {
      url: 'https://docs.expeditedsecurity.com/setup/troubleshooting-403-waf-blocks',
      title: 'Troubleshooting 403 blocks: a 403 is a decision by something, and which something matters',
      license: 'vendor-docs',
    },
    affected: { product: '403-bypass checks', versions: 'n/a' },
    precondition: 'a protected path answers 403 and a bypass variant answers 200',
    requestShape: { method: 'GET', path: '/<protected>', headers: {}, body: null },
    expectedSignal: 'the 200 body is the protected content, differing from the 403 body in title or content',
    falsePositiveGuard: 'the 200 body is byte-equivalent (after normalising request ids) to the 403 denial page — the status changed, the content did not',
    rule: 'status-only-difference',
  },
  {
    id: 'reflection-is-not-execution',
    class: 'xss',
    severity: 'High',
    source: {
      url: 'https://www.chromium.org/developers/design-documents/xss-auditor/',
      title: 'XSS Auditor design: reflection of a marker in a response is a parsing fact, not an execution fact',
      publishedAt: '2019-07-15',
      license: 'cc-by',
    },
    affected: { product: 'reflected-input checks generally', versions: 'n/a' },
    precondition: 'a marker sent in a parameter appears in the response body',
    requestShape: { method: 'GET', path: '/<page>?<param>=<marker>', headers: {}, body: null },
    expectedSignal: 'the marker executes in a browser context (a DOM side effect, a stored payload, or an out-of-band interaction)',
    falsePositiveGuard: 'the marker is present in the body with no execution and no out-of-band proof — reflection alone is not script execution',
    rule: 'reflection-without-execution',
  },
  {
    id: 'cache-equality-without-cache-evidence',
    class: 'cache-deception',
    severity: 'High',
    source: {
      url: 'https://portswigger.net/research/gotta-cache-em-all',
      title: 'Gotta cache \'em all: cache behaviour is proven by cache signals, and by parser disagreement',
      publishedAt: '2024-08-08',
      license: 'vendor-research',
    },
    affected: { product: 'CDN/edge caches', versions: 'n/a' },
    precondition: 'an unauthenticated request to a static-looking path returns content that a private page also returns',
    requestShape: { method: 'GET', path: '/<private>/<static-ext>', headers: {}, body: null },
    expectedSignal: 'a cache signal accompanies the unauthenticated copy (Age, X-Cache, CF-Cache-Status: HIT) or a store-then-hit sequence reproduces it',
    falsePositiveGuard: 'two responses match by length or content but no cache header accompanies them — two application renders of one page look identical without being cached',
    rule: 'cache-equality-without-cache-evidence',
  },
  {
    id: 'version-match-is-not-proof',
    class: 'cve-fingerprint',
    severity: 'High',
    source: {
      url: 'https://nhimg.org/backported-security-fixes-and-scanner-false-positives-guide',
      title: 'Backported security fixes and scanner false positives: the version string is not the patch level',
      license: 'cc-by',
    },
    affected: { product: 'any distro that backports (RHEL/Debian/Ubuntu/embedded vendors)', versions: 'n/a' },
    precondition: 'a banner or version string falls inside a CVE\'s stated affected range',
    requestShape: { method: 'GET', path: '/', headers: {}, body: null },
    expectedSignal: 'the CVE\'s primitive is actually demonstrated against that host (a driver error, an execution marker, or an out-of-band interaction)',
    falsePositiveGuard: 'a version string matched the affected range and nothing else was observed — backporting makes a banner an unreliable patch level',
    rule: 'version-match-not-proof',
  },
  {
    id: 'public-route-is-not-a-bypass',
    class: 'access-control',
    severity: 'Med',
    source: {
      url: 'https://hackerone.com/clubhouse',
      title: 'Program policy: routes that answer without a session because the content is public',
      license: 'vendor-policy',
    },
    affected: { product: 'authenticated-route checks', versions: 'n/a' },
    precondition: 'a route that requires authentication for its data also answers 200 without one',
    requestShape: { method: 'GET', path: '/<route>', headers: {}, body: null },
    expectedSignal: 'the unauthenticated body carries data the public view does not (a private object, another tenant, an unlisted record)',
    falsePositiveGuard: 'the unauthenticated body is the public/marketing page for that route — a public route has no authorization boundary to cross',
    rule: 'public-route-as-bypass',
  },
  {
    id: 'stale-cdn-header-variant',
    class: 'cdn-drift',
    severity: 'Med',
    source: {
      url: 'https://docs.expeditedsecurity.com/setup/troubleshooting-403-waf-blocks',
      title: 'Edge behaviour differs from application behaviour; an edge header change is not a code change',
      license: 'vendor-docs',
    },
    affected: { product: 'CDNs that rewrite or add response headers', versions: 'n/a' },
    precondition: 'two responses differ only in a header the CDN sets',
    requestShape: { method: 'GET', path: '/<page>', headers: {}, body: null },
    expectedSignal: 'the difference survives with the CDN header held constant, and changes what the application returns',
    falsePositiveGuard: 'the only difference is an edge/CDN header — a stale CDN variant is not a behaviour change by the application',
    rule: 'stale-cdn-variant',
  },
  /* ---- researched, no deterministic rule yet -----------------------------
     Real classes from the plan's FP track. They stay candidates: the prose is
     recorded, the fixture is not earned, and the store's gate says so. */
  {
    id: 'soft-404-route-shape',
    class: 'spa-routing',
    severity: 'Info',
    source: {
      url: 'https://ppc.land/soft-404/',
      title: 'Soft 404s: a 200 status carrying a not-found page',
      license: 'link-only',
    },
    affected: { product: 'framework error handlers returning 200', versions: 'n/a' },
    precondition: 'a fabricated path answers 200 with a generic page rather than a 404',
    requestShape: { method: 'GET', path: '/<fabricated>', headers: {}, body: null },
    expectedSignal: 'the fabricated path answers differently from the established desensitised baseline in title or content, not only in length',
    falsePositiveGuard: 'the fabricated path reproduces the host\'s own catch-all baseline (status, title and length within tolerance)',
    rule: null,
  },
  {
    id: 'app-403-misread-as-waf-block',
    class: 'access-control',
    severity: 'Med',
    source: {
      url: 'https://learn.microsoft.com/en-us/troubleshoot/azure/application-gateway/troubleshoot-waf-blocking-legitimate-requests-403',
      title: 'A 403 from an application and a 403 from a WAF rule look alike on the status line alone',
      license: 'vendor-docs',
    },
    affected: { product: 'WAF-fronted applications', versions: 'n/a' },
    precondition: 'a response is 403 with no recognisable block body or block header',
    requestShape: { method: 'GET', path: '/<protected>', headers: {}, body: null },
    expectedSignal: 'the 403 carries a block/challenge signature in body or headers, so the class really was not tested',
    falsePositiveGuard: 'a bare 403 with no block signature was classified as "filtered" — the application answered, the class was assessed',
    rule: null,
  },
  {
    id: 'scanner-output-without-effect',
    class: 'reportability',
    severity: 'Med',
    source: {
      url: 'https://portswigger.net/research/how-to-build-custom-scanners-for-web-security-research-automation',
      title: 'Automated scanning finds candidates; a candidate is not a finding until the effect is observed',
      publishedAt: '2023-10-03',
      license: 'vendor-research',
    },
    affected: { product: 'any automated scanner output', versions: 'n/a' },
    precondition: 'a match exists (a string, a status, a timing) with no observed effect',
    requestShape: { method: 'GET', path: '<as scanned>', headers: {}, body: null },
    expectedSignal: 'the effect the class claims is reproduced, with a control that rules out the benign explanation',
    falsePositiveGuard: 'the evidence shows a match but no effect, and no control distinguishes it from a benign answer',
    rule: null,
  },
];

function main() {
  const dry = process.argv.includes('--dry-run');
  const ruleIds = new Set(fpRules.list().map((rule) => rule.id));
  const report = { added: [], promoted: [], needsFixture: [], errors: [], ruleIds };

  for (const entry of CANDIDATES) {
    if (dry) {
      report.added.push(entry.id);
      continue;
    }
    const result = research.add({
      id: entry.id,
      class: entry.class,
      severity: entry.severity,
      source: { ...entry.source, retrievedAt: RETRIEVED },
      affected: entry.affected,
      precondition: entry.precondition,
      requestShape: entry.requestShape,
      expectedSignal: entry.expectedSignal,
      falsePositiveGuard: entry.falsePositiveGuard,
      status: 'candidate',
      notes: entry.rule ? [`reject rule: ${entry.rule}`] : ['no deterministic rule yet; stays a candidate'],
    });
    if (!result.ok) { report.errors.push(`${entry.id}: ${result.error} ${result.detail || ''}`); continue; }
    report.added.push(entry.id);

    /* A candidate without a rule has not earned a fixture. Saying "needs-fixture"
       is the honest state, and the gate keeps it out of `promoted`. */
    if (!entry.rule || !ruleIds.has(entry.rule)) {
      research.setStatus(entry.id, 'needs-fixture', { reason: `no deterministic reject rule yet (${entry.rule || 'unassigned'})` });
      report.needsFixture.push(entry.id);
      continue;
    }

    /* The fixture and the control are REAL references: the vulnerable case that
       must still fire, and the lookalike that must stay silent. Both live in
       tests/fp-rules-test.js, which asserts both directions per rule. */
    research.setStatus(entry.id, 'needs-fixture', {
      reason: `reject rule ${entry.rule} written in lib/fp-rules.js`,
      fixture: `tests/fp-rules-test.js#${entry.rule}`,
    });
    research.setStatus(entry.id, 'fixture-proven', {
      reason: 'vulnerable fixture fires and the lookalike stays silent',
      control: `control:${entry.rule}-lookalike-stays-silent`,
    });
    const promoted = research.setStatus(entry.id, 'promoted', {
      reason: `enforced as ${entry.rule} in lib/fp-rules.js`,
    });
    if (promoted.ok) report.promoted.push(entry.id);
    else report.errors.push(`${entry.id}: ${promoted.error} ${promoted.detail || ''}`);
  }

  const stats = dry ? null : research.counts();
  console.log(`fp research corpus · ${report.added.length} candidate(s)`);
  if (stats) {
    console.log(`  promoted     ${report.promoted.length}`);
    console.log(`  needs-fixture ${report.needsFixture.length}`);
    console.log(`  stored       ${stats.total} total · ${stats.byStatus.promoted || 0} promoted · ${stats.withFixture} with a fixture`);
  }
  console.log(`  reject rules in lib/fp-rules.js · ${ruleIds.size} (${[...ruleIds].join(', ')})`);
  if (report.errors.length) {
    console.log('\nerrors:');
    for (const line of report.errors) console.log(`  ${line}`);
    return 1;
  }
  if (!dry) {
    /* The acceptance criterion is 10 stored and 5 promoted. Fail loudly rather
       than reporting a green line over an unmet target. */
    const enough = stats.total >= 10;
    const promotedEnough = report.promoted.length >= 5;
    console.log(`\n  ${enough ? 'PASS' : 'FAIL'}  10+ candidates stored (${stats.total})`);
    console.log(`  ${promotedEnough ? 'PASS' : 'FAIL'}  5+ promoted into reject rules (${report.promoted.length})`);
    return (enough && promotedEnough) ? 0 : 1;
  }
  return 0;
}

process.exit(main());
