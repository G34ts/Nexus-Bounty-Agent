'use strict';

/**
 * NEXUS-BOUNTY :: imported scope tests
 * ---------------------------------------------------------------------------
 * A program's CSV is the authorisation boundary. What must never regress:
 *
 *   - a quoted instruction with a comma parses as one field;
 *   - asset_type is honoured when present and inferred when absent;
 *   - URL rows constrain the path, wildcard rows cover subdomains, DOMAIN rows
 *     do not (a program that wants subdomains lists a wildcard);
 *   - store listings are imported but never match a host;
 *   - enforcement fails closed, and clearing the list re-opens direct scans.
 *
 * Run: node tests/scope-csv-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-scope-'));
process.env.NEXUS_SCOPE_TARGETS = path.join(TMP, 'scope-targets.json');

const scope = require('../lib/scope-targets');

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
function assert(cond, message) {
  if (!cond) throw new Error(message || 'assertion failed');
}
function eq(actual, expected, message) {
  assert(actual === expected, `${message || 'value'}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}

/* Same shape as HackerOne's opportunities export, trimmed to the columns that
   matter, with one quoted instruction containing a comma. */
const CSV = [
  'identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,availability_requirement,confidentiality_requirement,integrity_requirement,max_severity,system_tags,created_at,updated_at',
  'https://apps.apple.com/us/app/example/id123,APPLE_STORE_APP_ID,,true,true,,,,critical,,2023-09-19 13:25:00 UTC,2023-09-19 13:25:00 UTC',
  '*.example.com,WILDCARD,,true,true,,,,critical,,2023-09-19 13:29:25 UTC,2023-09-19 13:29:25 UTC',
  'https://play.google.com/store/apps/details?id=com.example,GOOGLE_PLAY_APP_ID,,true,true,,,,critical,,2023-09-19 13:30:04 UTC,2023-09-19 13:30:04 UTC',
  'http://test.example.eu,URL,,true,true,,,,critical,,2025-08-26 07:10:14 UTC,2025-08-26 07:28:13 UTC',
  'https://portal.example.org/en/stocks,URL,"Do not test with real cards, use testnet",true,true,,,,critical,,2026-11-06 03:42:22 UTC,2026-11-06 03:42:22 UTC',
  'https://portal.example.org/en/alpha/overview/,URL,,true,true,,,,high,,2026-11-06 06:27:35 UTC,2026-11-06 06:27:35 UTC',
  'staging.example.net,DOMAIN,,false,true,,,,medium,,2026-11-06 06:29:07 UTC,2026-11-06 06:29:07 UTC',
  'https://portal.example.org/en/stocks,URL,,true,true,,,,critical,,2026-11-06 03:42:22 UTC,2026-11-06 03:42:22 UTC',
].join('\r\n');

test('quoted instructions survive a comma', () => {
  const rows = scope.parseCsv(CSV);
  eq(rows.length, 9, 'rows with header');
  eq(rows[5][2], 'Do not test with real cards, use testnet', 'quoted field');
});

test('import classifies rows and drops the duplicate', () => {
  const result = scope.importCsv(CSV, { source: 'example.csv', enforced: true });
  assert(result.ok, result.error);
  eq(result.summary.entries, 7, 'duplicate URL collapsed');
  eq(result.summary.scannable, 5, '5 scannable rows');
  eq(result.summary.unscannable, 2, '2 store listings');
  eq(result.summary.byType.URL, 3, 'URL rows');
  eq(result.summary.byType.WILDCARD, 1, 'wildcard rows');
  eq(result.summary.byType.DOMAIN, 1, 'domain rows');
});

test('host gate: DOMAIN stays exact, WILDCARD admits subdomains, URL admits its host', () => {
  assert(scope.allowsHost('staging.example.net').ok, 'DOMAIN host allowed');
  assert(!scope.allowsHost('sub.staging.example.net').ok, 'DOMAIN subdomain rejected');
  assert(scope.allowsHost('api.example.com').ok, 'WILDCARD subdomain allowed');
  assert(scope.allowsHost('test.example.eu').ok, 'URL host allowed before a path is chosen');
  assert(!scope.allowsHost('other.example.eu').ok, 'unlisted host rejected');
});

test('URL rows constrain the path, and a sibling path is out', () => {
  const doc = scope.readDoc();
  assert(scope.match(doc.entries, 'https://portal.example.org/en/stocks'), 'exact URL matches');
  assert(scope.match(doc.entries, 'https://portal.example.org/en/stocks/aapl'), 'child path matches');
  assert(!scope.match(doc.entries, 'https://portal.example.org/en/stocksx'), 'prefix must be a path boundary');
  assert(!scope.match(doc.entries, 'https://portal.example.org/en/trade'), 'sibling path does not match the URL row');
  assert(scope.match(doc.entries, 'https://www.example.com/en/trade'), 'a wildcard host still covers its paths');
});

test('wildcard covers apex and subdomains, DOMAIN does not', () => {
  const doc = scope.readDoc();
  assert(scope.match(doc.entries, 'https://api.example.com/v1'), 'subdomain under wildcard');
  assert(scope.match(doc.entries, 'https://example.com/'), 'apex under wildcard');
  assert(!scope.match(doc.entries, 'https://evil.com/'), 'outside list');
  assert(scope.match(doc.entries, 'https://staging.example.net/'), 'domain row matches itself');
  assert(!scope.match(doc.entries, 'https://api.staging.example.net/'), 'domain row is not a wildcard');
});

test('store listings never match a host', () => {
  const doc = scope.readDoc();
  const appStore = doc.entries.find((entry) => entry.type === 'APPLE_STORE_APP_ID');
  assert(appStore, 'app store row imported');
  eq(appStore.scannable, false, 'not scannable');
  assert(!scope.hostMatches(appStore, 'apps.apple.com'), 'store host is not matched');
});

test('enforcement fails closed, clearing re-opens', () => {
  assert(scope.enforced(), 'enforcement on after import');
  eq(scope.allows('https://api.example.com/v1').ok, true, 'in-scope host allowed');
  eq(scope.allows('https://evil.com/').ok, false, 'out-of-scope host rejected');
  eq(scope.allows('https://evil.com/').reason.includes('not in the imported scope'), true, 'reason names the list');

  scope.clear();
  eq(scope.enforced(), false, 'clearing disables enforcement');
  eq(scope.allows('https://evil.com/').ok, true, 'direct scans allowed again');
});

test('a CSV with nothing scannable is refused', () => {
  const onlyStores = [
    'identifier,asset_type',
    'https://apps.apple.com/us/app/x/id1,APPLE_STORE_APP_ID',
  ].join('\n');
  const result = scope.importCsv(onlyStores, {});
  eq(result.ok, false, 'import refused');
  eq(result.error, 'NO_SCANNABLE_ASSET', 'error code');
});

test('asset_type is inferred when the column is missing', () => {
  const bare = ['identifier', '*.bare.example', 'https://bare.example/path', '10.0.0.0/8'].join('\n');
  const result = scope.importCsv(bare, { dryRun: true });
  assert(result.ok, result.error);
  const byType = result.doc.entries.map((entry) => entry.type).sort();
  eq(byType.join(','), 'CIDR,URL,WILDCARD', 'inferred types');
});

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);