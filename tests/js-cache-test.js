'use strict';

/**
 * JS discovery cache: reuse routes only when the resource and context match.
 *
 * Run: node tests/js-cache-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { DiscoveryCache } = require('../lib/js-cache');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-jscache-'));

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

let now = 1_000_000;
const make = (over = {}) => new DiscoveryCache({ dir: TMP, version: 'v1', scope: 'target.example|', now: () => now, ...over });

console.log('\nround trip');
const cache = make();
const url = 'https://target.example/static/app.js';
check('an empty cache is a miss', cache.get(url) === null);
check('a save succeeds', cache.save(url, {
  etag: '"abc"',
  lastModified: 'Mon, 23 Nov 2026 00:00:00 GMT',
  sha256: 'deadbeef',
  routes: ['https://target.example/a', 'https://target.example/b'],
}));
const entry = cache.get(url);
check('the entry reloads with its routes', entry && entry.routes.length === 2 && entry.etag === '"abc"');
check('the conditional request prefers the ETag', cache.conditional(url)['If-None-Match'] === '"abc"');
check('a different URL is a different key', cache.get('https://target.example/other.js') === null);

console.log('\ncontext');
const otherScope = make({ scope: 'other.example|' });
check('a different scope cannot read the entry', otherScope.get(url) === null);
const otherVersion = make({ version: 'v2' });
check('a parser version change invalidates the entry', otherVersion.get(url) === null);

console.log('\nexpiry and touch');
const short = make({ ttlMs: 1000 });
short.save(url, { routes: ['https://target.example/a'] });
now += 1500;
check('an expired entry is a miss', short.get(url) === null);
const live = make({ ttlMs: 10_000 });
live.save(url, { etag: '"v"', routes: ['https://target.example/a'] });
now += 5000;
check('touch revalidates without a new fetch', live.touch(url) === true && live.get(url) !== null);
check('touch keeps the routes', live.get(url).routes.length === 1);

console.log('\nfallbacks');
const noDir = new DiscoveryCache({ dir: null });
check('a disabled cache never throws', noDir.get(url) === null && noDir.save(url, { routes: [] }) === false);
const broken = new DiscoveryCache({ dir: path.join(TMP, 'file-not-dir') });
fs.writeFileSync(path.join(TMP, 'file-not-dir'), 'x');
check('a broken cache directory falls back', broken.save(url, { routes: [] }) === false && broken.get(url) === null);

console.log('\npruning');
const small = new DiscoveryCache({ dir: path.join(TMP, 'prune'), version: 'v1', scope: 's', maxEntries: 10 });
for (let i = 0; i < 60; i += 1) small.save(`https://t.example/${i}.js`, { routes: [] });
small.prune();
const left = fs.readdirSync(path.join(TMP, 'prune')).filter((f) => f.endsWith('.json')).length;
check('pruning keeps the configured maximum', left === 10, String(left));

console.log(`\n  ${passed} passed, ${failures.length} failed`);
fs.rmSync(TMP, { recursive: true, force: true });
process.exit(failures.length ? 1 : 0);