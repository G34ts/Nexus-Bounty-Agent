'use strict';

/**
 * Harvest scope discipline.
 *
 * Regression: the browser harvest captures the page's THIRD-PARTY traffic. On a
 * live run against www.royalarena.dk all 30 mined injection points were on
 * global.ketchcdn.com — a consent CDN the page merely loads. With no imported
 * program scope the URL gate returned true for every origin, so those points
 * were one wiring change away from being probed.
 *
 * A page loading a third party does not authorise testing it. These assertions
 * pin the apex gate for every scope mode, and pin that the surface extractor
 * cannot reintroduce an off-apex point.
 */

const fs = require('node:fs');
const path = require('node:path');
const paramSurface = require('../lib/param-surface');

const ROOT = path.join(__dirname, '..');
let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* ---- the extractor honours the gate it is given ---- */
const requests = [
  { url: 'https://www.royalarena.dk/api/consent', method: 'POST', postData: '{"code":"dk"}', contentType: 'application/json' },
  { url: 'https://global.ketchcdn.com/web/v3/consent/live_nation/get', method: 'POST', postData: '{"identities":{"x":"uuid"}}', contentType: 'application/json' },
  { url: 'https://www.google-analytics.com/g/collect?v=2&tid=G-1', method: 'GET', postData: '', contentType: '' },
];
const apex = 'www.royalarena.dk';
const inApex = (host) => host === apex || host.endsWith(`.${apex}`);
const allowUrl = (u) => { try { return inApex(new URL(u).hostname); } catch (_) { return false; } };

const gated = paramSurface.surface({ requests, allowUrl });
const origins = [...new Set(gated.points.map((p) => new URL(p.url).hostname))];
check('the extractor drops off-apex points', origins.every((h) => inApex(h)), origins.join(','));
check('the on-apex point survives', gated.points.some((p) => p.url.includes('royalarena.dk')), `${gated.points.length} points`);
check('the third-party CDN is absent', !JSON.stringify(gated).includes('ketchcdn'));
check('analytics is absent', !JSON.stringify(gated).includes('google-analytics'));

/* Without a gate the extractor keeps everything — proving the gate is what
   does the work, not an accident of the fixture. */
const ungated = paramSurface.surface({ requests });
check('without a gate third parties DO appear (the gate is load-bearing)',
  JSON.stringify(ungated).includes('ketchcdn'), `${ungated.points.length} points`);

/* ---- the server actually applies apex discipline ---- */
const src = fs.readFileSync(path.join(ROOT, 'server.js'), 'utf8');
check('allowUrl enforces apex scope', /!exactScope && apexHost && !inApexScope\(parsed\.hostname, apexHost\)/.test(src));
check('allowUrl enforces the out-of-scope list', /if \(isOutOfScope\(parsed\.hostname\)\) return false/.test(src));
check('apexHost is derived host-to-host (a URL target works)', /const apexHost = \(\(\) => \{/.test(src));
check('the apex check runs BEFORE the imported-scope check',
  src.indexOf('!inApexScope(parsed.hostname, apexHost)') < src.indexOf('scopeTargets.match(importedScope.entries, parsed.href)'));

/* The harvest must receive the gate — a gate defined and not passed is dead. */
check('net-harvest is called with allowUrl', /netHarvest\.harvest\(\{[\s\S]{0,400}allowUrl/.test(src));
check('the harvest applies the gate at capture time',
  /if \(allowUrl && !allowUrl\(url\)\) return;/.test(fs.readFileSync(path.join(ROOT, 'lib', 'net-harvest.js'), 'utf8')));

/* ---- apex semantics match the crawler's, so no new restriction is invented ---- */
check('a subdomain of the apex is in scope', inApex('api.www.royalarena.dk'));
check('the apex itself is in scope', inApex('www.royalarena.dk'));
check('a sibling registrable domain is NOT in scope', !inApex('royalarena.dk.evil.test'));
check('a suffix trick is NOT in scope', !inApex('notwww.royalarena.dk'));

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);