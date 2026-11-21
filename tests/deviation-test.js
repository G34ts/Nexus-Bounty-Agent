'use strict';

/**
 * NEXUS-BOUNTY :: deviation ranking — the hidden route, and the two ways it
 * could become a false-positive machine
 * ---------------------------------------------------------------------------
 * Phase 4 of docs/PLAN-research-adaptive-learning.md. The ranking in server.js
 * scores a URL by what its NAME looks like; this scores it by how it differs
 * from its siblings. Two failure modes are worth pinning, and they pull in
 * opposite directions:
 *
 *   1. It must actually find the interesting route hidden under a non-hot name.
 *      A lab fixture hides it there, and the name-based score deprioritises it.
 *   2. It must NOT promote anything to a finding, and must NOT drop coverage.
 *      Deviation is a priority. Every endpoint comes back, and a catch-all
 *      fixture (where every sibling looks identical) produces no deviation.
 *
 * Run: node tests/deviation-test.js
 */

const deviation = require('../lib/deviation');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

/* A stand-in for server.js's own endpointTemplate, used only to prove the
   injected normaliser is respected. Behaviour must match on these fixtures. */
const templateOf = deviation.defaultTemplateOf;

console.log('\nsibling grouping');

check('numeric ids collapse into one template',
  templateOf('https://a.test/api/orders/123') === templateOf('https://a.test/api/orders/456'),
  `${templateOf('https://a.test/api/orders/123')} vs ${templateOf('https://a.test/api/orders/456')}`);
check('a uuid path segment collapses', /:uuid/.test(templateOf('https://a.test/o/9f8b1c2d-1111-2222-3333-444455556666')));
check('a prefixed id collapses', /:n/.test(templateOf('https://a.test/invoice-88213')));
check('two siblings share a parent group',
  deviation.parentOf('https://a.test/api/orders/123', templateOf) === deviation.parentOf('https://a.test/api/orders/456', templateOf));
check('a different path is a different parent',
  deviation.parentOf('https://a.test/api/orders/123', templateOf) !== deviation.parentOf('https://a.test/api/users/123', templateOf));

console.log('\nthe hidden route: a non-hot name that stands out');

/* The lab case. `/api/orders/123` and `/api/orders/456` are the norm: 200, JSON,
   same shape. `/api/orders/888?export=csv` is the odd one - a parameter no
   sibling takes, a different content type, and a body a different size. Nothing
   in its path is a "hot segment". */
const LAB = [
  'https://shop.test/api/orders/123',
  'https://shop.test/api/orders/456',
  'https://shop.test/api/orders/789',
  'https://shop.test/api/orders/888?export=csv',
];
const labObs = {
  'https://shop.test/api/orders/123': { status: 200, contentType: 'application/json', bodyLength: 420 },
  'https://shop.test/api/orders/456': { status: 200, contentType: 'application/json', bodyLength: 431 },
  'https://shop.test/api/orders/789': { status: 200, contentType: 'application/json', bodyLength: 415 },
  'https://shop.test/api/orders/888?export=csv': { status: 200, contentType: 'text/csv', bodyLength: 91_000 },
};
const lab = deviation.score(LAB, { templateOf, observations: labObs });
const labTop = lab.rows[0];

check('the odd sibling ranks first', labTop.url.includes('888'), labTop.url);
check('its basis names the parameter no sibling takes',
  labTop.features.some((f) => /parameter "export"/.test(f)), labTop.features.join(' | '));
check('its basis names the unique content type',
  labTop.features.some((f) => /text\/csv/.test(f)), labTop.features.join(' | '));
check('the ordinary siblings score lower', labTop.deviation > (lab.rows[1]?.deviation || 0),
  `${labTop.deviation} vs ${lab.rows[1]?.deviation}`);
check('a group of siblings is reported as one group', lab.groups.length === 1, JSON.stringify(lab.groups));

console.log('\ncoverage is never reduced');

check('every scorable endpoint is returned', lab.rows.length === 4, `${lab.rows.length} of 4`);
check('an ordinary endpoint still comes back with a score of 0 or a flagged reason',
  lab.rows.every((row) => typeof row.deviation === 'number'));

console.log('\nthe catch-all fixture produces no deviation');

/* Every path answers identically: one router, one page. A deviation ranker that
   invented signal here would hand a false positive straight to a detector. */
const CATCH_ALL = [
  'https://spa.test/dashboard',
  'https://spa.test/settings',
  'https://spa.test/reports',
  'https://spa.test/whatever',
];
const catchObs = Object.fromEntries(CATCH_ALL.map((url) => [url, { status: 200, contentType: 'text/html', bodyLength: 1200 }]));
const catchAll = deviation.score(CATCH_ALL, { templateOf, observations: catchObs });
check('identical siblings all score the same',
  new Set(catchAll.rows.map((row) => row.deviation)).size === 1,
  catchAll.rows.map((row) => row.deviation).join(','));
check('no parameter is attributed to a sibling that has none',
  catchAll.rows.every((row) => !row.features.some((f) => /parameter/.test(f))));

console.log('\nauth mismatch is the strongest structural tell');

const AUTH = [
  'https://app.test/admin/users',
  'https://app.test/admin/roles',
  'https://app.test/admin/audit',
];
const authObs = {
  'https://app.test/admin/users': { status: 403, contentType: 'text/html', bodyLength: 220, authRequired: true },
  'https://app.test/admin/roles': { status: 403, contentType: 'text/html', bodyLength: 225, authRequired: true },
  'https://app.test/admin/audit': { status: 200, contentType: 'text/html', bodyLength: 8400, authRequired: true },
};
const auth = deviation.score(AUTH, { templateOf, observations: authObs });
check('the sibling that answers where the others refuse ranks first',
  auth.rows[0].url.endsWith('/audit'), auth.rows[0].url);
check('its basis names the status only it answers', auth.rows[0].features.some((f) => /only sibling answering 200/.test(f)),
  auth.rows[0].features.join(' | '));

console.log('\nbody-only parameters count (the SPA case)');

/* The whole point on a single-page app: the parameter is in a POST body and
   never appears in the URL, so a query-only view sees nothing. Two real siblings
   under one parent, one of which takes a body parameter. */
const SPA = [
  'https://api.test/v1/graphql',
  'https://api.test/v1/orders',
  'https://api.test/v1/users',
];
const spa = deviation.score(SPA, {
  templateOf,
  extraParams: { 'https://api.test/v1/graphql': ['operationname', 'tenantid'] },
});
check('a body-only parameter is seen as a rare-vs-absent difference',
  spa.rows.some((row) => row.features.some((f) => /parameter/.test(f))),
  spa.rows.map((r) => `${r.url}:${r.features.join('|')}`).join(' ; '));
check('and the endpoint that takes it ranks first', spa.rows[0].url.endsWith('/graphql'), spa.rows[0].url);

console.log('\nnoise is excluded before scoring');

check('a cache-buster is not a rare parameter', (() => {
  const rows = deviation.score([
    'https://a.test/p/1?_gl=1',
    'https://a.test/p/2',
    'https://a.test/p/3',
  ], { templateOf });
  return rows.rows.every((row) => !row.features.some((f) => /_gl/.test(f)));
})());
check('static assets are not scored', deviation.score(['https://a.test/app.js', 'https://a.test/a.css'], { templateOf }).rows.length === 0);
check('challenge paths are not scored', deviation.score(['https://a.test/cdn-cgi/challenge-platform/x'], { templateOf }).rows.length === 0);
check('scorable() accepts a normal endpoint', deviation.scorable('https://a.test/api/orders/1') === true);
check('scorable() refuses a non-http scheme', deviation.scorable('ws://a.test/socket') === false);

console.log('\ngraph degree adds priority');

const graph = deviation.score(
  ['https://a.test/page/1', 'https://a.test/page/2', 'https://a.test/page/3'],
  {
    templateOf,
    edges: [
      { from_value: 'https://a.test/', to_value: 'https://a.test/page/3' },
      { from_value: 'https://a.test/dash', to_value: 'https://a.test/page/3' },
    ],
  },
);
check('a node many pages call is rewarded', graph.rows[0].url.endsWith('/page/3'), graph.rows[0].url);
check('and its basis says so', graph.rows[0].features.some((f) => /called from 2/.test(f)), graph.rows[0].features.join(' | '));

console.log('\nper-group influence is capped');

/* A 500-member id family with one wild outlier must not take over the budget. */
const BIG = [];
const bigObs = {};
for (let i = 0; i < 500; i += 1) {
  const url = `https://big.test/item/${i}`;
  BIG.push(url);
  bigObs[url] = { status: 200, contentType: 'application/json', bodyLength: 300 };
}
BIG.push('https://big.test/item/999?debug=1');
bigObs['https://big.test/item/999?debug=1'] = { status: 200, contentType: 'text/html', bodyLength: 90_000 };
const big = deviation.score(BIG, { templateOf, observations: bigObs, perGroupCap: 3 });
check('no single group exceeds the cap', big.rows.every((row) => row.deviation <= 3.0001),
  String(Math.max(...big.rows.map((r) => r.deviation))));
check('the outlier is still the top of its group', big.rows[0].url.includes('999'), big.rows[0].url);
check('damping is recorded so a reviewer can see it', big.rows[0].damped === true && big.rows[0].rawDeviation > 3,
  `${big.rows[0].rawDeviation} -> ${big.rows[0].deviation}`);

console.log('\nthe output states what it is not');

check('the basis says deviation is not proof', /never proof/.test(lab.basis), lab.basis);
check('a lone endpoint is not promoted for being alone', (() => {
  const rows = deviation.score(['https://solo.test/only/path'], { templateOf });
  return rows.rows[0].deviation === 0 || rows.rows[0].features.every((f) => !/sibling/.test(f));
})());

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
