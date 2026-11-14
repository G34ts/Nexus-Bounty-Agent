'use strict';

/**
 * JavaScript endpoint mining.
 *
 * Two kinds of assertion here, and the second matters more:
 *
 *   1. It finds routes that a crawler cannot see - quoted paths, route tables,
 *      fetch() arguments, lazy chunks, source-map contents.
 *   2. It does NOT emit things that are not routes. A half-resolved template
 *      literal, a content hash, an image path, a prose sentence containing a
 *      slash. A bad extraction does not create a false finding, it wastes the
 *      scan budget and pollutes the endpoint list, which is the failure mode
 *      that makes mined paths worse than no paths.
 */

const assert = require('node:assert');
const jsMine = require('../lib/js-mine');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

console.log('\npath extraction - must find');

const bundle = `
  const routes = [{ path: '/dashboard', component: Home }, { path: '/admin/users', component: U }];
  fetch('/api/v1/users');
  axios.post('/api/v1/auth/login', body);
  $.get('/api/legacy/report');
  const cdn = 'https://api.example.com/v2/items';
  const rel = 'api/v2/orders';
  http.open('GET', '/internal/health');
`;
const paths = jsMine.extractPaths(bundle);
const has = (p) => paths.includes(p);

check('a quoted path is found', has('/dashboard'), paths.join(' '));
check('a route-table path is found', has('/admin/users'));
check('a fetch argument is found', has('/api/v1/users'));
check('an axios argument is found', has('/api/v1/auth/login'));
check('a jQuery argument is found', has('/api/legacy/report'));
check('a path with no leading slash is normalised', has('/api/v2/orders'));
check('an .open() argument is found', has('/internal/health'));
check('no duplicates', new Set(paths).size === paths.length);

console.log('\npath extraction - must NOT find');

const noisy = `
  const img = '/assets/img/logo.png';
  const hash = '/a3f5c9d1e2b4f6a8c0d2e4f6a8b0c2d4';
  const tpl = '/api/user/\${id}/profile';
  const css = '/static/app.css';
  const seg = '/${'x'.repeat(120)}';
  const n = '/42';
`;
const noisyPaths = jsMine.extractPaths(noisy);
const hasN = (p) => noisyPaths.includes(p);

check('an image path is rejected', !hasN('/assets/img/logo.png'), noisyPaths.join(' '));
check('a content hash is rejected', !noisyPaths.some((p) => /^\/[0-9a-f]{32,}$/.test(p)));
check('a template literal is rejected', !noisyPaths.some((p) => p.includes('${')));
check('a stylesheet is rejected', !hasN('/static/app.css'));
check('an over-long segment is rejected', !noisyPaths.some((p) => p.length > 300));
check('a bare number is rejected', !hasN('/42'));

console.log('\nquery strings and fragments');

const q = jsMine.extractPaths("fetch('/api/search?q=1#top'); const x = '/api/list?page=2';");
check('a query string is stripped', q.includes('/api/search') && !q.some((p) => p.includes('?')));
check('a fragment is stripped', q.includes('/api/search') && !q.some((p) => p.includes('#')));
check('a second path is still found', q.includes('/api/list'));

console.log('\nURL extraction');

const urls = jsMine.extractUrls("const a='https://api.example.com/v1'; const b='http://internal.example.net:8080/admin';");
check('an absolute URL is found', urls.some((u) => u.includes('api.example.com/v1')));
check('a port survives', urls.some((u) => u.includes(':8080')));
check('a path survives', urls.some((u) => u.includes('/admin')));
check('a non-URL is not emitted', jsMine.extractUrls('no urls here').length === 0);

console.log('\nscript discovery');

const html = `
  <script src="/static/js/main.js"></script>
  <script src="https://cdn.example.com/vendor.js"></script>
  <link rel="preload" href="/static/js/chunk-1.js">
`;
const scripts = jsMine.scriptUrls(html, 'https://app.example.com/page');
check('a relative script is resolved', scripts.includes('https://app.example.com/static/js/main.js'), scripts.join(' '));
check('an absolute script is kept', scripts.some((s) => s.startsWith('https://cdn.example.com/vendor.js')));
check('a preloaded chunk is found', scripts.some((s) => s.includes('chunk-1.js')));
check('data: URLs are skipped', jsMine.scriptUrls('<script src="data:text/js,x">', 'https://a.example/').length === 0);
check('relative resolution uses the page URL', scripts.every((s) => s.startsWith('http')));

console.log('\nsource maps');

check('an explicit sourceMappingURL wins',
  jsMine.sourceMapFor('//# sourceMappingURL=main.js.map', 'https://a.example/static/main.js') === 'https://a.example/static/main.js.map');
check('a conventional .map is guessed',
  jsMine.sourceMapFor('var x=1', 'https://a.example/static/app.js') === 'https://a.example/static/app.js.map');
check('a non-js URL is not guessed',
  jsMine.sourceMapFor('var x=1', 'https://a.example/static/app.css') === null);
check('an absolute sourceMappingURL is honoured',
  jsMine.sourceMapFor('//# sourceMappingURL=https://cdn.example/x.map', 'https://a.example/a.js') === 'https://cdn.example/x.map');

const mapDoc = JSON.stringify({
  version: 3,
  sources: ['webpack:///src/routes.ts', 'webpack:///src/api.ts'],
  sourcesContent: ['export const routes = ["/admin/panel"];', 'fetch("/api/internal/users")'],
});
const parsedMap = jsMine.sourcesFromMap(mapDoc);
check('sources are read', parsedMap.sources.length === 2, parsedMap.sources.join(','));
check('sourcesContent is read', parsedMap.contents.length === 2);
check('original source yields paths', jsMine.extractPaths(parsedMap.contents.join('\n')).includes('/admin/panel'));
check('original source yields API paths', jsMine.extractPaths(parsedMap.contents.join('\n')).includes('/api/internal/users'));

console.log('\nsource map guards');

check('invalid JSON yields nothing', jsMine.sourcesFromMap('<html>404</html>').sources.length === 0);
check('a map without sourcesContent still names sources',
  jsMine.sourcesFromMap(JSON.stringify({ sources: ['a.ts'] })).sources.length === 1);
check('an HTML error page is not a map', jsMine.looksLikeMap('<html><body>Not Found</body></html>') === false);
check('a real map is recognised', jsMine.looksLikeMap(mapDoc) === true);
check('empty input is handled', jsMine.looksLikeMap('') === false);

console.log('\nlimits');

const huge = Array.from({ length: 2000 }, (_, i) => `const p${i} = '/api/route/${i}';`).join('\n');
const big = jsMine.extractPaths(huge, { limit: 50 });
check('the limit is honoured', big.length <= 50, `${big.length} paths`);
check('the limit default is bounded', jsMine.extractPaths(huge).length <= 800);

check('empty input yields no paths', jsMine.extractPaths('').length === 0);
check('null is tolerated', jsMine.extractPaths(null).length === 0);

console.log(`\n  ${passed} passed, ${failures.length} failed`);
if (failures.length) process.exit(1);