'use strict';

/**
 * The JS-mining stage, exercised end-to-end with a stubbed fetch.
 *
 * The handoff recorded that all three runs which reached Nuclei still logged
 * `ERR_INVALID_URL` in JS mining after the earlier `sourceMapFor()` guard. The
 * guard was real but the throw moved: the candidate list is built as URL
 * strings (`scriptCandidates.push(entry.url)`), then the page loop reads
 * `entry.url` off those strings, so `fetch(undefined)` fails with
 * ERR_INVALID_URL before a single request leaves the process.
 *
 * This file pins the contract at the stage boundary:
 *   - the page URL is fetched as a URL, never as `undefined`
 *   - a route inside a same-origin bundle reaches `result.paths`
 *   - a third-party bundle is never mined
 *   - `live` entries may be strings or `{ url }` rows (the normaliser claims both)
 *
 * A stubbed fetch is deliberate: no target is contacted, and the assertion is
 * on the requested URL - the value that was wrong.
 */

const path = require('node:path');
const os = require('node:os');
const fs = require('node:fs');

process.env.PORT = '0';
const DB_PATH = path.join(os.tmpdir(), `nexus-jsmine-${process.pid}.db`);
process.env.NEXUS_DB_PATH = DB_PATH;
const CACHE_DIR = path.join(os.tmpdir(), `nexus-jsmine-cache-${process.pid}`);
process.env.NEXUS_JS_CACHE_DIR = CACHE_DIR;

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const { mineJsEndpoints, server } = require('../server');

const HTML = '<html><head><script src="/static/app.js"></script>' +
  '<script src="https://cdn.thirdparty.test/vendor.js"></script></head><body></body></html>';
const BUNDLE = 'fetch("/api/v1/orders"); const r = [{ path: "/admin/users" }];';
const VENDOR = 'fetch("/vendor-only/route");';
const HTML_MANY = '<html><head>' +
  [1, 2, 3, 4, 5].map((n) => `<script src="/static/app${n}.js"></script>`).join('') +
  '</head><body></body></html>';
const HUGE = 'x'.repeat(6_000_001);

function stubFetch() {
  const calls = [];
  global.fetch = async (url) => {
    const requested = String(url);
    calls.push(requested);
    if (requested === 'https://target.example/') {
      return { ok: true, status: 200, text: async () => HTML };
    }
    if (requested === 'https://target.example/static/app.js') {
      return { ok: true, status: 200, text: async () => BUNDLE };
    }
    if (requested === 'https://cdn.thirdparty.test/vendor.js') {
      return { ok: true, status: 200, text: async () => VENDOR };
    }
    if (requested === 'https://target.example/many') {
      return { ok: true, status: 200, text: async () => HTML_MANY };
    }
    if (requested === 'https://target.example/redirect-page') {
      return {
        ok: false,
        status: 302,
        headers: { get: (name) => (String(name).toLowerCase() === 'location' ? '/real-page' : null) },
        text: async () => '',
      };
    }
    if (requested === 'https://target.example/real-page') {
      return { ok: true, status: 200, text: async () => HTML };
    }
    if (requested === 'https://target.example/offsite') {
      return {
        ok: false,
        status: 302,
        headers: { get: (name) => (String(name).toLowerCase() === 'location' ? 'https://evil.example/landing' : null) },
        text: async () => '',
      };
    }
    if (requested === 'https://target.example/huge') {
      return { ok: true, status: 200, text: async () => HUGE };
    }
    const bundle = /^https:\/\/target\.example\/static\/app([1-5])\.js$/.exec(requested);
    if (bundle) {
      return { ok: true, status: 200, text: async () => `fetch("/many/route-${bundle[1]}");` };
    }
    return { ok: false, status: 404, text: async () => '' };
  };
  return calls;
}

(async () => {
  /* Case 1: the shape the pipeline actually passes - objects with .url. */
  let calls = stubFetch();
  let result = await mineJsEndpoints(
    { id: 'scan_test' },
    [{ url: 'https://target.example/' }],
    'target.example',
    null,
    { jsMineScripts: 4 },
    () => true,
  );
  console.log('\ncase 1 - object rows');
  check('page fetched by URL, not undefined', calls[0] === 'https://target.example/', JSON.stringify(calls.slice(0, 2)));
  check('no request for the literal string "undefined"', !calls.some((u) => u === 'undefined'));
  check('page counted as read', result.scripts >= 1, `scripts=${result.scripts}`);
  check('bundle fetched', calls.includes('https://target.example/static/app.js'), JSON.stringify(calls));
  check('route from the bundle is mined',
    result.paths.includes('https://target.example/api/v1/orders'), JSON.stringify(result.paths));
  check('route-table path is mined',
    result.paths.includes('https://target.example/admin/users'), JSON.stringify(result.paths));
  check('third-party bundle never fetched',
    !calls.includes('https://cdn.thirdparty.test/vendor.js'), JSON.stringify(calls));
  check('third-party route never mined',
    !result.paths.some((p) => /vendor-only/.test(p)), JSON.stringify(result.paths));

  /* Case 2: bare strings. candidatesIn() claims to accept them, so the loop
     that consumes the candidates must accept them too. */
  calls = stubFetch();
  result = await mineJsEndpoints(
    { id: 'scan_test' },
    ['https://target.example/'],
    'target.example',
    null,
    { jsMineScripts: 4 },
    () => true,
  );
  console.log('\ncase 2 - string rows');
  check('string row is fetched', calls[0] === 'https://target.example/', JSON.stringify(calls.slice(0, 2)));
  check('string row still yields routes',
    result.paths.includes('https://target.example/api/v1/orders'), JSON.stringify(result.paths));

  /* Case 3: the scope gate is the caller's. A path the gate refuses must not
     reach result.paths even when the bundle names it. */
  calls = stubFetch();
  result = await mineJsEndpoints(
    { id: 'scan_test' },
    [{ url: 'https://target.example/' }],
    'target.example',
    null,
    { jsMineScripts: 4 },
    (url) => !/admin/.test(String(url)),
  );
  console.log('\ncase 3 - caller gate is honoured');
  check('allowed route kept',
    result.paths.includes('https://target.example/api/v1/orders'), JSON.stringify(result.paths));
  check('refused route dropped',
    !result.paths.some((p) => /admin\/users/.test(p)), JSON.stringify(result.paths));

  /* Case 4: the cap is checked before the next bundle, not after reading it. */
  calls = stubFetch();
  result = await mineJsEndpoints(
    { id: 'scan_test' },
    [{ url: 'https://target.example/many' }],
    'target.example',
    null,
    { jsMineScripts: 2 },
    () => true,
  );
  console.log('\ncase 4 - script cap');
  check('the page counts as one source', result.pages === 1, `pages=${result.pages}`);
  check('exactly one bundle fills the cap', result.bundles === 1, `bundles=${result.bundles}`);
  check('the second bundle is never requested', !calls.includes('https://target.example/static/app2.js'), JSON.stringify(calls));
  check('requests and scripts stay within the cap',
    result.scripts === 2 && result.requests <= result.budget.limitRequests,
    JSON.stringify(result.budget));
  check('the budget snapshot is part of the result', Boolean(result.budget && result.budget.limitRequests));

  /* Case 5: a body above the per-response cap is refused while reading. */
  calls = stubFetch();
  result = await mineJsEndpoints(
    { id: 'scan_test' },
    [{ url: 'https://target.example/huge' }],
    'target.example',
    null,
    { jsMineScripts: 4 },
    () => true,
  );
  console.log('\ncase 5 - oversized response');
  check('no route is mined from a refused body', result.paths.length === 0, JSON.stringify(result.paths));
  check('the error names the byte cap', /response above/.test(result.errors || ''), result.errors);
  check('the page is not counted as read', result.pages === 0, `pages=${result.pages}`);

  /* Case 6: a same-scope redirect is followed, and routes resolve against the
     verified final URL. */
  calls = stubFetch();
  result = await mineJsEndpoints(
    { id: 'scan_test' },
    [{ url: 'https://target.example/redirect-page' }],
    'target.example',
    null,
    { jsMineScripts: 4 },
    (u) => new URL(u).hostname === 'target.example',
  );
  console.log('\ncase 6 - in-scope redirect');
  check('the redirect target is requested', calls.includes('https://target.example/real-page'), JSON.stringify(calls));
  check('the final page is mined', result.paths.includes('https://target.example/api/v1/orders'), JSON.stringify(result.paths));
  check('both hops are charged to the budget', result.requests >= 2, String(result.requests));

  /* Case 7: an off-scope redirect is refused before its destination is contacted. */
  calls = stubFetch();
  result = await mineJsEndpoints(
    { id: 'scan_test' },
    [{ url: 'https://target.example/offsite' }],
    'target.example',
    null,
    { jsMineScripts: 4 },
    (u) => new URL(u).hostname === 'target.example',
  );
  console.log('\ncase 7 - off-scope redirect');
  check('the out-of-scope destination is never requested', !calls.includes('https://evil.example/landing'), JSON.stringify(calls));
  check('nothing is mined from the refused hop', result.paths.length === 0);
  check('the refusal is recorded', /scope: refused/.test(result.errors || ''), result.errors);

  /* Case 8: an unchanged resource answers 304 and its routes are reused from
     the cache, with the scope gate re-applied. */
  console.log('\ncase 8 - conditional revalidation');
  const cacheHtml = '<html><head><script>fetch("/inline/route");</script>' +
    '<script src="/static/cacheable.js"></script></head><body></body></html>';
  const seenHeaders = [];
  global.fetch = async (url, opts = {}) => {
    const requested = String(url);
    const headers = opts.headers || {};
    seenHeaders.push({ url: requested, inm: headers['If-None-Match'] || null });
    const h = (obj) => ({ get: (name) => obj[String(name).toLowerCase()] || null });
    if (requested === 'https://target.example/cache-page') {
      if (headers['If-None-Match'] === '"page-1"') {
        return { ok: false, status: 304, headers: h({ etag: '"page-1"' }), text: async () => '' };
      }
      return { ok: true, status: 200, headers: h({ etag: '"page-1"' }), text: async () => cacheHtml };
    }
    if (requested === 'https://target.example/static/cacheable.js') {
      return { ok: true, status: 200, headers: h({ etag: '"bundle-1"' }), text: async () => 'fetch("/bundle/route");' };
    }
    return { ok: false, status: 404, headers: h({}), text: async () => '' };
  };
  const first = await mineJsEndpoints({ id: 'scan_test' }, [{ url: 'https://target.example/cache-page' }],
    'target.example', null, { jsMineScripts: 4 }, () => true);
  check('the first pass mines the inline route', first.paths.includes('https://target.example/inline/route'), JSON.stringify(first.paths));
  check('the first pass mines the bundle route', first.paths.includes('https://target.example/bundle/route'), JSON.stringify(first.paths));

  seenHeaders.length = 0;
  const second = await mineJsEndpoints({ id: 'scan_test' }, [{ url: 'https://target.example/cache-page' }],
    'target.example', null, { jsMineScripts: 4 }, () => true);
  check('the second pass sends a conditional request',
    seenHeaders.some((row) => row.url === 'https://target.example/cache-page' && row.inm === '"page-1"'), JSON.stringify(seenHeaders));
  check('the cached routes are reused', second.paths.includes('https://target.example/inline/route'), JSON.stringify(second.paths));
  check('the cached route is counted', second.cached >= 1, String(second.cached));
  check('the bundle is not refetched when the page is unchanged',
    !seenHeaders.some((row) => row.url === 'https://target.example/static/cacheable.js'), JSON.stringify(seenHeaders));
  check('no route from the cached bundle leaks in without revalidation',
    !second.paths.includes('https://target.example/bundle/route'), JSON.stringify(second.paths));

  /* Case 9: the shared pacer is consulted before each fetch and told what came
     back, so the library stage sees the same host cooldown. */
  calls = stubFetch();
  const paced = {
    beforeCalls: [],
    notes: [],
    async before(host) { this.beforeCalls.push(host); return 0; },
    note(host, info) { this.notes.push({ host, ...info }); },
  };
  result = await mineJsEndpoints(
    { id: 'scan_test' },
    [{ url: 'https://target.example/' }],
    'target.example',
    null,
    { jsMineScripts: 4, hostPacer: paced },
    () => true,
  );
  console.log('\ncase 9 - pacing hooks');
  check('before() sees the page host', paced.beforeCalls.includes('target.example'), JSON.stringify(paced.beforeCalls));
  check('note() records the response class', paced.notes.some((row) => row.status === 200), JSON.stringify(paced.notes));

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  try { server.close(); } catch (_) { /* already closed */ }
  for (const suffix of ['', '-wal', '-shm']) {
    try { fs.unlinkSync(`${DB_PATH}${suffix}`); } catch (_) { /* absent */ }
  }
  try { fs.rmSync(CACHE_DIR, { recursive: true, force: true }); } catch (_) { /* absent */ }
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err);
  try { server.close(); } catch (_) { /* already closed */ }
  process.exit(1);
});