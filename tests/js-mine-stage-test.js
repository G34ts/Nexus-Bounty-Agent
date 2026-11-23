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

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  try { server.close(); } catch (_) { /* already closed */ }
  for (const suffix of ['', '-wal', '-shm']) {
    try { fs.unlinkSync(`${DB_PATH}${suffix}`); } catch (_) { /* absent */ }
  }
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err);
  try { server.close(); } catch (_) { /* already closed */ }
  process.exit(1);
});