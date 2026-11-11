'use strict';

/**
 * NEXUS-BOUNTY :: library stage target selection + false-positive controls
 * ---------------------------------------------------------------------------
 * The library stage fills a template's `path` and `param` from a discovered
 * endpoint, which is where a scan's findings are won or lost. Three properties
 * matter, each of which was wrong at some point:
 *
 *   1. an injection template is pointed at a parameter its class can use
 *      (`?id=` for SQLi), not at whatever query string came first;
 *   2. a template whose `value` is the payload keeps its own default, so
 *      auto-fill cannot overwrite the exploit;
 *   3. a template that reports "clean" says so for the right reason - the CRLF
 *      check must not call a reflecting page a response split.
 *
 * Run: node tests/library-select-test.js
 */

const { spawn } = require('node:child_process');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const PORT = Number(process.env.LIBRARY_SELECT_PORT || 8191);
const BASE = `http://127.0.0.1:${PORT}`;
const LAB = path.join(__dirname, 'lab-server.js');

const library = require('../lib/library-stage');
const registry = require('../lib/scripts/registry');
const familyScripts = require('../lib/scripts/family-scripts');
const engine = require('../lib/scripts/engine');

const results = [];
let failures = 0;
function ok(name, detail = '') {
  results.push('PASS');
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
}
function fail(name, detail = '') {
  failures += 1;
  results.push('FAIL');
  console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
}
function assert(name, cond, detail) {
  cond ? ok(name, detail) : fail(name, detail);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function startLab() {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [LAB, String(PORT)], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`lab did not start: ${output.slice(0, 400)}`));
    }, 8000);
    child.stdout.on('data', (chunk) => {
      output += chunk.toString();
      if (output.includes('lab listening')) { clearTimeout(timer); resolve(child); }
    });
    child.stderr.on('data', (chunk) => { output += chunk.toString(); });
  });
}

/* A crawl artifact of the shape a real run produces: mostly parameterless
   paths, one pagination cursor, one id, one file, one redirect, one url. */
const CRAWL = [
  'https://t.example/',
  'https://t.example/static/app.js',
  'https://t.example/api/v1/orders?page=2&sort=asc',
  'https://t.example/product?id=17',
  'https://t.example/download?file=report.pdf',
  'https://t.example/go?next=/home',
  'https://t.example/img?url=https://cdn.example/a.png',
  'https://t.example/search?q=phone',
];

function targetFor(id) {
  const template = registry.get(id);
  const chosen = library.chooseTarget(CRAWL, template, familyScripts);
  const params = library.buildParams(template, chosen.endpoint, chosen.param);
  return { template, chosen, params };
}

(async () => {
  console.log('\nlibrary · target selection\n');

  /* ------------------------------- selection ------------------------------ */

  const sqli = targetFor('sqli-error');
  assert('sqli is pointed at an identifier parameter, not a sort cursor',
    sqli.params.param === 'id' || sqli.params.param === 'product',
    `${sqli.chosen.endpoint.replace('https://t.example', '')} param=${sqli.params.param}`);
  assert('sqli keeps the discovered value so the parameter stays id-shaped',
    /^\d+$/.test(String(sqli.params.value)),
    `value=${sqli.params.value}`);

  /* Before the tier split, `?next=` ranked strong for SSRF (it is in the SSRF
     vocabulary) and the SSRF probe was aimed at a redirect handler, reported a
     clean negative, and never touched the real fetch parameter. */
  const ssrfAny = targetFor('ssrf-internal');
  assert('ssrf prefers a fetch parameter over a redirect parameter',
    ssrfAny.params.param === 'url',
    `endpoint=${ssrfAny.chosen.endpoint.replace('https://t.example', '')} param=${ssrfAny.params.param}`);

  const ssrfOnlyNext = library.chooseTarget(
    ['https://t.example/go?next=/home'], registry.get('ssrf-internal'), familyScripts,
  );
  assert('ssrf still tests a weak match rather than skipping the class',
    ssrfOnlyNext.param === 'next',
    `param=${ssrfOnlyNext.param}`);

  const lfi = targetFor('lfi-traversal');
  assert('lfi is pointed at a file/page parameter',
    ['file', 'page', 'path'].includes(lfi.params.param),
    `param=${lfi.params.param}`);

  const redirect = targetFor('open-redirect');
  assert('open redirect is pointed at a URL-ish parameter',
    ['next', 'url', 'redirect', 'return'].includes(redirect.params.param),
    `param=${redirect.params.param}`);

  const ssrf = targetFor('ssrf-internal');
  assert('ssrf is pointed at a url parameter',
    ssrf.params.param === 'url',
    `param=${ssrf.params.param}`);

  const xss = targetFor('xss-reflect');
  assert('xss is pointed at a query parameter', xss.params.param === 'q', `param=${xss.params.param}`);

  const nextjs = targetFor('nextjs-middleware-bypass');
  assert('nextjs keeps its own payload value (auto-fill must not overwrite it)',
    /^middleware(:middleware)+$/.test(String(nextjs.params.value)),
    `value=${String(nextjs.params.value).slice(0, 40)}`);
  assert('a template with no family mapping still gets an endpoint',
    Boolean(targetFor('security-headers').chosen.endpoint));

  assert('root templates inspect / rather than an endpoint path',
    targetFor('security-headers').params.path === '/',
    `path=${targetFor('security-headers').params.path}`);

  const strong = library.chooseTarget(
    ['https://t.example/a?sort=asc', 'https://t.example/b?id=5'],
    registry.get('sqli-error'), familyScripts,
  );
  assert('a strong parameter beats a weak one from an earlier URL',
    strong.param === 'id' && strong.endpoint.endsWith('/b?id=5'),
    `${strong.endpoint} param=${strong.param}`);

  /* ------------------------- end-to-end false positives ------------------- */

  let lab;
  try {
    lab = await startLab();
    await sleep(250);

    /* The CRLF template used to accept a body reflection as proof, so any
       reflecting page (a search box, a 404) was reported as response
       splitting at Med. */
    const crlfReal = await engine.runScript('crlf-injection', {
      target: `${BASE}/crlf`, params: { path: '/crlf', param: 'next' }, maxRequests: 12, runTimeoutMs: 15000,
    });
    assert('crlf-injection proves on a real header split',
      crlfReal.ok && crlfReal.findings.length === 1,
      `${crlfReal.findings.length} finding(s)`);

    const crlfReflect = await engine.runScript('crlf-injection', {
      target: `${BASE}/xss`, params: { path: '/xss', param: 'q' }, maxRequests: 12, runTimeoutMs: 15000,
    });
    assert('crlf-injection reports nothing on a page that only reflects the payload',
      crlfReflect.ok && crlfReflect.findings.length === 0,
      `${crlfReflect.findings.length} finding(s), ${crlfReflect.logs.slice(-1)[0] || ''}`);
    assert('crlf-injection says why it stayed quiet',
      crlfReflect.logs.some((line) => /reflection, not response splitting/.test(line)),
      crlfReflect.logs.slice(-1)[0] || '(no log)');

    /* The SSRF template used to accept a loopback marker in the body, so any page
       that echoes its parameter was reported as SSRF at High - the highest-noise
       false positive in the whole library, because a 404 page does it. */
    const ssrfReal = await engine.runScript('ssrf-internal', {
      target: `${BASE}/ssrf`, params: { path: '/ssrf', param: 'url' }, maxRequests: 20, runTimeoutMs: 20000,
    });
    assert('ssrf-internal proves on a real fetcher',
      ssrfReal.ok && ssrfReal.findings.length === 1,
      `${ssrfReal.findings.length} finding(s)`);

    const ssrfReflect = await engine.runScript('ssrf-internal', {
      target: `${BASE}/xss`, params: { path: '/xss', param: 'q' }, maxRequests: 20, runTimeoutMs: 20000,
    });
    assert('ssrf-internal reports nothing on a page that echoes the payload',
      ssrfReflect.ok && ssrfReflect.findings.length === 0,
      `${ssrfReflect.findings.length} finding(s), ${ssrfReflect.logs.slice(-1)[0] || ''}`);
    assert('ssrf-internal names reflection as the reason it stayed quiet',
      ssrfReflect.logs.some((line) => /reflection only/.test(line)),
      ssrfReflect.logs.slice(-1)[0] || '(no log)');

    /* The whole stage over a crawl that includes both surfaces: the CRLF
       template must pick /go?next= (a redirect handler) and not report the
       reflecting search page. */
    const lines = [];
    const store = {
      addEvents: (id, stage, rows) => rows.forEach((row) => lines.push(row.line)),
      addFinding: (f) => lines.push(`FINDING ${f.severity} ${f.title}`),
      audit: () => {},
    };
    const endpoints = [
      `${BASE}/`, `${BASE}/search?q=phone`, `${BASE}/go?next=/home`,
      `${BASE}/product?id=17`, `${BASE}/download?file=report.pdf`,
    ];
    const stage = await library.runLibraryStage({
      scan: { id: 'select-test' },
      target: { id: 1, apex_domain: 'lab' },
      options: { libraryScripts: ['crlf-injection', 'sqli-error', 'open-redirect'] },
      logDir: '/tmp', store, broadcast: null, endpoints, budget: 200,
    });
    const crlfRow = stage.results.find((row) => row.id === 'crlf-injection');
    assert('stage points crlf-injection at the redirect parameter',
      lines.some((line) => /crlf-injection · target \/go\?next=\/home · param next/.test(line)),
      lines.filter((line) => line.includes('crlf-injection')).join(' | '));
    assert('stage does not file a CRLF finding against the reflecting search page',
      !lines.some((line) => /FINDING Med CRLF/.test(line)),
      lines.filter((line) => line.startsWith('FINDING')).join(' | ') || 'no findings');
    assert('stage still runs the other templates', stage.results.length === 3 && crlfRow !== undefined);
  } finally {
    if (lab) lab.kill();
  }

  console.log(`\n  ${results.filter((r) => r === 'PASS').length} passed, ${failures} failed\n`);
  process.exitCode = failures ? 1 : 0;
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});