'use strict';

/**
 * JSON-body injection, end to end.
 *
 * The defect this pins: 29 body points were mined on a live run and 0 were
 * probed — experiments were byte-identical to the run before the miner existed.
 * A capability needs the module, a call site, AND a consumer.
 *
 * The fixture's injectable parameter exists ONLY in a POST JSON body. A
 * query-string probe cannot reach it, so a passing proof here means the payload
 * genuinely travelled in the body.
 */

const http = require('node:http');
const bodyInject = require('../lib/body-inject');
const { runScript } = require('../lib/scripts/engine');
const { chooseTarget } = require('../lib/library-stage');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* ---- dotted-path mechanics ---- */
check('tokens parse array indices', JSON.stringify(bodyInject.tokens('a.b[0].c')) === '["a","b","0","c"]');
const nested = bodyInject.setPath({}, 'purposes.tcf_feature_1.legalBasisCode', 'X');
check('a deep path is created', nested.purposes.tcf_feature_1.legalBasisCode === 'X', JSON.stringify(nested));
const withArr = bodyInject.setPath({}, 'tags[0]', 'v');
check('an array index builds an array', Array.isArray(withArr.tags) && withArr.tags[0] === 'v', JSON.stringify(withArr));
const orig = { a: { b: 'keep' } };
bodyInject.setPath(orig, 'a.b', 'changed');
check('the source body is not mutated', orig.a.b === 'keep');

const pts = [
  { url: 'https://x.test/api', method: 'POST', in: 'body-json', param: 'user.id', sample: '7', contentType: 'application/json' },
  { url: 'https://x.test/api', method: 'POST', in: 'body-json', param: 'user.name', sample: 'alice', contentType: 'application/json' },
  { url: 'https://x.test/api', method: 'POST', in: 'body-json', param: 'flags.optIn', sample: 'true', contentType: 'application/json' },
  { url: 'https://other.test/api', method: 'POST', in: 'body-json', param: 'zz', sample: '1', contentType: 'application/json' },
];
const rebuilt = bodyInject.bodyFrom(pts, 'https://x.test/api');
check('the body is rebuilt from every point on that URL', rebuilt.user.id === 7 && rebuilt.user.name === 'alice', JSON.stringify(rebuilt));
check('numeric and boolean samples keep their type', typeof rebuilt.user.id === 'number' && rebuilt.flags.optIn === true);
check('another URL\'s points are excluded', rebuilt.zz === undefined);

const ad = bodyInject.adapterFor(pts[0], pts);
const rw = ad.rewrite('https://x.test/api?user.id=PAYLOAD');
check('the adapter lifts the payload out of the query', rw && rw.payload === 'PAYLOAD' && !rw.url.includes('user.id'), rw && rw.url);
check('the payload lands at the dotted path', JSON.parse(rw.body).user.id === 'PAYLOAD', rw.body);
check('the other body fields survive', JSON.parse(rw.body).user.name === 'alice');
check('the method is the mined one', rw.method === 'POST');
check('an unrelated request passes through untouched', ad.rewrite('https://x.test/api?other=1') === null);
check('a query point gets no adapter', bodyInject.adapterFor({ in: 'query', url: 'u', param: 'q' }, []) === null);

/* ---- the chooser selects a body point ---- */
const familyScripts = require('../lib/scripts/family-scripts');
const surface = { points: [{ url: 'https://x.test/api/orders', method: 'POST', in: 'body-json', param: 'order.userId', sample: '5', contentType: 'application/json' }] };
const chosen = chooseTarget(['https://x.test/', 'https://x.test/about'], { id: 'sqli-error' }, familyScripts, surface);
check('an injection class selects the mined body point', chosen.point && chosen.param === 'order.userId', JSON.stringify({ e: chosen.endpoint, p: chosen.param }));
const headerChoice = chooseTarget(['https://x.test/'], { id: 'security-headers' }, familyScripts, surface);
check('a non-injection class keeps its URL target', !headerChoice.point, headerChoice.endpoint);

/* ---- the transport options must survive runTemplate's allowlist ---- */
const engineSrc = require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'lib', 'scripts', 'engine.js'), 'utf8');
check('runTemplate forwards bodyInject', /bodyInject: input\.bodyInject/.test(engineSrc));
check('runTemplate forwards egressHttp', /egressHttp: input\.egressHttp/.test(engineSrc));
const libSrc = require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'lib', 'library-stage.js'), 'utf8');
check('the stage passes the mined surface to the chooser', /chooseTarget\(urls, template, familyScripts, options\.surface/.test(libSrc));
const srvSrc = require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'server.js'), 'utf8');
/* EVERY runProbeStage call site must forward the surface, not just one. A
   pattern grep (`/surface: scan\.surface/`) passed while the post-nuclei pass
   omitted it, so every body-json/body-form/GraphQL point net-harvest mined was
   untested whenever the script stage did not run. Inspect each call block: a
   global count is not enough, because the pattern also occurs in callers and
   other stages. */
function probeStageBlocks(src) {
  const out = [];
  const re = /runProbeStage\(\{/g;
  let m;
  while ((m = re.exec(src)) !== null) {
    /* The block ends at the first `});` at the same nesting depth. A bounded
       window is enough and cannot run away on a malformed file. */
    out.push(src.slice(m.index, m.index + 2000).split('});')[0]);
  }
  return out;
}
const blocks = probeStageBlocks(srvSrc);
check('every runProbeStage call site forwards the mined surface',
  blocks.length > 0 && blocks.every((b) => /surface: scan\.surface \|\| null/.test(b)),
  `${blocks.filter((b) => /surface: scan\.surface/.test(b)).length} of ${blocks.length} call site(s) forward it`);

/* ---- live: the parameter exists ONLY in the body ---- */
const seen = [];
const server = http.createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    const url = new URL(req.url, 'http://x');
    seen.push({ method: req.method, path: url.pathname, query: url.search, body: raw });
    let id = '';
    try { id = String(JSON.parse(raw || '{}').filter?.userId ?? ''); } catch (_) { id = ''; }
    const qid = url.searchParams.get('userId') || url.searchParams.get('filter.userId') || '';
    /* Vulnerable ONLY through the body. A query probe sees nothing. */
    if (id.includes("'")) {
      res.writeHead(500, { 'content-type': 'text/plain' });
      /* The genuine MySQL banner. A truncated lookalike ("...check the manual
         near...") is not what a real host emits and util.dbError rightly ignores
         it — the fixture must produce the real string, not a paraphrase. */
      return res.end("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '" + id + "' at line 1");
    }
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, id: id || qid }));
  });
});

(async () => {
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const point = { url: `${base}/api/orders`, method: 'POST', in: 'body-json', param: 'filter.userId', sample: '5', contentType: 'application/json' };
  const adapter = bodyInject.adapterFor(point, [point]);

  try {
    /* Without the adapter the class cannot reach the parameter. */
    const plain = await runScript('sqli-error', {
      target: `${base}/api/orders`, params: { path: '/api/orders', param: 'filter.userId', value: '5' }, maxRequests: 12,
    });
    check('a query-only probe finds nothing on a body-only parameter', (plain.findings || []).length === 0, `${(plain.findings || []).length} findings`);

    /* With the adapter the same template proves it. */
    const viaBody = await runScript('sqli-error', {
      target: `${base}/api/orders`, params: { path: '/api/orders', param: 'filter.userId', value: '5' }, maxRequests: 12,
      bodyInject: adapter,
    });
    check('the SAME template proves it through the body', (viaBody.findings || []).length > 0, `${(viaBody.findings || []).length} findings`);

    const posts = seen.filter((r) => r.method === 'POST');
    check('the requests were actually POSTs', posts.length > 0, `${posts.length} POSTs of ${seen.length}`);
    check('the payload travelled in the body, not the query',
      posts.some((r) => r.body.includes("'") && !r.query.includes('userId')), JSON.stringify(posts[posts.length - 1] || {}).slice(0, 140));
    check('no request carried the payload in both places',
      !seen.some((r) => r.query.includes('userId') && r.body.includes('userId')));

    const f = (viaBody.findings || [])[0] || {};
    check('the finding names the injected parameter', String(f.param || '').includes('userId'), f.param);
  } catch (err) {
    check('harness', false, String(err.message || err).slice(0, 200));
  } finally {
    server.close();
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})();