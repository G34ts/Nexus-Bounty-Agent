'use strict';

/**
 * NEXUS-BOUNTY :: proof-contract tests
 * ---------------------------------------------------------------------------
 * Each detector must fire on the genuine shape and stay silent on the lookalike
 * that used to fool it. Every fixture is loopback-only; nothing here touches a
 * program host.
 *
 *   1. race        sequential replay 2×        -> no finding (no one-use semantics)
 *                  sequential 1× + burst 6×    -> finding; confirmed only with readback
 *   2. boolean SQLi stable differential         -> finding
 *                  page that pads each request -> no finding
 *   3. OOB          callback on the attempt     -> confirmed
 *                  control channel fetches all -> likely, not confirmed
 *   4. XSS proof    dialog only, hook silent    -> not executed
 *
 *   node tests/proof-contract-test.js
 */

const http = require('node:http');

const engine = require('../lib/scripts/engine');
const { runProbe } = require('../lib/inject');
const { judge } = require('../lib/xss-proof');
const oob = require('../lib/oob');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const delay = (ms) => new Promise((r) => setTimeout(r, ms));

/* --------------------------------------------------------------- fixtures */

const redeemUses = new Map();

function startFixture() {
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    const send = (status, body) => { res.writeHead(status, { 'content-type': 'text/plain' }); res.end(body); };

    /* ---- race: one-use action with a read-modify-write window ---- */
    if (req.method === 'POST' && (url.pathname === '/redeem-racy' || url.pathname === '/redeem-idem')) {
      let body = {};
      try { body = JSON.parse(await readBody(req)); } catch (_) { body = {}; }
      const key = String(body.code || '');
      const seen = redeemUses.get(key) || 0;
      if (url.pathname === '/redeem-idem') { redeemUses.set(key, seen + 1); send(200, 'redeemed'); return; }
      /* The window: every concurrent handler reads `seen` before anyone writes. */
      await delay(25);
      if (seen >= 1) { send(409, 'already used'); return; }
      redeemUses.set(key, seen + 1);
      send(200, 'redeemed');
      return;
    }
    if (req.method === 'GET' && url.pathname === '/status') {
      const key = String(url.searchParams.get('code') || '');
      send(200, JSON.stringify({ uses: redeemUses.get(key) || 0 }));
      return;
    }

    /* ---- boolean SQLi ---- */
    if (url.pathname === '/sqli-stable' || url.pathname === '/sqli-noisy') {
      const value = String(url.searchParams.get('id') || '');
      const truthy = /1\s*=\s*1|'1'\s*=\s*'1'/.test(value);
      const falsy = /1\s*=\s*2|'1'\s*=\s*'2'/.test(value);
      let body = falsy ? 'row '.repeat(10) : truthy ? 'row '.repeat(120) : 'row '.repeat(14);
      if (url.pathname === '/sqli-noisy') body += 'x'.repeat(Math.floor(Math.random() * 400));
      send(200, body);
      return;
    }

    /* ---- OOB: cmdi that "executes" by fetching the URL it was given ---- */
    if (url.pathname === '/cmdi-exec' || url.pathname === '/cmdi-fetchany') {
      const value = String(url.searchParams.get('cmd') || '');
      const match = /https?:\/\/[^\s;|]+/.exec(value);
      const fetchAny = url.pathname === '/cmdi-fetchany';
      const looksLikeCommand = /curl|nslookup/.test(value);
      if (match && (fetchAny || looksLikeCommand)) {
        /* Simulate the shell: fetch the callback without blocking the response. */
        http.get(match[0], (r) => r.resume()).on('error', () => {});
      }
      send(200, 'ok');
      return;
    }

    send(404, 'nope');
  });
  return server;
}

function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => { data += c; });
    req.on('end', () => resolve(data));
  });
}

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

/* ------------------------------------------------------------------ tests */

(async () => {
  const fixture = startFixture();
  const port = await listen(fixture);
  const base = `http://127.0.0.1:${port}`;

  /* ---------------- race ---------------- */
  const race = async (path, { readback = '' } = {}) => engine.runScript('race-condition', {
    target: `${base}/`,
    params: {
      path,
      body: JSON.stringify({ code: 'FIXTURE', amount: 1 }),
      concurrency: 6,
      method: 'POST',
      readback,
    },
    maxRequests: 40,
    timeoutMs: 3000,
    runTimeoutMs: 15000,
  });

  await (async () => {
    const result = await race('/redeem-idem');
    const findings = (result.findings || []).filter((f) => /race/i.test(f.title));
    check('race · replayable endpoint produces no finding', findings.length === 0,
      `findings=${findings.length}`);
    const log = (result.logs || []).map((l) => String(l.line || l)).join('\n');
    check('race · the reason is logged, not silent', /no one-use semantics/.test(log));
  })();

  await (async () => {
    const result = await race('/redeem-racy', { readback: `${base}/status?code={code}` });
    const finding = (result.findings || []).find((f) => /race/i.test(f.title));
    check('race · genuine race is reported', Boolean(finding), finding ? finding.title : 'none');
    check('race · readback upgrades it to confirmed', Boolean(finding) && finding.confidence === 'confirmed',
      finding ? `confidence=${finding.confidence}` : 'none');
    check('race · evidence carries the sequential control',
      Boolean(finding) && finding.evidence && finding.evidence.sequential && finding.evidence.sequential.exactlyOne === true);
  })();

  await (async () => {
    const result = await race('/redeem-racy');
    const finding = (result.findings || []).find((f) => /race/i.test(f.title));
    check('race · no readback means a lead, not a confirmation',
      Boolean(finding) && finding.confidence === 'likely',
      finding ? `confidence=${finding.confidence}` : 'none');
  })();

  /* ---------------- boolean SQLi ---------------- */
  const sqli = async (path) => runProbe({
    targets: [{ url: `${base}${path}?id=1` }],
    families: ['sqli'],
    maxRequests: 60,
    perFamily: 4,
    rateLimit: 0,
    timeoutMs: 3000,
  });

  await (async () => {
    const result = await sqli('/sqli-stable');
    const finding = (result.findings || []).find((f) => f.family === 'sqli');
    check('sqli · stable differential is reported', Boolean(finding), finding ? finding.evidence.proof : 'none');
    check('sqli · the finding records repeats and a control',
      Boolean(finding) && finding.evidence.repeats === 2 && Boolean(finding.evidence.control));
  })();

  await (async () => {
    const result = await sqli('/sqli-noisy');
    const finding = (result.findings || []).find((f) => f.family === 'sqli');
    check('sqli · a page that pads itself is not a boolean injection', !finding,
      finding ? String(finding.evidence.proof).slice(0, 80) : 'no finding');
  })();

  /* ---------------- OOB attribution ---------------- */
  await oob.start({ publicHost: '127.0.0.1' });

  const cmdi = async (path) => runProbe({
    targets: [{ url: `${base}${path}?cmd=1` }],
    families: ['cmdi'],
    maxRequests: 20,
    perFamily: 3,
    rateLimit: 0,
    timeoutMs: 3000,
    oobWaitMs: 1200,
  });

  await (async () => {
    const result = await cmdi('/cmdi-exec');
    const finding = (result.findings || []).find((f) => f.family === 'cmdi');
    check('oob · a callback on the attempt token is confirmed',
      Boolean(finding) && finding.confidence === 'confirmed',
      finding ? `confidence=${finding.confidence}` : 'none');
    check('oob · evidence names the token that fired',
      Boolean(finding) && finding.evidence.oob && /^[a-f0-9]{20}$/.test(finding.evidence.oob.token || ''));
  })();

  await (async () => {
    const result = await cmdi('/cmdi-fetchany');
    const finding = (result.findings || []).find((f) => f.family === 'cmdi');
    check('oob · a channel that fetches any value is only a lead',
      Boolean(finding) && finding.confidence === 'likely',
      finding ? `confidence=${finding.confidence} controlClean=${finding.evidence.oob.controlClean}` : 'none');
  })();

  await oob.stop();

  /* ---------------- XSS proof decision ---------------- */
  await (async () => {
    const dialogOnly = judge({ fired: '', titleHasToken: false, dialogFired: true, hasInjectedTag: true }, 'tok');
    check('xss · a dialog alone is not execution', dialogOnly.executed === false);
    check('xss · the dialog is still recorded as supporting evidence',
      dialogOnly.supporting.some((line) => /dialog/.test(line)));
    const hook = judge({ fired: 'tok', titleHasToken: false, dialogFired: false, hasInjectedTag: true }, 'tok');
    check('xss · the payload hook is execution', hook.executed === true);
  })();

  /* ---------------- a control must be EARNED, not stamped ----------------
   *
   * Both header-absence templates used to call ctx.control() BEFORE the repeat
   * request, so a claim whose reproducibility was never established still
   * carried a passing control ref - and the stale re-verify queue had to carry
   * the doubt instead. These assertions pin the contract across the three
   * outcomes: earned, unproven, and flaky-but-partially-reproducible.
   *
   * The stub ctx is the point: it lets the second request be made to fail
   * deterministically, which a live fixture cannot do without racing. */
  console.log('\ncontrol must be earned');

  const HEADERLESS = { ok: true, status: 200, url: 'https://app.test/', headers: {}, body: '<html>hi</html>' };
  const FRAMED = { ok: true, status: 200, url: 'https://app.test/', headers: { 'x-frame-options': 'DENY' }, body: '<html>hi</html>' };
  const DEAD = { ok: false, error: 'ECONNRESET', status: 0, url: 'https://app.test/', headers: {}, body: '' };

  const stubCtx = (responses) => {
    const state = { controls: [], findings: [], logs: [], i: 0 };
    return {
      base: { protocol: 'https:', host: 'app.test' },
      params: { path: '/' },
      log: (line) => state.logs.push(line),
      control: (ref) => state.controls.push(ref),
      finding: (f) => state.findings.push(f),
      /* Deterministic sequence: a 2-request template spends exactly two. */
      http: async () => responses[Math.min(state.i++, responses.length - 1)],
      state,
    };
  };

  for (const id of ['clickjacking', 'security-headers']) {
    const tpl = require(`../lib/scripts/templates/${id}`);

    const earned = stubCtx([HEADERLESS, HEADERLESS]);
    await tpl.run(earned);
    check(`${id} · a reproduced absence earns the control`,
      earned.state.controls.includes('control:header-absence-reproduces')
      && earned.state.findings.length === 1
      && earned.state.findings[0].confidence === 'confirmed',
      `controls=${earned.state.controls.length} findings=${earned.state.findings.length}`);

    /* The defect: this used to stamp the control anyway. */
    const unproven = stubCtx([HEADERLESS, DEAD]);
    await tpl.run(unproven);
    check(`${id} · a failed repeat request earns NO control`,
      unproven.state.controls.length === 0,
      `controls=${JSON.stringify(unproven.state.controls)}`);
    check(`${id} · and the lead is downgraded, not dropped`,
      unproven.state.findings.length === 1 && unproven.state.findings[0].confidence === 'likely',
      unproven.state.findings[0] ? `confidence=${unproven.state.findings[0].confidence}` : 'none');
    check(`${id} · and the log says why it is unproven`,
      /unproven/i.test(unproven.state.logs.join(' ')),
      unproven.state.logs[unproven.state.logs.length - 1]);
  }

  /* The multi-gap template must keep only the gaps that reproduced. */
  await (async () => {
    const tpl = require('../lib/scripts/templates/security-headers');
    const partial = stubCtx([HEADERLESS, FRAMED]);
    await tpl.run(partial);
    const title = partial.state.findings.length ? partial.state.findings[0].title : '';
    check('security-headers · a flaky gap is dropped from the claim',
      !/clickjacking/.test(title), title);
    check('security-headers · a gap that reproduced is kept',
      /X-Content-Type-Options/.test(title), title);
    check('security-headers · the control is earned for the gaps that reproduced',
      partial.state.controls.length === 1, `${partial.state.controls.length}`);
  })();

  await (async () => {
    const tpl = require('../lib/scripts/templates/clickjacking');
    const flaky = stubCtx([HEADERLESS, FRAMED]);
    await tpl.run(flaky);
    check('clickjacking · an inconsistently-set header is not reported',
      flaky.state.findings.length === 0 && flaky.state.controls.length === 0,
      `findings=${flaky.state.findings.length} controls=${flaky.state.controls.length}`);
  })();

  /* ---------------- a clean answer must not produce a claim ----------------
   *
   * The other half of adding controls: a control that fires on a safe response
   * is worse than no control, because it certifies a false positive. Each case
   * below is the hardened shape for the class, and every one must produce NO
   * finding and NO control ref. */
  console.log('\nclean answers produce no claim');

  const CLEAN = { ok: true, status: 200, url: 'https://app.test/', headers: { 'content-type': 'application/json' }, body: '{"ok":true}' };

  const cleanCtx = (responses) => {
    const state = { controls: [], findings: [], logs: [], i: 0, marker: 'nxctl' };
    return {
      base: { protocol: 'https:', host: 'app.test', hostname: 'app.test' },
      params: {},
      options: {},
      log: (line) => state.logs.push(line),
      control: (ref) => state.controls.push(ref),
      finding: (f) => state.findings.push(f),
      marker: () => state.marker,
      url: (p, q) => {
        const u = new URL(p, 'https://app.test');
        for (const [k, v] of Object.entries(q || {})) u.searchParams.set(k, String(v));
        return u.toString();
      },
      http: async () => responses[Math.min(state.i++, responses.length - 1)],
      state,
    };
  };

  await (async () => {
    const tpl = require('../lib/scripts/templates/prototype-pollution');
    /* The server reports no pollution for our body, and the benign body is clean:
       a merge endpoint that simply ignores the prototype keys. */
    const ctx = cleanCtx([
      { ...CLEAN, body: '{"ok":true,"polluted":false,"keys":[]}' },
      { ...CLEAN, body: '{"ok":true,"polluted":false,"keys":[]}' },
      CLEAN,
    ]);
    ctx.params = { path: '/json/merge' };
    await tpl.run(ctx);
    check('prototype-pollution · a merge that reports polluted:false claims nothing',
      ctx.state.findings.length === 0, `findings=${ctx.state.findings.length}`);
  })();

  await (async () => {
    const tpl = require('../lib/scripts/templates/jwt-weak-secret');
    /* No token anywhere and no JWT in the cookie: nothing to test. */
    const ctx = cleanCtx([CLEAN]);
    ctx.params = { token: '', path: '/' };
    ctx.target = 'https://app.test/';
    await tpl.run(ctx);
    check('jwt-weak-secret · no token means no claim',
      ctx.state.findings.length === 0 && ctx.state.controls.length === 0,
      `findings=${ctx.state.findings.length}`);
  })();

  await (async () => {
    const tpl = require('../lib/scripts/templates/nextjs-middleware-bypass');
    /* The route is already public (200 without the header): the middleware is not
       the guard, so the header proves nothing. */
    const ctx = cleanCtx([CLEAN, CLEAN]);
    ctx.params = { path: '/admin/dashboard' };
    await tpl.run(ctx);
    check('nextjs-middleware-bypass · a route that is already 200 claims nothing',
      ctx.state.findings.length === 0 && ctx.state.controls.length === 0,
      `findings=${ctx.state.findings.length} controls=${ctx.state.controls.length}`);
  })();

  await (async () => {
    const tpl = require('../lib/scripts/templates/graphql-bola');
    /* The resolver honours the id: our own id only, and a fabricated one returns
       no object. No leak, so no BOLA. */
    const ctx = cleanCtx([
      { ...CLEAN, body: JSON.stringify({ data: { a0: { id: '1', email: 'me@lab', role: 'user' } } }) },
      { ...CLEAN, body: JSON.stringify({ data: { g: null } }) },
    ]);
    ctx.params = { path: '/graphql', auth: 'Bearer me', ownId: '1', ids: '2,3', fields: 'id email role' };
    await tpl.run(ctx);
    check('graphql-bola · reading only your own object claims nothing',
      ctx.state.findings.length === 0, `findings=${ctx.state.findings.length}`);
  })();

  await (async () => {
    const tpl = require('../lib/scripts/templates/basket-idor');
    /* Three ids answered, but the fabricated id is 404 - wait, that IS the good
       case. The clean case is a catch-all: the ghost id also answers 2xx. */
    const ctx = cleanCtx([
      { ...CLEAN, body: '{"data":{"id":1,"total":100}}' },
      { ...CLEAN, body: '{"data":{"id":2,"total":42}}' },
      { ...CLEAN, body: '{"data":{"id":3,"total":7}}' },
      { ...CLEAN, body: '{"data":{"id":900001,"total":99}}' },
    ]);
    ctx.params = { pathTemplate: '/rest/basket/{id}', id: 1 };
    await tpl.run(ctx);
    check('basket-idor · a catch-all router claims nothing',
      ctx.state.findings.length === 0, `findings=${ctx.state.findings.length}`);
  })();

  fixture.close();
  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});