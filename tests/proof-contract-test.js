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

  fixture.close();
  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});