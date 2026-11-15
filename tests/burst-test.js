'use strict';

/**
 * NEXUS-BOUNTY :: burst (last-byte sync) test
 * ---------------------------------------------------------------------------
 * The race family is only meaningful if its requests *arrive* together. This
 * test pins that property directly instead of trusting a template's verdict:
 *
 *   1. burst() over N peers must land inside a small window on the server;
 *   2. a check-then-act endpoint (the lab /redeem) must be reported racy;
 *   3. a strict endpoint (commit synchronously, no await between check and
 *      write) must NOT be reported racy — otherwise the test would pass on a
 *      broken tool that calls everything a race;
 *   4. a stub that answers 200 to anything must not produce a finding, because
 *      the template's control request catches it.
 *
 * Run: node tests/burst-test.js
 */

const { spawn } = require('node:child_process');
const http = require('node:http');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const PORT = Number(process.env.BURST_LAB_PORT || 8141);
const BASE = `http://127.0.0.1:${PORT}`;


/* A race needs a state-changing body with real fields. A POST carrying only the
   template's own marker creates nothing, so N successes prove nothing - the
   template refuses that now, which is what stopped a /register page being
   reported as a 20/20 race. */
const RACE_PARAMS = { method: 'POST', body: '{"code":"NEXUS-RACE","email":"race@lab.test"}' };const LAB = path.join(__dirname, 'lab-server.js');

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
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/* A private fixture for the boundaries the lab does not cover: a strict
   commit and a stub that answers 200 to everything. */
function startFixture() {
  return new Promise((resolve, reject) => {
    const seen = new Set();
    const strictHits = [];
    const server = http.createServer((req, res) => {
      const url = new URL(req.url, 'http://fixture');
      if (url.pathname === '/strict') {
        strictHits.push(Date.now());
        let body = '';
        req.on('data', (chunk) => { body += chunk; });
        req.on('end', () => {
          let code = 'x';
          try { code = JSON.parse(body).code; } catch (_) { /* ignore */ }
          /* No await between check and commit: exactly one can win. */
          if (seen.has(code)) { res.writeHead(409); return res.end('{"ok":false}'); }
          seen.add(code);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end('{"ok":true}');
        });
        return;
      }
      if (url.pathname === '/stub') {
        req.resume();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end('{"ok":true}');
      }
      res.writeHead(404);
      res.end('no');
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, strictHits }));
    server.on('error', reject);
  });
}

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
      if (output.includes('lab listening')) {
        clearTimeout(timer);
        resolve(child);
      }
    });
    child.stderr.on('data', (chunk) => { output += chunk.toString(); });
  });
}

(async () => {
  console.log('\nNEXUS burst test\n');

  const engine = require('../lib/scripts/engine');

  /* ---- 1. arrival spread, measured server-side ------------------------- */
  const arrivals = [];
  const probe = http.createServer((req, res) => {
    arrivals.push(process.hrtime.bigint());
    req.resume();
    req.on('end', () => res.end('ok'));
  });
  await new Promise((resolve) => probe.listen(0, '127.0.0.1', resolve));
  const probePort = probe.address().port;

  {
    /* Run through a throwaway template so ctx.burst is the real one. */
    const template = {
      id: 'burst-probe', name: 'burst probe', category: 'Test', severity: 'Info',
      description: 'measures arrival spread for the burst primitive',
      tags: [], params: [],
      async run(ctx) {
        await ctx.burst(Array.from({ length: 20 }, () => ({
          url: `http://127.0.0.1:${probePort}/x`, method: 'POST', body: { a: 1 },
        })));
      },
    };
    const run = await engine.runTemplate(template, { target: `http://127.0.0.1:${probePort}/`, maxRequests: 80, runTimeoutMs: 15000 });
    assert('burst run completes', run.ok, run.error || 'ok');
    const t = arrivals.map(Number).sort((a, b) => a - b);
    const spreadMs = t.length ? (t[t.length - 1] - t[0]) / 1e6 : Infinity;
    assert('all 20 peers arrived', t.length === 20, `${t.length} arrivals`);
    /* 25ms is deliberately loose: the floor on this host is ~5ms and a
       ClientRequest flush staggers at ~46ms, so anything under 25ms can only
       be the last-byte sync. CI noise should not turn a good build red. */
    assert('arrival spread is under 25ms', spreadMs < 25, `${spreadMs.toFixed(2)}ms`);
  }
  await new Promise((resolve) => probe.close(resolve));

  /* ---- 2. the vulnerable endpoint is reported --------------------------- */
  let lab;
  const fixture = await startFixture();
  try {
    lab = await startLab();
    await sleep(200);

    const racy = await engine.runScript('race-condition', {
      target: `${BASE}/redeem`, params: RACE_PARAMS, maxRequests: 80, runTimeoutMs: 20000,
    });
    assert('check-then-act endpoint is reported as racy',
      racy.ok && racy.findings.length === 1,
      `${racy.findings.length} finding(s), ${racy.requests} request(s)${racy.error ? `, ${racy.error}` : ''}`);
    const evidence = racy.findings[0]?.evidence || {};
    assert('evidence records more than one success', Number(evidence.successes) > 1, `successes=${evidence.successes}`);
    assert('evidence names the control status', evidence.controlStatus === 200, `control=${evidence.controlStatus}`);

    /* ---- 3. a strict endpoint is NOT reported -------------------------- */
    const strict = await engine.runScript('race-condition', {
      target: `http://127.0.0.1:${fixture.port}/strict`, params: RACE_PARAMS, maxRequests: 80, runTimeoutMs: 20000,
    });
    assert('strict commit endpoint is not reported as racy',
      strict.ok && strict.findings.length === 0,
      `${strict.findings.length} finding(s) on a single-winner endpoint`);

    /* ---- 4. a 200-to-everything stub is not reported -------------------- */
    const stub = await engine.runScript('race-condition', {
      target: `http://127.0.0.1:${fixture.port}/stub`, params: RACE_PARAMS, maxRequests: 80, runTimeoutMs: 20000,
    });
    assert('stub answering 200 to everything is not reported as racy',
      stub.ok && stub.findings.length === 0,
      `${stub.findings.length} finding(s) on a stub`);
  } finally {
    if (lab) lab.kill();
    fixture.server.close();
  }

  console.log(`\n  ${results.filter((r) => r === 'PASS').length} passed, ${failures} failed\n`);
  process.exitCode = failures ? 1 : 0;
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});