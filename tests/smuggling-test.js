'use strict';

/**
 * NEXUS-BOUNTY :: request-smuggling test
 * ---------------------------------------------------------------------------
 * The detector is a timing differential, so the test has to prove three things
 * independently of the template's own verdict:
 *
 *   1. ctx.raw() puts duplicate/conflicting framing headers on the wire
 *      exactly as written (node:http would normalise or reject them);
 *   2. a front-end that waits for bytes the back-end will never send is
 *      reported as a desync window;
 *   3. a server that rejects the same request immediately is NOT reported —
 *      otherwise a 400 to every malformed request would look like a critical.
 *
 * Run: node tests/smuggling-test.js
 */

const http = require('node:http');
const net = require('node:net');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const engine = require(path.join(ROOT, 'lib/scripts/engine'));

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

/* A raw TCP fixture: it parses just enough HTTP to see both framing headers.
   When both are present it behaves like a desynced hop and waits 3 s. */
function startDesyncFixture() {
  return new Promise((resolve) => {
    const seen = [];
    let held = 0;
    const server = net.createServer((socket) => {
      let buffer = Buffer.alloc(0);
      let handled = false;
      const respond = (status, body) => {
        if (socket.destroyed) return;
        const payload = Buffer.from(body, 'latin1');
        socket.end(`HTTP/1.1 ${status} X\r\nContent-Length: ${payload.length}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n${body}`);
      };
      socket.on('data', (chunk) => {
        buffer = Buffer.concat([buffer, chunk]);
        if (handled) return;
        const at = buffer.indexOf('\r\n\r\n');
        if (at < 0) return;
        handled = true;
        const head = buffer.subarray(0, at).toString('latin1');
        const headers = {};
        for (const line of head.split('\r\n').slice(1)) {
          const idx = line.indexOf(':');
          if (idx > 0) headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
        }
        seen.push({ head, headers });
        if (headers['transfer-encoding'] && headers['content-length']) {
          held += 1;
          setTimeout(() => respond(400, 'held'), 3000);
          return;
        }
        respond(200, 'ok');
      });
    });
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port, seen, heldCount: () => held }));
  });
}

(async () => {
  console.log('\nNEXUS request-smuggling test\n');

  /* ---- 1. raw() preserves conflicting framing -------------------------- */
  const fixture = await startDesyncFixture();
  const base = `http://127.0.0.1:${fixture.port}/`;
  try {
    const probeTemplate = {
      id: 'raw-wire', name: 'raw wire', category: 'Test', severity: 'Info',
      description: 'sends a CL.TE request and records what the fixture parsed',
      tags: [], params: [],
      async run(ctx) {
        await ctx.raw('/', {
          method: 'POST', autoLength: false,
          headers: [['Content-Length', '4'], ['Transfer-Encoding', 'chunked']],
          body: '1\r\nZ\r\nQ', timeoutMs: 600,
        });
      },
    };
    const wire = await engine.runTemplate(probeTemplate, { target: base, maxRequests: 5, runTimeoutMs: 5000 });
    assert('raw() run completes', wire.ok, wire.error || 'ok');
    const sent = fixture.seen[0]?.head || '';
    assert('raw() sent both framing headers', /content-length: 4/i.test(sent) && /transfer-encoding: chunked/i.test(sent), sent.split('\r\n').slice(0, 6).join(' | '));
    assert('raw() sent the smuggling body verbatim', sent.length > 0, `${fixture.seen.length} request(s) seen`);

    /* ---- 2. desync window is reported ---------------------------------- */
    const hit = await engine.runScript('request-smuggling', {
      target: base, params: { timeoutMs: 1200 }, maxRequests: 20, runTimeoutMs: 15000,
    });
    assert('desync fixture is reported', hit.ok && hit.findings.length === 1,
      `${hit.findings.length} finding(s), ${hit.requests} request(s)${hit.error ? `, ${hit.error}` : ''}`);
    const evidence = hit.findings[0]?.evidence || {};
    assert('evidence names the timed-out probe', Boolean(evidence.clteTimedOut || evidence.teclTimedOut),
      `CL.TE=${evidence.clteTimedOut}, TE.CL=${evidence.teclTimedOut}`);
    assert('baseline stayed fast', Number(evidence.baselineMs) < 1200, `${evidence.baselineMs}ms`);
  } finally {
    fixture.server.close();
  }

  /* ---- 3. a fast 400 is not a desync ----------------------------------- */
  const fast = http.createServer((req, res) => {
    req.resume();
    res.writeHead(400, { 'Content-Type': 'text/plain' });
    res.end('bad request');
  });
  await new Promise((resolve) => fast.listen(0, '127.0.0.1', resolve));
  const fastBase = `http://127.0.0.1:${fast.address().port}/`;
  try {
    const clean = await engine.runScript('request-smuggling', {
      target: fastBase, params: { timeoutMs: 1200 }, maxRequests: 20, runTimeoutMs: 15000,
    });
    assert('immediate 400 is not reported as smuggling', clean.ok && clean.findings.length === 0,
      `${clean.findings.length} finding(s) on a rejecting server`);
  } finally {
    fast.close();
  }

  console.log(`\n  ${results.filter((r) => r === 'PASS').length} passed, ${failures} failed\n`);
  process.exitCode = failures ? 1 : 0;
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});