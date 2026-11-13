'use strict';

/**
 * NEXUS-BOUNTY :: script engine egress tests
 * ---------------------------------------------------------------------------
 * The engine dials its own sockets (raw HTTP for header fidelity, and a
 * synchronous last-byte burst for race testing), so a proxy flag on the scan
 * only matters if it reaches those dials. What must never regress:
 *
 *   - a run with `proxy` sends every request through the proxy, and the target
 *     sees zero direct connections;
 *   - the burst path uses the same exit as the plain request path;
 *   - an invalid proxy is a loud error, not a silent direct connection;
 *   - a proxy that refuses CONNECT surfaces as a proxy error.
 *
 * Run: node tests/proxy-dial-test.js
 */

const http = require('node:http');
const net = require('node:net');

const engine = require('../lib/scripts/engine');

let passed = 0;
let failed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.log(`  FAIL  ${name}`);
    console.log(`        ${err.message}`);
  }
}
function assert(cond, message) {
  if (!cond) throw new Error(message || 'assertion failed');
}

/* --------------------------------------------------------------- fixtures */

function listen(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

/** Minimal CONNECT proxy: counts tunnels and pipes bytes both ways. */
function startProxy({ refuse = false } = {}) {
  const state = { connects: 0, hosts: [] };
  const server = net.createServer((client) => {
    let buffer = '';
    const onData = (chunk) => {
      buffer += chunk.toString('latin1');
      const end = buffer.indexOf('\r\n\r\n');
      if (end < 0) return;
      client.removeListener('data', onData);
      const head = buffer.slice(0, end).split('\r\n')[0] || '';
      const match = /^CONNECT\s+(\S+):(\d+)\s+HTTP\/1\.[01]$/i.exec(head);
      if (!match) {
        client.end('HTTP/1.1 405 Method Not Allowed\r\n\r\n');
        return;
      }
      state.connects += 1;
      state.hosts.push(`${match[1]}:${match[2]}`);
      if (refuse) {
        client.end('HTTP/1.1 403 Forbidden\r\n\r\n');
        return;
      }
      const upstream = net.connect({ host: match[1], port: Number(match[2]) });
      upstream.on('error', () => client.destroy());
      client.on('error', () => upstream.destroy());
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      upstream.pipe(client);
      client.pipe(upstream);
      /* A burst writes immediately after CONNECT, so the first request can
         share the packet with the header. Forward the leftover bytes. */
      const rest = buffer.slice(end + 4);
      if (rest) upstream.write(Buffer.from(rest, 'latin1'));
    };
    client.on('data', onData);
    client.on('error', () => { /* the test asserts on state, not on this */ });
  });
  return { server, state };
}

function startTarget() {
  const state = { hits: 0, direct: 0 };
  const server = http.createServer((req, res) => {
    state.hits += 1;
    res.writeHead(200, { 'content-type': 'text/plain', 'x-proxied': req.headers.via || '' });
    res.end('ok');
  });
  return { server, state };
}

const TEMPLATE = {
  id: 'proxy-probe',
  name: 'proxy probe',
  severity: 'Low',
  category: 'Recon',
  params: [],
  async run(ctx) {
    await ctx.http(ctx.target);
    await ctx.burst([ctx.target, ctx.target]);
  },
};

/* ------------------------------------------------------------------ tests */

(async () => {
  const proxy = startProxy();
  const target = startTarget();
  const proxyPort = await listen(proxy.server);
  const targetPort = await listen(target.server);

  await test('every request in a proxied run goes through the proxy', async () => {
    target.state.hits = 0;
    proxy.state.connects = 0;
    const result = await engine.runTemplate(TEMPLATE, {
      target: `http://127.0.0.1:${targetPort}/`,
      proxy: `http://127.0.0.1:${proxyPort}`,
      maxRequests: 5,
      timeoutMs: 4000,
      runTimeoutMs: 10_000,
    });
    assert(result.findings.length === 0, 'no findings expected');
    assert(proxy.state.connects >= 2, `expected at least one CONNECT per path (http, burst), got ${proxy.state.connects}`);
    assert(target.state.hits >= 3, `expected >=3 target hits, got ${target.state.hits}`);
    assert(proxy.state.hosts.every((h) => h === `127.0.0.1:${targetPort}`), `unexpected tunnel targets: ${proxy.state.hosts.join(',')}`);
  });

  await test('an invalid proxy fails loudly instead of dialling direct', async () => {
    let error = null;
    try {
      await engine.runTemplate(TEMPLATE, {
        target: `http://127.0.0.1:${targetPort}/`,
        proxy: 'ftp://127.0.0.1:21',
        maxRequests: 2,
        timeoutMs: 2000,
        runTimeoutMs: 5000,
      });
    } catch (err) {
      error = err;
    }
    assert(error, 'expected a thrown error');
    assert(/proxy must be/i.test(error.message), `unexpected error: ${error.message}`);
  });

  const refusing = startProxy({ refuse: true });
  const refusingPort = await listen(refusing.server);
  await test('a refused proxy means zero requests reach the target', async () => {
    target.state.hits = 0;
    refusing.state.connects = 0;
    const result = await engine.runTemplate(TEMPLATE, {
      target: `http://127.0.0.1:${targetPort}/`,
      proxy: `http://127.0.0.1:${refusingPort}`,
      maxRequests: 2,
      timeoutMs: 2000,
      runTimeoutMs: 6000,
    });
    assert(refusing.state.connects >= 1, 'the proxy was actually contacted');
    /* The point of the proxy is that a broken exit must not fall back to a
       direct connection: the target must have seen nothing. */
    assert(target.state.hits === 0, `target was reached directly ${target.state.hits} time(s) despite a refused proxy`);
    const text = JSON.stringify(result);
    assert(/proxy/i.test(text), 'the run reports a proxy failure');
  });

  proxy.server.close();
  target.server.close();
  refusing.server.close();

  console.log(`\n  ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})();