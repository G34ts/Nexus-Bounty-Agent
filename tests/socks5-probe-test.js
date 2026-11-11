'use strict';

/**
 * NEXUS-BOUNTY :: SOCKS5 probe test
 * ---------------------------------------------------------------------------
 * The family probes used to throw on a SOCKS5 proxy ("not supported by the Node
 * probe"), which cut the whole script stage off while every CLI tool kept
 * using the same exit. On a real scan that looked like a clean stage that
 * simply had nothing to say.
 *
 * This test proves the dialer end to end against a SOCKS5 server written here,
 * so it exercises the wire protocol rather than a mock of it:
 *
 *   1. parseProxy accepts socks5://, socks5h:// and credentials, and rejects
 *      socks4 (a different protocol, not a synonym);
 *   2. a probe through socks5 reaches the lab, and the proxy logs the CONNECT;
 *   3. username/password auth works, and a wrong password fails closed with a
 *      readable error instead of hanging;
 *   4. a dead proxy port fails the baseline quickly instead of stalling.
 *
 * Run: node tests/socks5-probe-test.js
 */

const net = require('node:net');
const http = require('node:http');
const socks = require('../lib/socks5');
const { runProbe } = require('../lib/inject');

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

/** Minimal RFC 1928 server: CONNECT only, no-auth or username/password. */
function startSocks({ requireAuth = false, user = 'nexus', pass = 's3cret' } = {}) {
  const connects = [];
  const server = net.createServer((socket) => {
    let stage = 'greeting';
    let buffer = Buffer.alloc(0);
    socket.on('error', () => { /* client hang-ups are expected */ });
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      step();
    });

    const refuse = (code) => {
      socket.end(Buffer.from([0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
    };

    function step() {
      if (stage === 'greeting') {
        if (buffer.length < 2) return;
        const count = buffer[1];
        if (buffer.length < 2 + count) return;
        const methods = [...buffer.subarray(2, 2 + count)];
        buffer = buffer.subarray(2 + count);
        if (requireAuth && !methods.includes(0x02)) {
          socket.end(Buffer.from([0x05, 0xff]));
          return;
        }
        socket.write(Buffer.from([0x05, requireAuth ? 0x02 : 0x00]));
        stage = requireAuth ? 'auth' : 'request';
        step();
        return;
      }

      if (stage === 'auth') {
        if (buffer.length < 3) return;
        const ulen = buffer[1];
        if (buffer.length < 2 + ulen + 1) return;
        const plen = buffer[2 + ulen];
        if (buffer.length < 3 + ulen + plen) return;
        const gotUser = buffer.subarray(2, 2 + ulen).toString('utf8');
        const gotPass = buffer.subarray(3 + ulen, 3 + ulen + plen).toString('utf8');
        buffer = buffer.subarray(3 + ulen + plen);
        const accepted = gotUser === user && gotPass === pass;
        socket.write(Buffer.from([0x01, accepted ? 0x00 : 0x01]));
        if (!accepted) {
          socket.end();
          return;
        }
        stage = 'request';
        step();
        return;
      }

      if (stage === 'request') {
        if (buffer.length < 5) return;
        const atyp = buffer[3];
        let host;
        let offset;
        if (atyp === 0x01) {
          if (buffer.length < 4 + 4 + 2) return;
          host = [...buffer.subarray(4, 8)].join('.');
          offset = 8;
        } else if (atyp === 0x03) {
          const len = buffer[4];
          if (buffer.length < 5 + len + 2) return;
          host = buffer.subarray(5, 5 + len).toString('utf8');
          offset = 5 + len;
        } else {
          refuse(0x08);
          return;
        }
        const port = buffer.readUInt16BE(offset);
        buffer = buffer.subarray(offset + 2);
        connects.push({ host, port });
        const upstream = net.connect({ host, port }, () => {
          socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          if (buffer.length) upstream.write(buffer);
          buffer = Buffer.alloc(0);
          socket.pipe(upstream);
          upstream.pipe(socket);
        });
        upstream.on('error', () => refuse(0x05));
        stage = 'tunnel';
      }
    }
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, port, connects, base: `socks5://127.0.0.1:${port}` });
    });
  });
}

function startLab() {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html', 'Access-Control-Allow-Origin': 'https://app.example' });
    res.end('<html><body><h1>ok</h1></body></html>');
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, port });
    });
  });
}

async function probeThrough(base, target, extra = {}) {
  const logs = [];
  const result = await runProbe({
    targets: [{ url: target, headers: {} }],
    families: ['cors'],
    maxRequests: 6,
    rateLimit: 0,
    timeoutMs: 4000,
    perFamily: 1,
    maxTargets: 1,
    targetsPerFamily: 1,
    proxy: base,
    log: (line) => logs.push(line),
    ...extra,
  });
  return { result, logs };
}

async function main() {
  console.log('\nNEXUS SOCKS5 probe test\n');

  /* ------------------------------------------------------------- parsing */
  const plain = socks.parseProxy('socks5://127.0.0.1:1080');
  assert('socks5 URL parses', plain && plain.isSocks && plain.port === 1080, JSON.stringify(plain && { host: plain.host, port: plain.port }));
  const authed = socks.parseProxy('socks5h://user:p%40ss@proxy.example:1081');
  assert('socks5h keeps credentials out of the host', authed && authed.host === 'proxy.example' && authed.username === 'user' && authed.password === 'p@ss', authed && `${authed.username}/${authed.password}`)  ;
  assert('socks4 is rejected, not reinterpreted', socks.parseProxy('socks4://127.0.0.1:1080') === null);
  assert('http proxy still parses', socks.parseProxy('http://127.0.0.1:8888')?.isSocks === false);

  /* --------------------------------------------------------- no-auth path */
  const lab = await startLab();
  const plainProxy = await startSocks();
  try {
    const { result, logs } = await probeThrough(plainProxy.base, `http://127.0.0.1:${lab.port}/api/x?id=1`);
    assert('probe through socks5 completes', result.ok === true);
    assert('proxy saw a CONNECT to the lab port', plainProxy.connects.some((c) => c.port === lab.port), JSON.stringify(plainProxy.connects.slice(0, 2)));
    assert('the family actually ran', result.scripts[0]?.status !== 'not-applicable', result.scripts[0]?.status);
    assert('requests went through the proxy', result.requests >= 1, `${result.requests}`);
    assert('no baseline skip in the log', !logs.some((line) => /^skip /.test(line)), logs.find((l) => /^skip /.test(l)) || 'clean');
  } finally {
    await new Promise((resolve) => plainProxy.server.close(resolve));
    await new Promise((resolve) => lab.server.close(resolve));
  }

  /* --------------------------------------------------------------- auth */
  const lab2 = await startLab();
  const authProxy = await startSocks({ requireAuth: true, user: 'nexus', pass: 's3cret' });
  try {
    const withCreds = await probeThrough(`socks5://nexus:s3cret@127.0.0.1:${authProxy.port}`, `http://127.0.0.1:${lab2.port}/api/x?id=1`);
    assert('username/password auth is accepted', withCreds.result.requests >= 1, `${withCreds.result.requests}`);
    assert('authenticated CONNECT reached the lab', authProxy.connects.some((c) => c.port === lab2.port));

    const wrong = await probeThrough(`socks5://nexus:wrong@127.0.0.1:${authProxy.port}`, `http://127.0.0.1:${lab2.port}/api/x?id=1`);
    assert('a wrong password fails closed', wrong.result.findings.length === 0 && wrong.result.requests <= 1, `${wrong.result.requests} request(s)`);
    assert('the failure is reported, not swallowed', wrong.logs.some((line) => /rejected the username|authentication/i.test(line)), wrong.logs.find((l) => /rejected|auth/i.test(l)) || 'no message');
  } finally {
    await new Promise((resolve) => authProxy.server.close(resolve));
    await new Promise((resolve) => lab2.server.close(resolve));
  }

  /* --------------------------------------------------------- dead proxy */
  const lab3 = await startLab();
  try {
    const dead = await probeThrough('socks5://127.0.0.1:9', `http://127.0.0.1:${lab3.port}/api/x?id=1`);
    assert('a dead proxy yields no finding', dead.result.findings.length === 0, `${dead.result.findings.length} finding(s)`);
    assert('a dead proxy is reported with the real cause', dead.logs.some((line) => /ECONNREFUSED/i.test(line)), dead.logs.find((l) => /ECONNREFUSED/.test(l)) || dead.logs[0] || 'silent');
  } finally {
    await new Promise((resolve) => lab3.server.close(resolve));
  }

  const passed = results.filter((r) => r === 'PASS').length;
  console.log(`\n  ${passed} passed, ${failures} failed\n`);
  if (failures) {
    console.error(`socks5 probe test failed: ${failures} assertion(s)`);
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});