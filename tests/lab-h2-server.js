'use strict';

/**
 * HTTP/2 single-packet race fixture.
 *
 * Why this file exists separately from tests/lab-server.js: the claim a
 * "single-packet attack" makes is a *transport* claim. An HTTP/1.1 burst that
 * pre-connects N sockets and flushes the last byte of each in one tick is a
 * last-byte sync - genuinely tight, but still N separate TCP streams, and a
 * server that serialises per-connection can still order them.
 *
 * HTTP/2 changes the shape: one connection, N streams. If the final HEADERS or
 * DATA frame of every stream is released together, the server can read all N
 * requests before any handler commits. That is the only configuration where
 * "single packet" is a literal description rather than a marketing one.
 *
 * This fixture is deliberately a *real* TCP/TLS server, not a mock object: a
 * verifier that is tested against a hand-rolled fake proves only that the fake
 * agrees with it.
 *
 *   node tests/lab-h2-server.js 8141
 *
 * Routes
 *   POST /redeem-h2        vulnerable: check-then-act across an await
 *   POST /redeem-h2-safe   hardened: atomic compare-and-set, exactly one wins
 *   GET  /state/:code      readback: how many commits this code produced
 *   GET  /health
 */

const http2 = require('node:http2');
const fs = require('node:fs');
const path = require('node:path');

const PORT = Number(process.argv[2] || process.env.H2_LAB_PORT || 8141);
const HOST = '127.0.0.1';

const cert = fs.readFileSync(path.join(__dirname, 'fixtures', 'lab-h2-cert.pem'));
const key = fs.readFileSync(path.join(__dirname, 'fixtures', 'lab-h2-key.pem'));

/* code -> { commits, uses } */
const ledger = new Map();

function entry(code) {
  if (!ledger.has(code)) ledger.set(code, { commits: 0, uses: 0 });
  return ledger.get(code);
}

function send(stream, status, body, headers = {}) {
  stream.respond({
    ':status': status,
    'content-type': 'application/json',
    ...headers,
  });
  stream.end(JSON.stringify(body));
}

function readBody(stream) {
  return new Promise((resolve) => {
    const chunks = [];
    stream.on('data', (c) => chunks.push(c));
    stream.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    stream.on('error', () => resolve(''));
  });
}

const server = http2.createSecureServer({ key, cert, allowHTTP1: false });

server.on('stream', async (stream, headers) => {
  const method = headers[':method'];
  const route = headers[':path'] || '/';
  const url = new URL(route, `https://${HOST}:${PORT}`);
  const pathname = url.pathname;

  if (method === 'GET' && pathname === '/health') {
    return send(stream, 200, { ok: true, protocol: 'h2' });
  }

  const stateMatch = pathname.match(/^\/state\/([^/]+)$/);
  if (method === 'GET' && stateMatch) {
    const rec = ledger.get(decodeURIComponent(stateMatch[1])) || { commits: 0, uses: 0 };
    return send(stream, 200, { ok: true, code: decodeURIComponent(stateMatch[1]), ...rec });
  }

  if (method === 'POST' && (pathname === '/redeem-h2' || pathname === '/redeem-h2-safe')) {
    const raw = await readBody(stream);
    let body;
    try {
      body = JSON.parse(raw || '{}');
    } catch (_) {
      return send(stream, 400, { error: 'json required' });
    }
    const code = String(body.code || '');
    if (!code) return send(stream, 400, { error: 'code required' });
    const rec = entry(code);
    rec.uses += 1;

    if (pathname === '/redeem-h2') {
      /* THE BUG: read, yield, then write. Every stream that arrives inside the
         await window observes commits === 0 and proceeds. */
      const seen = rec.commits;
      await new Promise((resolve) => setTimeout(resolve, 40));
      if (seen >= 1) {
        return send(stream, 409, { ok: false, error: 'already redeemed', commits: rec.commits });
      }
      rec.commits += 1;
      return send(stream, 200, { ok: true, code, commits: rec.commits });
    }

    /* HARDENED: the counter is the lock. No await between read and write, so
       concurrency cannot interleave, and the second caller sees commits === 1. */
    if (rec.commits >= 1) {
      return send(stream, 409, { ok: false, error: 'already redeemed', commits: rec.commits });
    }
    rec.commits += 1;
    return send(stream, 200, { ok: true, code, commits: rec.commits });
  }

  send(stream, 404, { error: 'no such route', method, pathname });
});

server.on('session', (session) => {
  session.on('error', () => { /* a torn-down probe must not kill the fixture */ });
});

server.listen(PORT, HOST, () => {
  console.log(`h2 lab listening on https://${HOST}:${PORT}`);
  console.log(`routes: 2 redeem (+2 readback)`);
});

process.on('SIGTERM', () => server.close(() => process.exit(0)));

module.exports = { server, PORT };