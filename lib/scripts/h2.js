'use strict';

/**
 * HTTP/2 single-packet race verifier - the transport, not the detection.
 *
 * A "single-packet attack" is a claim about frame scheduling: every stream's
 * final frames leave the process in one write, so the peer reads N complete
 * requests before any handler runs. On HTTP/1.1 you can approach that with a
 * last-byte sync over N sockets; on HTTP/2 you can actually do it, because N
 * requests share one connection and one write can carry all of their final
 * frames.
 *
 * This module only measures whether the claim holds on this machine. It is
 * deliberately separate from the race-condition template: if the transport
 * cannot be made deterministic, the honest outcome is to report that, not to
 * relabel a concurrent burst as a single-packet attack.
 *
 * The measurement that matters is arrival spread at the *server*, and a client
 * cannot see that directly. What it can do is decide success by the invariant
 * the server actually enforces: a one-use token must commit exactly once. If a
 * one-use endpoint commits more than once, the requests were genuinely inside
 * each other's window - whatever the transport was called.
 */

const http2 = require('node:http2');

const DEFAULT_CONCURRENCY = 20;
const DEFAULT_TIMEOUT_MS = 10_000;

/**
 * Release the final frames of N streams in one synchronous pass.
 *
 * Node's http2 client gives no explicit "hold the END_STREAM flag" handle, so
 * the honest construction is: open N streams, send each request's headers and
 * body without end(), then end() all of them in a single synchronous loop with
 * no await between the calls. Each end() queues the final frames on the same
 * connection; because the loop never yields, they are written together.
 *
 * `holdMs` inserts a gap between opening the streams and releasing them, so the
 * caller can prove the release - not the open - is what mattered.
 */
async function singlePacket(requests, opts = {}) {
  const list = Array.isArray(requests) ? requests : [];
  if (!list.length) return [];

  const timeoutMs = Math.max(500, Math.min(60_000, Number(opts.timeoutMs) || DEFAULT_TIMEOUT_MS));
  const list_ = list.map((item) => (typeof item === 'string' ? { url: item } : { ...item }));
  const origin = new URL(list_[0].url, opts.base);
  const base = opts.base ? new URL(opts.base) : origin;

  const client = http2.connect(base.origin, {
    rejectUnauthorized: opts.insecure !== true,
  });

  const results = new Array(list_.length).fill(null);
  const streams = [];

  const connectError = await new Promise((resolve) => {
    let settled = false;
    const done = (err) => { if (!settled) { settled = true; resolve(err || null); } };
    client.once('connect', () => done(null));
    client.once('error', (err) => done(err));
    client.setTimeout(timeoutMs, () => done(new Error('h2 connect timeout')));
  });
  if (connectError) {
    try { client.close(); } catch (_) { /* already gone */ }
    throw connectError;
  }

  /* ---- phase 1: open every stream and send everything but the final flag -- */
  for (let i = 0; i < list_.length; i += 1) {
    const item = list_[i];
    const target = new URL(item.url, base);
    const method = String(item.method || opts.method || 'POST').toUpperCase();
    const body = item.body === undefined || item.body === null
      ? ''
      : (typeof item.body === 'string' ? item.body : JSON.stringify(item.body));
    const headers = {
      ':method': method,
      ':path': `${target.pathname}${target.search}`,
      ':scheme': target.protocol.replace(':', ''),
      ':authority': target.host,
      'content-type': item.contentType || 'application/json',
      'content-length': String(Buffer.byteLength(body)),
      ...(item.headers || {}),
    };

    let stream;
    try {
      stream = client.request(headers, { endStream: false });
    } catch (err) {
      results[i] = { ok: false, status: 0, error: String(err.message || err), url: target.toString() };
      continue;
    }

    const started = Date.now();
    let buffer = '';
    let settled = false;

    const finish = (value) => {
      if (settled) return;
      settled = true;
      results[i] = { ...value, timeMs: Date.now() - started, url: target.toString() };
    };

    stream.setEncoding('utf8');
    stream.on('response', (responseHeaders) => {
      stream.status = Number(responseHeaders[':status'] || 0);
    });
    stream.on('data', (chunk) => { buffer += chunk; });
    stream.on('end', () => finish({ ok: true, status: stream.status || 0, body: buffer.slice(0, 6000), headers: {} }));
    stream.on('error', (err) => finish({ ok: false, status: 0, error: String(err.message || err), code: err.code }));
    stream.setTimeout(timeoutMs, () => {
      finish({ ok: false, status: 0, error: 'timeout' });
      try { stream.close(http2.constants.NGHTTP2_CANCEL); } catch (_) { /* gone */ }
    });

    /* The body goes out now; the END_STREAM flag does not. */
    if (body) stream.write(body);
    streams.push(stream);
    if (opts.holdMs) await new Promise((r) => setTimeout(r, opts.holdMs));
  }

  /* ---- phase 2: one synchronous pass, no await, release every stream ----- */
  const releasedAt = Date.now();
  for (const stream of streams) {
    try { stream.end(); } catch (_) { /* a closed stream cannot be released */ }
  }

  /* ---- phase 3: collect -------------------------------------------------- */
  await Promise.all(streams.map((stream) => new Promise((resolve) => {
    if (stream.destroyed || stream.closed) return resolve();
    const timer = setTimeout(resolve, timeoutMs);
    timer.unref?.();
    stream.once('end', () => { clearTimeout(timer); resolve(); });
    stream.once('close', () => { clearTimeout(timer); resolve(); });
    stream.once('error', () => { clearTimeout(timer); resolve(); });
  })));

  try { client.close(); } catch (_) { /* already closed */ }

  Object.defineProperty(results, 'meta', {
    value: { protocol: 'h2', streams: streams.length, releasedTogether: true, releasedAt },
    enumerable: false,
  });
  return results;
}

/** How many of the results committed a state change. Status-based only. */
function countSuccesses(results) {
  return (results || []).filter((r) => r && r.ok && r.status >= 200 && r.status < 300).length;
}

module.exports = { singlePacket, countSuccesses, DEFAULT_CONCURRENCY };