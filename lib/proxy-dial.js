'use strict';

/**
 * NEXUS-BOUNTY :: proxy dialer for the script engine
 * ---------------------------------------------------------------------------
 * The CLI tools get the proxy as a flag; the script engine dials sockets itself
 * (raw HTTP/1.1 for header fidelity, and a synchronous last-byte burst for
 * race testing), so it needs the same egress. Without this, every library and
 * family-script request left from the operator's own address while the rest of
 * the scan sat behind the proxy — the one invariant the proxy exists to keep.
 *
 * Two transports:
 *
 *   socks5:// / socks5h://   handshake via lib/socks5.js (remote DNS)
 *   http:// / https://       CONNECT tunnel to the proxy
 *
 * `http://` targets are tunnelled with CONNECT too, rather than proxy-absolute
 * request lines: one code path, and the request bytes on the wire stay
 * identical to a direct request, which is what the header/CRLF probes assert.
 */

const net = require('node:net');
const tls = require('node:tls');
const http = require('node:http');
const https = require('node:https');
const socks = require('./socks5');

const DEFAULT_TIMEOUT = 15_000;

function proxyLabel(parsed) {
  return `${parsed.scheme}://${parsed.host}${parsed.port ? `:${parsed.port}` : ''}`;
}

/** CONNECT host:port through an HTTP(S) proxy, resolve after "200 Connection established". */
function connectViaHttp(parsed, host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const proxyHost = parsed.host;
    const proxyPort = Number(parsed.port) || 8080;
    let settled = false;
    const done = (err, socket) => {
      if (settled) return;
      settled = true;
      if (err) {
        try { socket?.destroy(); } catch (_) { /* already gone */ }
        reject(err);
        return;
      }
      resolve(socket);
    };

    const socket = net.connect({ host: proxyHost, port: proxyPort });
    socket.setTimeout(timeoutMs, () => done(new Error(`proxy CONNECT timed out after ${timeoutMs} ms`)));
    socket.once('error', (err) => done(new Error(`proxy connect failed: ${err.message}`)));

    socket.once('connect', () => {
      const auth = parsed.username
        ? `Proxy-Authorization: Basic ${Buffer.from(`${parsed.username}:${parsed.password || ''}`).toString('base64')}\r\n`
        : '';
      socket.write(
        `CONNECT ${host}:${port} HTTP/1.1\r\n`
        + `Host: ${host}:${port}\r\n`
        + `${auth}`
        + 'Proxy-Connection: keep-alive\r\n\r\n',
      );
    });

    let buffer = Buffer.alloc(0);
    const onData = (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      const end = buffer.indexOf('\r\n\r\n');
      if (end < 0) {
        if (buffer.length > 16_384) done(new Error('proxy CONNECT response header too large'));
        return;
      }
      const head = buffer.subarray(0, end).toString('latin1');
      const status = Number((/^HTTP\/1\.[01]\s+(\d{3})/.exec(head.split('\r\n')[0] || '') || [])[1]);
      if (status !== 200) {
        done(new Error(`proxy refused CONNECT ${host}:${port} (HTTP ${status || '?'})`));
        return;
      }
      socket.removeListener('data', onData);
      socket.setTimeout(0);
      const rest = buffer.subarray(end + 4);
      if (rest.length) socket.unshift(rest);
      done(null, socket);
    };
    socket.on('data', onData);
  });
}

function wrapTls(socket, servername, insecure) {
  return new Promise((resolve, reject) => {
    const secure = tls.connect({
      socket,
      servername: /^[\d.]+$/.test(String(servername || '')) ? undefined : servername,
      rejectUnauthorized: insecure !== true,
    });
    secure.once('secureConnect', () => resolve(secure));
    secure.once('error', (err) => {
      try { secure.destroy(); } catch (_) { /* already gone */ }
      reject(err);
    });
  });
}

/**
 * @param {string} proxyStr  http://, https://, socks5:// or socks5h://host:port
 * @param {object} [options] { timeoutMs }
 */
function createDialer(proxyStr, { timeoutMs = DEFAULT_TIMEOUT } = {}) {
  const parsed = socks.parseProxy(proxyStr);
  if (!parsed) {
    const err = new Error('proxy must be http(s):// or socks5://host:port');
    err.code = 'INVALID_PROXY';
    throw err;
  }

  const cache = new Map();

  /**
   * Resolve with a socket connected to host:port (TLS handshake already done
   * when `secure` is true), through the proxy.
   */
  function dial({ host, port, secure = false, servername = null, insecure = false, timeoutMs: perCall } = {}) {
    const target = String(host || '');
    const targetPort = Number(port) || (secure ? 443 : 80);
    if (!target) return Promise.reject(new Error('proxy dial: host is required'));
    const budget = Number(perCall) || timeoutMs;
    const base = parsed.isSocks
      ? new Promise((resolve, reject) => {
        socks.dialSocks5({ proxy: parsed, host: target, port: targetPort, timeoutMs: budget })
          .then(resolve)
          .catch(reject);
      })
      : connectViaHttp(parsed, target, targetPort, budget);
    return secure ? base.then((socket) => wrapTls(socket, servername || target, insecure)) : base;
  }

  /**
   * An http(s).Agent that dials through the proxy. Passing this to
   * node:http.request keeps the ClientRequest API (headers, streams) while the
   * socket itself comes from the proxy.
   */
  function agentFor(protocol) {
    const key = String(protocol).startsWith('https') ? 'https' : 'http';
    if (cache.has(key)) return cache.get(key);
    const Agent = key === 'https' ? https.Agent : http.Agent;
    const agent = new Agent({ keepAlive: false });
    /* An Agent's constructor options do not carry createConnection (it silently
       falls back to net.connect and the request goes direct), so the method is
       replaced on the instance. */
    agent.createConnection = (opts, callback) => {
      dial({
        host: opts.host || opts.hostname,
        port: opts.port,
        secure: key === 'https',
        servername: opts.servername || opts.host || opts.hostname,
        insecure: opts.rejectUnauthorized === false,
      }).then((socket) => callback(null, socket)).catch((err) => callback(err));
    };
    cache.set(key, agent);
    return agent;
  }

  function dispose() {
    for (const agent of cache.values()) {
      try { agent.destroy(); } catch (_) { /* already gone */ }
    }
    cache.clear();
  }

  return { dial, agentFor, dispose, label: proxyLabel(parsed), parsed };
}

module.exports = { createDialer };