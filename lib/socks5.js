'use strict';

/**
 * NEXUS-BOUNTY :: SOCKS5 dialer
 * ---------------------------------------------------------------------------
 * The CLI tools (subfinder, httpx, katana, nuclei) take `-proxy socks5://…`
 * natively. The Node probe does not: it speaks HTTP through undici, and undici
 * only ships an HTTP CONNECT proxy agent. A SOCKS5 scan therefore ran every
 * stage except the family probes, and the stage was cut off with
 * "SOCKS5 proxy is not supported" — the quietest possible failure, because the
 * rest of the scan still looked complete.
 *
 * This is the missing dialer: a minimal RFC 1928 CONNECT client (no-auth and
 * username/password), wrapped as an undici `connect` function so
 * `fetch(url, { dispatcher })` goes through the same exit as the CLI tools.
 *
 * Deliberately small: CONNECT to one host, no BIND, no UDP ASSOCIATE, no
 * library. Every byte is visible here, which is what an egress component in a
 * scanner should look like.
 */

const net = require('node:net');
const tls = require('node:tls');

const METHODS = { NO_AUTH: 0x00, USER_PASS: 0x02 };
const REPLIES = {
  0x01: 'general SOCKS server failure',
  0x02: 'connection not allowed by ruleset',
  0x03: 'network unreachable',
  0x04: 'host unreachable',
  0x05: 'connection refused',
  0x06: 'TTL expired',
  0x07: 'command not supported',
  0x08: 'address type not supported',
};

/** http(s)://, socks5:// and socks5h:// (h = resolve at the proxy). */
function parseProxy(input) {
  const raw = String(input || '').trim();
  if (!raw) return null;
  let url;
  try {
    url = new URL(raw.includes('://') ? raw : `socks5://${raw}`);
  } catch (_) {
    return null;
  }
  const scheme = url.protocol.replace(':', '').toLowerCase();
  /* SOCKS4 is a different protocol, not a spelling of SOCKS5. Reject it here
     so the operator gets one clear message instead of a handshake timeout. */
  if (!['socks5', 'socks5h', 'http', 'https'].includes(scheme)) return null;
  const port = Number(url.port) || (scheme.startsWith('socks') ? 1080 : 8080);
  if (!url.hostname) return null;
  return {
    scheme,
    host: url.hostname,
    port,
    username: decodeURIComponent(url.username || ''),
    password: decodeURIComponent(url.password || ''),
    isSocks: scheme.startsWith('socks'),
  };
}

/** Byte reader that survives the chunk boundaries a proxy is free to use. */
function makeReader(socket) {
  let buffer = Buffer.alloc(0);
  let failure = null;
  const pending = [];

  const pump = () => {
    while (pending.length) {
      const next = pending[0];
      if (failure) {
        pending.shift();
        next.reject(failure);
        continue;
      }
      if (buffer.length >= next.n) {
        const out = buffer.subarray(0, next.n);
        buffer = buffer.subarray(next.n);
        pending.shift();
        next.resolve(out);
        continue;
      }
      break;
    }
  };
  const onData = (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    pump();
  };
  const onError = (err) => {
    failure = failure || err;
    pump();
  };
  const onClose = () => {
    failure = failure || new Error('SOCKS proxy closed the connection');
    pump();
  };
  socket.on('data', onData);
  socket.on('error', onError);
  socket.on('close', onClose);

  return {
    read(n) {
      return new Promise((resolve, reject) => {
        pending.push({ n, resolve, reject });
        pump();
      });
    },
    takeLeftover() {
      const out = buffer;
      buffer = Buffer.alloc(0);
      return out;
    },
    dispose() {
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('close', onClose);
    },
  };
}

function encodeTarget(host, port) {
  const hostname = String(host || '').replace(/^\[|\]$/g, '');
  let address;
  if (net.isIPv4(hostname)) {
    address = Buffer.concat([Buffer.from([0x01]), Buffer.from(hostname.split('.').map(Number))]);
  } else if (net.isIPv6(hostname)) {
    const groups = hostname.split(':');
    const buf = Buffer.alloc(16);
    const head = groups.slice(0, groups.indexOf('') === -1 ? groups.length : groups.indexOf(''));
    const tail = groups.indexOf('') === -1 ? [] : groups.slice(groups.indexOf('') + 1);
    const full = [...head, ...Array(Math.max(0, 8 - head.length - tail.length)).fill('0'), ...tail];
    full.forEach((group, index) => buf.writeUInt16BE(parseInt(group || '0', 16) & 0xffff, index * 2));
    address = Buffer.concat([Buffer.from([0x04]), buf]);
  } else {
    const name = Buffer.from(hostname.slice(0, 255), 'utf8');
    address = Buffer.concat([Buffer.from([0x03, name.length]), name]);
  }
  const portBuf = Buffer.alloc(2);
  portBuf.writeUInt16BE(Number(port) || 0, 0);
  return Buffer.concat([address, portBuf]);
}

/**
 * Open a TCP stream to `host:port` through the proxy. Resolves with a connected
 * socket; the caller (TLS or undici) owns it afterwards.
 *
 * @param {object} options
 * @param {object} options.proxy   result of parseProxy()
 * @param {string} options.host    target host
 * @param {number} options.port    target port
 * @param {number} [options.timeoutMs]
 * @returns {Promise<net.Socket>}
 */
function dialSocks5({ proxy, host, port, timeoutMs = 15_000 }) {
  return new Promise((resolve, reject) => {
    if (!proxy || !proxy.isSocks) {
      reject(new Error('dialSocks5 needs a socks proxy'));
      return;
    }
    if (proxy.scheme === 'socks4' || proxy.scheme === 'socks4a') {
      reject(new Error('SOCKS4 is not supported; use socks5:// or socks5h://'));
      return;
    }

    const socket = net.connect({ host: proxy.host, port: proxy.port });
    let settled = false;
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) {
        try { socket.destroy(); } catch (_) { /* already gone */ }
        reject(err);
      } else {
        resolve(value);
      }
    };
    const timer = setTimeout(() => finish(new Error(`SOCKS5 proxy did not answer within ${timeoutMs}ms`)), timeoutMs);
    timer.unref?.();

    socket.once('error', (err) => finish(err));
    socket.once('connect', async () => {
      const reader = makeReader(socket);
      try {
        const wantsAuth = Boolean(proxy.username || proxy.password);
        const methods = wantsAuth ? [METHODS.NO_AUTH, METHODS.USER_PASS] : [METHODS.NO_AUTH];
        socket.write(Buffer.from([0x05, methods.length, ...methods]));

        const greeting = await reader.read(2);
        if (greeting[0] !== 0x05) throw new Error('proxy is not a SOCKS5 server');
        if (greeting[1] === 0xff) throw new Error('proxy rejected every authentication method');

        if (greeting[1] === METHODS.USER_PASS) {
          if (!wantsAuth) throw new Error('proxy demands username/password; set socks5://user:pass@host:port');
          const user = Buffer.from(proxy.username, 'utf8');
          const pass = Buffer.from(proxy.password, 'utf8');
          socket.write(Buffer.concat([
            Buffer.from([0x01, user.length]), user,
            Buffer.from([pass.length]), pass,
          ]));
          const auth = await reader.read(2);
          if (auth[1] !== 0x00) throw new Error('proxy rejected the username/password');
        } else if (greeting[1] !== METHODS.NO_AUTH) {
          throw new Error(`proxy chose unsupported authentication method 0x${greeting[1].toString(16)}`);
        }

        socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), encodeTarget(host, port)]));

        const head = await reader.read(4);
        if (head[1] !== 0x00) {
          throw new Error(`SOCKS5 connect to ${host}:${port} failed: ${REPLIES[head[1]] || `reply 0x${head[1].toString(16)}`}`);
        }
        const atyp = head[3];
        if (atyp === 0x01) await reader.read(4 + 2);
        else if (atyp === 0x04) await reader.read(16 + 2);
        else if (atyp === 0x03) {
          const len = await reader.read(1);
          await reader.read(len[0] + 2);
        } else {
          throw new Error(`SOCKS5 reply used unknown address type 0x${atyp.toString(16)}`);
        }

        const leftover = reader.takeLeftover();
        reader.dispose();
        socket.removeAllListeners('error');
        if (leftover.length) socket.unshift(leftover);
        finish(null, socket);
      } catch (err) {
        reader.dispose();
        finish(err);
      }
    });
  });
}

/**
 * undici `connect` adapter: `new Agent({ connect: socksConnector(proxy) })`.
 * Handles the TLS wrap for https targets because a custom connector replaces
 * undici's own buildConnector entirely.
 */
function socksConnector(proxy, options = {}) {
  const timeoutMs = Number(options.timeoutMs) || 15_000;
  return function connect(connectOptions, callback) {
    const host = connectOptions.hostname || connectOptions.host;
    const port = Number(connectOptions.port) || (String(connectOptions.protocol) === 'https:' ? 443 : 80);
    dialSocks5({ proxy, host, port, timeoutMs })
      .then((socket) => {
        if (String(connectOptions.protocol) !== 'https:') {
          callback(null, socket);
          return;
        }
        const secure = tls.connect({
          socket,
          servername: connectOptions.servername || host,
          rejectUnauthorized: connectOptions.rejectUnauthorized !== false,
        });
        secure.once('secureConnect', () => callback(null, secure));
        secure.once('error', (err) => {
          try { secure.destroy(); } catch (_) { /* already gone */ }
          callback(err);
        });
      })
      .catch((err) => callback(err));
  };
}

module.exports = { parseProxy, dialSocks5, socksConnector, encodeTarget };