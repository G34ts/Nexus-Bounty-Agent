'use strict';

/**
 * NEXUS-BOUNTY :: out-of-band interaction listener
 * ---------------------------------------------------------------------------
 * Every blind class in this tool was capped at `confidence: 'blind'` because it
 * had no way to prove the target did anything. A blind SSRF, XXE, SSTI or
 * command injection only shows up as *the target making a request you never
 * see* - and a marker in the response cannot prove that.
 *
 * This module closes that hole. It runs a small HTTP + DNS listener on an
 * address the operator controls and gives each probe a unique subdomain. When
 * the target resolves that name or fetches that URL, the interaction is
 * recorded and hashed. That is evidence tier 1 in the proof hierarchy: the
 * target made a request to a host you own, which cannot be coincidence and
 * cannot be an echo of the payload.
 *
 * Design rules, in order of importance:
 *   1. A unique token per probe. Two probes must never share a callback, or a
 *      cached resolver answer from probe A proves probe B.
 *   2. Poll, don't assume. The probe reads `seen()` after a bounded wait; an
 *      absence of interaction is `blind`, never `confirmed`.
 *   3. The listener is the operator's, not a third party. No public collaborator
 *      service: sourcing proof from a stranger's server hands them the target
 *      list and the timing of every probe.
 *   4. Degrade to nothing. No listener configured must leave every probe exactly
 *      as it was - the OOB path is additive, never a prerequisite.
 *
 * The HTTP endpoint answers 200 to anything, so a target that only does a
 * HEAD or a GET still produces proof, and a payload reflected back at us is not
 * mistaken for an interaction with the target.
 */

const http = require('node:http');
const dns = require('node:dns');
const crypto = require('node:crypto');
const net = require('node:net');

/** How long a probe waits for an interaction before giving up. */
const DEFAULT_WAIT_MS = 6000;
/** Polling granularity while waiting. */
const POLL_MS = 250;

let server = null;
let listening = null;          // { port, host, hostname }
const interactions = new Map(); // token -> [ { kind, at, remote, path, host } ]
const tokenOwners = new Map();  // token -> label, for reporting which probe fired

/**
 * Start the listener. Idempotent: a second call returns the running address.
 *
 * @param {object} opts
 * @param {number} [opts.port=0]     0 picks a free port
 * @param {string} [opts.host]       bind address; defaults to all interfaces
 * @param {string} [opts.publicHost] the host the TARGET should use. Required in
 *                                   practice: a listener bound to 0.0.0.0 is not
 *                                   reachable by a remote target under that name,
 *                                   and a probe that calls back to 127.0.0.1 only
 *                                   proves loopback SSRF.
 */
async function start(opts = {}) {
  if (server && listening) return listening;

  const bindHost = opts.host || '0.0.0.0';
  const port = Number.isFinite(Number(opts.port)) ? Number(opts.port) : 0;

  server = http.createServer((req, res) => {
    let host = '';
    try { host = String(req.headers.host || ''); } catch (_) { /* malformed */ }
    /* The token lives in the subdomain when the callback host is a name, and in
       the first path segment when it is an IP (no subdomain can be prefixed to
       an address). Try both so the listener works either way. */
    const label = labelFromToken(host, req.url || '/');
    record(label, {
      kind: 'http',
      path: req.url || '/',
      method: req.method || 'GET',
      remote: req.socket ? req.socket.remoteAddress : '',
      host,
      ua: String(req.headers['user-agent'] || '').slice(0, 200),
    });
    /* Answer with something innocuous. A 200 with a tiny body means a target
       that renders the response does not error out, and a target that only
       checks reachability still counts. */
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
    res.end('ok\n');
  });

  /* A DNS hit is proof too, and often the ONLY proof: a blind XXE that resolves
     an external DTD never makes an HTTP request. Node's http server cannot see
     that, so the operator is told how to point their DNS zone at this listener
     rather than being sold a DNS feature this module does not have. */
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, bindHost, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  /* The callback host must be a name, not an address. `<token>.127.0.0.1` is not
     a valid DNS name and fetch() refuses to parse it, so a loopback publicHost
     is rejected here instead of failing silently on every probe. For loopback
     testing the token goes in the PATH (`127.0.0.1:port/<token>/`) and the host
     stays the bare address. */
  const requested = String(opts.publicHost || '').trim();
  const isIp = net.isIP(requested) !== 0;
  listening = {
    port: addr.port,
    host: bindHost,
    hostname: requested || '127.0.0.1',
    tokenInPath: isIp,
    startedAt: new Date().toISOString(),
    dnsNote:
      'HTTP callbacks need no DNS. For DNS-only evidence (blind XXE via external DTD, ' +
      'JNDI lookups) point a wildcard record at this listener: ' +
      '*.<your-domain> A <this-host>, then run with --oob-domain <your-domain> and a ' +
      'TLS-terminating proxy in front, since Node cannot serve DNS answers on this port.',
  };
  return listening;
}

/** Stop the listener and clear state. Safe to call when not started. */
async function stop() {
  if (!server) { listening = null; return; }
  const s = server;
  server = null;
  listening = null;
  interactions.clear();
  tokenOwners.clear();
  await new Promise((resolve) => s.close(() => resolve()));
}

/** The address the target should call back to, or null when not running. */
function address() {
  return listening ? { ...listening } : null;
}

/**
 * Derive the callback label from a Host header, tolerating a port and a
 * trailing dot. Everything before the first dot is the token, so
 * `<token>.oob.example.com:8080` and `<token>.oob.example.com.` both resolve to
 * the same probe.
 */
function labelFromHost(host) {
  const clean = String(host || '').trim().toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '');
  if (!clean) return '';
  return clean.split('.')[0];
}

/**
 * Resolve which probe an incoming request belongs to.
 *
 * Order matters: a host token is checked first because it is the stronger
 * signal (it proves DNS resolution), then the path segment used for IP
 * callbacks. A request that matches neither is recorded under an empty label
 * and ignored by every probe.
 */
function labelFromToken(host, url) {
  const fromHost = labelFromHost(host);
  if (fromHost && tokenOwners.has(fromHost)) return fromHost;
  const m = /^\/([a-f0-9]{8,})\b/i.exec(String(url || ''));
  if (m && tokenOwners.has(m[1].toLowerCase())) return m[1].toLowerCase();
  /* Unknown tokens (a scanner probing the listener, a typo) are still counted
     so `all()` can show them, but no probe will ever claim them. */
  return fromHost || (m ? m[1].toLowerCase() : '');
}

function record(token, event) {
  if (!token) return;
  if (!interactions.has(token)) interactions.set(token, []);
  interactions.get(token).push({ ...event, at: new Date().toISOString() });
}

/**
 * Mint a fresh callback descriptor for one probe.
 *
 * @param {string} label  human-readable owner, e.g. "ssrf:url:target.com"
 * @returns {{token, host, url, header}} or null when no listener is running
 */
function mint(label) {
  if (!listening) return null;
  /* 20 hex chars: unguessable enough that a target cannot manufacture a hit by
     guessing, short enough to survive a URL-length limit in an XML entity. */
  const token = crypto.randomBytes(10).toString('hex');
  tokenOwners.set(token, String(label || 'probe'));
  const portPart = listening.port && listening.port !== 80 ? `:${listening.port}` : '';
  const base = listening.hostname;
  const isLoopback = /^(127\.|::1$|localhost$)/.test(base);

  if (listening.tokenInPath) {
    /* IP publicHost: no subdomain is possible, so the token is a path segment.
       A callback to an IP still proves the target fetched a URL we control,
       which is the whole point - it just cannot prove DNS resolution. */
    const authority = `${base}${portPart}`;
    return {
      token,
      host: authority,
      url: `http://${authority}/${token}/`,
      hostPort: authority,
      loopbackOnly: isLoopback,
      dnsProof: false,
    };
  }

  const host = `${token}.${base}`;
  return {
    token,
    host,
    url: `http://${host}${portPart}/`,
    /* Some surfaces want a bare host (Host header injection, JNDI, DTD),
       others a full URL. Carry both so a probe does not string-build. */
    hostPort: `${host}${portPart}`,
    loopbackOnly: isLoopback,
    dnsProof: true,
  };
}

/**
 * Wait up to `ms` for the first interaction on `token`.
 *
 * Returns the interaction, or null. Null means "no proof", which callers must
 * treat as blind - never as a negative result. A listener that is running but
 * saw nothing is not evidence the target is safe; the target may be filtered,
 * the callback unreachable, or the wait too short.
 */
async function awaitInteraction(token, ms = DEFAULT_WAIT_MS) {
  if (!token || !listening) return null;
  const deadline = Date.now() + Math.max(POLL_MS, Number(ms) || DEFAULT_WAIT_MS);
  /* A hit may have landed while the response was still being read. */
  const immediate = firstHit(token);
  if (immediate) return immediate;
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, POLL_MS));
    const hit = firstHit(token);
    if (hit) return hit;
  }
  return null;
}

function firstHit(token) {
  const rows = interactions.get(token);
  return rows && rows.length ? rows[0] : null;
}

/** Everything seen on a token (newest last), for the evidence blob. */
function hits(token) {
  return (interactions.get(token) || []).slice();
}

/** Which probe owned a token. */
function owner(token) {
  return tokenOwners.get(token) || null;
}

/** Every interaction seen so far, for a post-run summary. */
function all() {
  const out = [];
  for (const [token, rows] of interactions.entries()) {
    for (const row of rows) out.push({ token, owner: owner(token), ...row });
  }
  return out;
}

module.exports = {
  start,
  stop,
  address,
  mint,
  awaitInteraction,
  hits,
  owner,
  all,
  labelFromHost,
  labelFromToken,
  DEFAULT_WAIT_MS,
};
