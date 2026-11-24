'use strict';

/**
 * NEXUS-BOUNTY :: script execution engine
 * ---------------------------------------------------------------------------
 * One template run is one target, one budget, one timeout, and a stream of
 * structured findings. Templates are trusted code from this repository; they
 * are not user-supplied, so they run in-process. What is *not* trusted is the
 * target: every request goes through the scope gate before a socket opens.
 *
 * Design rules:
 *   - A template never touches fetch directly. `ctx.http` gives it a bounded,
 *     timeout-controlled, redirect-manual client and enforces same-host by
 *     default.
 *   - A request that times out returns `{ ok:false, error:'timeout' }` instead
 *     of throwing, so a blind spot becomes evidence rather than a dead run.
 *   - The budget is a hard cap. `ctx.http` throws BUDGET and the engine keeps
 *     the findings collected so far.
 */

const crypto = require('node:crypto');
const httpModule = require('node:http');
const wafBlock = require('../waf-block');
const backoff = require('../backoff');
const httpsModule = require('node:https');
const registry = require('./registry');
const rolesModule = require('./roles');

const MAX_BODY = 512 * 1024;
const DEFAULT_TIMEOUT_MS = 12_000;
const DEFAULT_RUN_TIMEOUT_MS = 120_000;
const DEFAULT_BUDGET = 120;
const DEFAULT_UA =
  process.env.NEXUS_SCRIPT_UA ||
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const SEVERITY_MAP = { critical: 'Critical', high: 'High', medium: 'High', med: 'Med', low: 'Low', info: 'Low' };

function normalizeTarget(input) {
  let raw = String(input || '').trim();
  if (!raw) throw new Error('target is required');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = `https://${raw}`;
  const url = new URL(raw);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('target must be http(s)');
  }
  url.hash = '';
  return url;
}

function coerce(value, type) {
  if (type === 'number') {
    const n = Number(value);
    return Number.isFinite(n) ? n : 0;
  }
  if (type === 'boolean') return value === true || value === 'true' || value === '1' || value === 'on';
  return value === undefined || value === null ? '' : String(value);
}

function mergeParams(template, input = {}) {
  const params = {};
  for (const spec of template.params || []) {
    const has = Object.prototype.hasOwnProperty.call(input, spec.name);
    const raw = has ? input[spec.name] : spec.default;
    params[spec.name] = coerce(raw, spec.type || 'string');
    if (spec.required && (params[spec.name] === '' || params[spec.name] === undefined)) {
      throw new Error(`parameter "${spec.label || spec.name}" is required`);
    }
  }
  /* Keep operator-supplied params the template did not declare, so a future
     template can accept an experimental knob without a registry change. */
  for (const [key, value] of Object.entries(input || {})) {
    if (!(key in params) && /^[a-zA-Z][a-zA-Z0-9_]*$/.test(key)) params[key] = value;
  }
  return params;
}

function createContext({ template, target, params, options, emit }) {
  const base = normalizeTarget(target);
  const budget = { used: 0, max: Math.max(1, Math.min(1000, Number(options.maxRequests) || DEFAULT_BUDGET)) };
  const findings = [];
  /* endpoint -> reason, for every response the WAF blocked during this run. */
  const blockedResponses = new Map();
  /* Reason the FIRST response of the run was a block, if it was. Comparative
     templates are meaningless from that point on. */
  let baselineBlocked = '';
  let sawFirstResponse = false;
  const logs = [];
  const errors = [];
  const headers = {
    'User-Agent': options.userAgent || DEFAULT_UA,
    Accept: options.accept || '*/*',
  };
  if (options.cookie) headers.Cookie = String(options.cookie);
  /* One dialer per run: the engine opens raw sockets, so a scan proxy has to be
     applied here or every library/family request leaves from the operator. */
  const proxyDial = options.proxy ? require('../proxy-dial').createDialer(options.proxy) : null;
  for (const [key, value] of Object.entries(options.headers || {})) {
    if (/^[a-zA-Z0-9-]+$/.test(key)) headers[key] = String(value);
  }

  /* Named identities. A run with one cookie still gets the `default` role, so
     older templates and CLI invocations behave exactly as before. */
  const roles = rolesModule.parseRoles(options.roles, { cookie: options.cookie, headers: options.headers });

  /** Apply `as: 'bob'` / `as: 'anon'` to a header bag. No `as` = untouched. */
  const identity = (bag, as) => {
    if (as === undefined || as === null || as === '') return bag;
    return rolesModule.apply(bag, roles, as);
  };

  const emitEvent = (type, data) => {
    if (typeof emit !== 'function') return;
    try { emit({ type, data }); } catch (_) { /* a dead socket must not kill the run */ }
  };

  const log = (message) => {
    const line = String(message ?? '');
    logs.push(line);
    if (logs.length > 500) logs.shift();
    emitEvent('log', { line });
  };

  const finding = (input = {}) => {
    const severity = SEVERITY_MAP[String(input.severity || template.severity).toLowerCase()] || 'Med';

    /* A finding whose evidence came from a WAF block page is not a finding.
       The engine tracks every response that was a block; if the finding's
       endpoint was last seen as a block, or if any block was observed during
       this run and the template is comparing responses, the claim is refused.
       Tracking responses is deterministic; guessing from evidence text is not. */
    /* A block on the FIRST response taints the whole run.
     *
     * Every comparative template works the same way: take a baseline, then
     * change one thing. If the baseline was a block page, nothing measured
     * afterwards is an application answer - the "difference" a template finds is
     * the firewall's. This was the live failure: a 403-bypass template took a
     * block page as its baseline, sent X-Original-URL, got a 200 from a route
     * the WAF did not match, and reported a bypass of a page that was never
     * protected.
     *
     * Matching on the finding's endpoint cannot catch it, because the bypass
     * variant legitimately requests a different path than the baseline. */
    if (baselineBlocked) {
      emitEvent('log', {
        line: `${template.id} · finding suppressed: the baseline response was a WAF block (${baselineBlocked}), so no comparison in this run is meaningful`,
      });
      return null;
    }
    /* A block on the finding's own endpoint is also disqualifying. */
    if (blockedResponses.size) {
      const endpoint = String(input.endpoint || '').trim();
      const hit = blockedResponses.get(endpoint);
      if (hit) {
        emitEvent('log', { line: `${template.id} · finding suppressed: ${endpoint} answered with a WAF block (${hit})` });
        return null;
      }
    }
    const item = {
      severity,
      title: String(input.title || template.name).slice(0, 300),
      endpoint: String(input.endpoint || base.toString()).slice(0, 2048),
      param: input.param ? String(input.param).slice(0, 120) : '',
      payload: input.payload ? String(input.payload).slice(0, 500) : '',
      confidence: ['confirmed', 'likely', 'heuristic'].includes(input.confidence)
        ? input.confidence
        : 'likely',
      evidence: input.evidence ?? '',
      note: input.note ? String(input.note).slice(0, 1000) : '',
      /* The attack family this finding belongs to, when the template knows it.
         It feeds the fingerprint, so a CVE sweep hit and the family-stage hit
         for the same probe collapse into one row instead of two. */
      family: input.family ? String(input.family).slice(0, 40) : '',
      at: new Date().toISOString(),
    };
    findings.push(item);
    emitEvent('finding', item);
    return item;
  };

  const url = (pathOrUrl, query) => {
    const next = new URL(pathOrUrl, base);
    if (query && typeof query === 'object') {
      for (const [key, value] of Object.entries(query)) {
        if (value === undefined || value === null) continue;
        next.searchParams.set(key, String(value));
      }
    }
    return next.toString();
  };

  /* Record what each response actually was. The library stage could not write a
     content type or a response class into its attempt rows because the engine
     never exposed one - the columns existed and stayed null on every claim. */
  const responses = [];
  /* A control is a request the detector made specifically to falsify its own
     signal. The template names it; the stage records it, so a claim can be
     reconstructed from evidence that actually exists rather than a null. */
  const controls = [];
  const recordControl = (ref) => {
    const value = String(ref || '').trim().slice(0, 200);
    if (value && !controls.includes(value)) controls.push(value);
    return value;
  };
  let cancelled = false;
  const activeRequests = new Set();
  const cancel = () => {
    cancelled = true;
    for (const req of activeRequests) {
      try { req.destroy(new Error('cancelled')); } catch (_) { /* ignore */ }
    }
    activeRequests.clear();
  };

  const recordResponse = (res) => {
    if (!res || typeof res !== 'object') return res;
    const rawHeaders = res.headers && typeof res.headers === 'object' ? res.headers : {};
    const compactHeaders = {};
    for (const key of ['retry-after', 'content-type', 'x-ratelimit-remaining', 'x-ratelimit-reset']) {
      const val = rawHeaders[key] !== undefined ? rawHeaders[key] : rawHeaders[key.replace(/(^|-)([a-z])/g, (_, d, c) => d + c.toUpperCase())];
      if (val !== undefined && val !== '') compactHeaders[key] = String(val).slice(0, 120);
    }
    responses.push({
      status: Number(res.status) || 0,
      contentType: String(compactHeaders['content-type'] || '').slice(0, 120),
      headers: compactHeaders,
      url: String(res.url || '').slice(0, 2048),
      timeMs: Number(res.timeMs) || 0,
      blocked: res.blocked === true,
    });
    if (responses.length > 50) responses.shift();
    return res;
  };

  async function http(pathOrUrl, opts = {}) {
    if (cancelled) {
      const err = new Error('script cancelled after timeout');
      err.code = 'TIMEOUT';
      throw err;
    }
    if (budget.used >= budget.max) {
      const err = new Error(`request budget exhausted (${budget.max})`);
      err.code = 'BUDGET';
      throw err;
    }
    const targetUrl = new URL(pathOrUrl, base);
    if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
      return { ok: false, status: 0, error: 'non-http scheme', url: targetUrl.toString(), timeMs: 0 };
    }
    if (!opts.allowCrossHost && targetUrl.hostname !== base.hostname) {
      return {
        ok: false,
        status: 0,
        error: `cross-host request blocked: ${targetUrl.hostname}`,
        url: targetUrl.toString(),
        timeMs: 0,
      };
    }

    budget.used += 1;

    /* JSON-body injection. The chosen target may be a mined body point rather
       than a query parameter. The template still builds `?param=payload`; here
       that value is moved into the captured body at its dotted path and sent as
       the real method. Templates need no changes, and the record below reports
       the shape actually sent. */
    let bodyAdapter = null;
    if (options.bodyInject && typeof options.bodyInject.rewrite === 'function') {
      try { bodyAdapter = options.bodyInject.rewrite(targetUrl.toString()); } catch (_) { bodyAdapter = null; }
    }
    const sendUrl = bodyAdapter ? bodyAdapter.url : targetUrl.toString();
    const sendTarget = bodyAdapter ? new URL(bodyAdapter.url) : targetUrl;
    const sendMethod = bodyAdapter ? bodyAdapter.method : String(opts.method || 'GET').toUpperCase();
    const sendBody = bodyAdapter ? bodyAdapter.body : opts.body;
    const sendHeaders = bodyAdapter
      ? { ...(opts.headers || {}), 'Content-Type': bodyAdapter.contentType }
      : (opts.headers || {});

        /* Browser egress. When the caller supplies a client bound to a real page,
           the probe leaves from the browser instead of Node's fetch — the only
           transport a client-fingerprinting WAF accepts. The engine's own scope and
           budget checks above still apply; the client adds its own origin guard. */
        if (typeof options.egressHttp === 'function') {
          const viaBrowser = await options.egressHttp(sendUrl, {
            method: sendMethod,
            headers: identity({ ...headers, ...sendHeaders }, opts.as),
            body: sendBody,
          });
          return recordResponse({
            ...viaBrowser,
            egress: 'browser',
            ...(bodyAdapter ? { injectedIn: 'body-json', injectedPath: bodyAdapter.path, method: sendMethod } : {}),
          });
        }

        const method = sendMethod;
        const timeoutMs = Math.max(500, Math.min(60_000, Number(opts.timeoutMs) || Number(options.timeoutMs) || DEFAULT_TIMEOUT_MS));
    if (options.delayMs) await sleep(options.delayMs);

    const requestHeaders = identity(
      { 'Accept-Encoding': 'identity', ...headers, ...sendHeaders },
      opts.as,
    );
    let body = sendBody;
    if (body && typeof body === 'object' && !(body instanceof Buffer)) {
      body = JSON.stringify(body);
      if (!Object.keys(requestHeaders).some((key) => key.toLowerCase() === 'content-type')) {
        requestHeaders['Content-Type'] = 'application/json';
      }
    }

    /* fetch() strips Origin, Host and Cookie as forbidden header names, which
       makes CORS, host-header and cache-poisoning probes silently test nothing.
       node:http does not have that restriction, so the engine uses it directly
       and keeps redirects manual. */
    const first = recordResponse(await new Promise((resolve) => {
      const started = Date.now();
      let settled = false;
      let request;
      const finish = (value) => {
        if (settled) return;
        settled = true;
        if (request) activeRequests.delete(request);
        resolve(value);
      };
      const lib = targetUrl.protocol === 'https:' ? httpsModule : httpModule;
      request = lib.request({
        protocol: targetUrl.protocol,
        hostname: targetUrl.hostname,
        port: targetUrl.port || (targetUrl.protocol === 'https:' ? 443 : 80),
        /* The adapted URL has the injected parameter removed from the query —
           it now travels in the body. Sending the original path would put the
           payload in BOTH places and the app would read the query one. */
        path: `${sendTarget.pathname}${sendTarget.search}`,
        ...(proxyDial ? { agent: proxyDial.agentFor(targetUrl.protocol) } : {}),
        method,
        headers: requestHeaders,
        rejectUnauthorized: !opts.insecure,
      }, (response) => {
        const chunks = [];
        let size = 0;
        let truncated = false;
        response.on('data', (chunk) => {
          size += chunk.length;
          if (size <= MAX_BODY) chunks.push(chunk);
          else {
            truncated = true;
            response.destroy();
          }
        });
        response.on('end', () => {
          const responseHeaders = {};
          for (const [key, value] of Object.entries(response.headers)) {
            responseHeaders[key.toLowerCase()] = Array.isArray(value) ? value.join(', ') : value;
          }
          const responseBody = Buffer.concat(chunks).toString('utf8').slice(0, MAX_BODY);
          const shaped = {
            ok: true,
            status: response.statusCode || 0,
            headers: responseHeaders,
            setCookie: response.headers['set-cookie'] || [],
            body: responseBody,
            truncated,
            timeMs: Date.now() - started,
            url: sendUrl,
            location: responseHeaders.location || '',
            ...(bodyAdapter
              ? { method, injectedIn: 'body-json', injectedPath: bodyAdapter.path, requestBody: bodyAdapter.body }
              : {}),
          };
          /* Every template gets the block verdict without importing anything.
             The engine used to return responses with no notion of a WAF, so a
             template comparing two bodies read a block page as a differential -
             the same failure the active probe had, in a second code path. */
          shaped.blocked = wafBlock.isBlocked(shaped);
          if (shaped.blocked) {
            shaped.blockReason = wafBlock.blockReason(shaped);
            blockedResponses.set(shaped.url, shaped.blockReason);
          }
          if (!sawFirstResponse) {
            sawFirstResponse = true;
            if (shaped.blocked) baselineBlocked = shaped.blockReason;
          }
          finish(shaped);
        });
        response.on('error', (err) => finish({
          ok: false, status: 0, error: String(err.message || err), timeMs: Date.now() - started, url: targetUrl.toString(),
        }));
      });
      request.on('error', (err) => {
        const message = err && err.message === 'timeout' ? 'timeout' : String(err.message || err);
        finish({ ok: false, status: 0, error: message, timeMs: Date.now() - started, url: targetUrl.toString() });
      });
      activeRequests.add(request);
      request.setTimeout(timeoutMs, () => request.destroy(new Error('timeout')));
      if (body && method !== 'GET' && method !== 'HEAD') request.write(body);
      request.end();
    }));

    /* One paced retry. A 429 is the host asking for time, not an answer: two
       attempts at full speed is how a soft limit becomes a ban. The retry is
       charged to the budget because it is a real request. */
    if (!cancelled && !opts._noRetry && backoff.isRetryable(first.status)) {
      await sleep(backoff.retryAfterMs(first.headers, 8000));
      if (cancelled) return first;
      budget.used += 1;
      return http(pathOrUrl, { ...opts, _noRetry: true });
    }
    return first;
  }

  /* ------------------------------------------------------------------- raw
   * A hand-built HTTP/1.1 request on a raw socket. ctx.http() normalises
   * headers through node:http, which makes it useless for protocol-level work:
   * duplicate Content-Length, Content-Length plus Transfer-Encoding, an
   * obs-folded header, or a request line with a space in the path all get
   * rejected or rewritten before a byte leaves the process. Desync detection
   * needs those bytes on the wire exactly as written.
   *
   * Returns the same shape as ctx.http(), plus `timedOut` and `raw`. A timeout
   * is evidence here, not an exception: a front-end that consumes one framing
   * and forwards another leaves the connection hanging, and that hang is the
   * signal.
   */
  async function raw(pathOrUrl, opts = {}) {
    if (budget.used >= budget.max) {
      const err = new Error(`request budget exhausted (${budget.max})`);
      err.code = 'BUDGET';
      throw err;
    }
    const targetUrl = new URL(pathOrUrl, base);
    if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
      return { ok: false, status: 0, error: 'non-http scheme', url: targetUrl.toString(), timeMs: 0, raw: '' };
    }
    if (!opts.allowCrossHost && targetUrl.hostname !== base.hostname) {
      return { ok: false, status: 0, error: `cross-host request blocked: ${targetUrl.hostname}`, url: targetUrl.toString(), timeMs: 0, raw: '' };
    }

    budget.used += 1;
    const method = String(opts.method || 'GET').toUpperCase();
    const timeoutMs = Math.max(250, Math.min(30_000, Number(opts.timeoutMs) || Number(options.timeoutMs) || 5000));
    const rawEntries = Array.isArray(opts.headers)
      ? opts.headers.map(([name, value]) => [String(name), String(value)])
      : Object.entries(opts.headers || {}).map(([name, value]) => [String(name), String(value)]);
    let entries = rawEntries;
    if (opts.as !== undefined && opts.as !== null && opts.as !== '') {
      /* Roles are identity, not framing. Replace the credential entries and
         leave every other byte alone - duplicate Content-Length, obs-fold and
         a raw request line are the whole point of ctx.raw(). */
      const creds = new Set(['cookie', 'authorization']);
      const roleHeaders = rolesModule.headersFor(roles, opts.as);
      entries = rawEntries.filter(([name]) => !creds.has(name.toLowerCase()));
      for (const [name, value] of Object.entries(roleHeaders)) {
        if (!entries.some(([existing]) => existing.toLowerCase() === name.toLowerCase())) {
          entries.push([name, value]);
        }
      }
    }
    const names = new Set(entries.map(([name]) => name.toLowerCase()));
    let body = opts.body;
    if (body !== undefined && body !== null && typeof body === 'object' && !(body instanceof Buffer)) body = JSON.stringify(body);
    const payload = body === undefined || body === null ? Buffer.alloc(0) : (Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'latin1'));

    const lines = [`${method} ${targetUrl.pathname}${targetUrl.search} HTTP/1.1`];
    if (!names.has('host')) lines.push(`Host: ${targetUrl.host}`);
    for (const [name, value] of entries) lines.push(`${name}: ${value}`);
    if (!names.has('content-length') && !names.has('transfer-encoding') && opts.autoLength !== false) {
      lines.push(`Content-Length: ${payload.length}`);
    }
    if (!names.has('connection')) lines.push('Connection: close');
    const head = Buffer.from(`${lines.join('\r\n')}\r\n\r\n`, 'latin1');
    const wire = Buffer.concat([head, payload]);

    return new Promise((resolve) => {
      const started = Date.now();
      const chunks = [];
      let settled = false;
      let socket = null;
      const finish = (value) => {
        if (settled) return;
        settled = true;
        try { if (socket && !socket.destroyed) socket.destroy(); } catch (_) { /* already gone */ }
        resolve(value);
      };
      const attach = (sock) => {
        socket = sock;
        try { sock.setNoDelay(true); } catch (_) { /* not tcp */ }
        sock.setTimeout(timeoutMs, () => {
          const text = Buffer.concat(chunks).toString('latin1');
          finish({
            ok: false,
            status: 0,
            error: 'timeout',
            timedOut: true,
            timeMs: Date.now() - started,
            url: targetUrl.toString(),
            headers: {},
            body: '',
            raw: text.slice(0, MAX_BODY),
          });
        });
        /* A socket that came from the proxy dialer is already connected, so
           'connect'/'secureConnect' will never fire for it: write once, now. */
        let wrote = false;
        const writeOnce = () => {
          if (wrote) return;
          wrote = true;
          try { sock.write(wire); } catch (_) { /* the error handler finishes */ }
        };
        sock.on('connect', writeOnce);
        sock.on('secureConnect', writeOnce);
        if (!sock.connecting) writeOnce();
        sock.on('data', (chunk) => {
          chunks.push(chunk);
          const buffer = Buffer.concat(chunks);
          if (buffer.length > MAX_BODY) {
            finish({
              ok: true, status: 0, error: 'response too large', bodyTruncated: true,
              timeMs: Date.now() - started, url: targetUrl.toString(), headers: {}, body: '', raw: '',
            });
            return;
          }
          const at = buffer.indexOf('\r\n\r\n');
          if (at < 0) return;
          const text = buffer.toString('latin1');
          const lines2 = text.slice(0, at).split('\r\n');
          const statusMatch = /^HTTP\/1\.[01]\s+(\d{3})/.exec(lines2[0] || '');
          const responseHeaders = {};
          for (const line of lines2.slice(1)) {
            const idx = line.indexOf(':');
            if (idx > 0) responseHeaders[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
          }
          const contentLength = Number(responseHeaders['content-length'] || 0);
          const received = buffer.length - at - 4;
          if (opts.headersOnly || (contentLength && received >= contentLength)) {
            finish({
              ok: true,
              status: statusMatch ? Number(statusMatch[1]) : 0,
              headers: responseHeaders,
              body: buffer.subarray(at + 4, at + 4 + (contentLength || MAX_BODY)).toString('utf8').slice(0, MAX_BODY),
              timeMs: Date.now() - started,
              url: targetUrl.toString(),
              raw: text.slice(0, MAX_BODY),
            });
          }
        });
        sock.on('error', (err) => finish({
          ok: false, status: 0, error: String(err.message || err), timeMs: Date.now() - started,
          url: targetUrl.toString(), headers: {}, body: '', raw: Buffer.concat(chunks).toString('latin1').slice(0, MAX_BODY),
        }));
        sock.on('close', () => {
          if (!settled) {
            const text = Buffer.concat(chunks).toString('latin1');
            const at = text.indexOf('\r\n\r\n');
            const statusMatch = at >= 0 ? /^HTTP\/1\.[01]\s+(\d{3})/.exec(text.slice(0, at).split('\r\n')[0] || '') : null;
            finish({
              ok: at >= 0,
              status: statusMatch ? Number(statusMatch[1]) : 0,
              error: at >= 0 ? null : 'connection closed before a response',
              headers: {},
              body: at >= 0 ? text.slice(at + 4).slice(0, MAX_BODY) : '',
              timeMs: Date.now() - started,
              url: targetUrl.toString(),
              raw: text.slice(0, MAX_BODY),
            });
          }
        });
      };

      if (proxyDial) {
        proxyDial.dial({
          host: targetUrl.hostname,
          port: Number(targetUrl.port) || (targetUrl.protocol === 'https:' ? 443 : 80),
          secure: targetUrl.protocol === 'https:',
          servername: targetUrl.hostname,
          insecure: opts.insecure,
          timeoutMs,
        }).then((sock) => attach(sock)).catch((err) => finish({
          ok: false,
          status: 0,
          error: `proxy: ${String(err.message || err)}`,
          timeMs: Date.now() - started,
          url: targetUrl.toString(),
          headers: {},
          body: '',
          raw: '',
        }));
      } else if (targetUrl.protocol === 'https:') {
        const tls = require('node:tls');
        attach(tls.connect({
          host: targetUrl.hostname,
          port: Number(targetUrl.port) || 443,
          servername: /^[\d.]+$/.test(targetUrl.hostname) ? undefined : targetUrl.hostname,
          rejectUnauthorized: !opts.insecure,
        }));
      } else {
        const net = require('node:net');
        attach(net.connect({ host: targetUrl.hostname, port: Number(targetUrl.port) || 80 }));
      }
    });
  }

  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, Math.max(0, Math.min(30_000, ms))));

  /* ------------------------------------------------------------------ burst
   * Race conditions need requests that *arrive* together, not requests that
   * were *issued* together. `Promise.all(ctx.http(), ...)` staggers on
   * connect/socket setup - measured 71ms of arrival spread on loopback, wider
   * than the 40ms TOCTOU window in the lab, so the burst silently tested
   * nothing and reported "not vulnerable".
   *
   * burst() is a last-byte-sync send, the Turbo-Intruder / "single packet"
   * shape:
   *   1. open every socket (TCP, plus TLS handshake on https) and write the
   *      whole request minus its final byte;
   *   2. once every peer is primed, write that final byte on each socket in one
   *      synchronous pass.
   * Writing through node's ClientRequest is not enough: each end() costs its
   * own write syscall and event-loop turn, which measured 73ms of spread on
   * loopback. One socket.write per peer in the same tick is the tightest shape
   * a single process can produce.
   *
   * opts.lastByteSync === false degrades to a plain gated flush (useful when a
   * peer needs a well-formed ClientRequest, e.g. an intercepting proxy).
   * Response shape matches ctx.http(), returned in input order.
   */
  async function burst(requests, opts = {}) {
    const list = (Array.isArray(requests) ? requests : []).map((item) => (
      typeof item === 'string' || item instanceof URL ? { url: String(item) } : { ...item }
    ));
    if (!list.length) return [];

    const defaultMethod = String(opts.method || 'GET').toUpperCase();
    const timeoutMs = Math.max(500, Math.min(60_000, Number(opts.timeoutMs) || Number(options.timeoutMs) || DEFAULT_TIMEOUT_MS));
    const lastByteSync = opts.lastByteSync !== false;
    const mod = base.protocol === 'https:' ? httpsModule : httpModule;
    /* Under a proxy the burst agent IS the proxy agent: request options carry
       `agent` explicitly, so a local keepAlive agent would override the dialer
       and send the burst direct. */
    const agent = proxyDial
      ? proxyDial.agentFor(base.protocol)
      : new mod.Agent({
        keepAlive: true,
        maxSockets: list.length,
        maxFreeSockets: list.length,
        scheduling: 'fifo',
      });

    const results = new Array(list.length).fill(null);
    const connected = [];
    const primes = [];
    const releases = [];
    const done = [];

    for (let i = 0; i < list.length; i += 1) {
      if (budget.used >= budget.max) {
        agent.destroy();
        const err = new Error(`request budget exhausted (${budget.max})`);
        err.code = 'BUDGET';
        throw err;
      }
      const item = list[i];
      const targetUrl = new URL(item.url, base);
      if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
        results[i] = { ok: false, status: 0, error: 'non-http scheme', url: targetUrl.toString(), timeMs: 0 };
        continue;
      }
      if (!opts.allowCrossHost && targetUrl.hostname !== base.hostname) {
        results[i] = { ok: false, status: 0, error: `cross-host request blocked: ${targetUrl.hostname}`, url: targetUrl.toString(), timeMs: 0 };
        continue;
      }

      budget.used += 1;
      const reqMethod = String(item.method || defaultMethod).toUpperCase();
      const requestHeaders = identity(
        { 'Accept-Encoding': 'identity', ...headers, ...(item.headers || {}) },
        item.as ?? opts.as,
      );
      let body = item.body;
      if (body !== undefined && body !== null && typeof body === 'object' && !(body instanceof Buffer)) {
        body = JSON.stringify(body);
        if (!Object.keys(requestHeaders).some((key) => key.toLowerCase() === 'content-type')) {
          requestHeaders['Content-Type'] = 'application/json';
        }
      }
      const hasBody = body !== undefined && body !== null && reqMethod !== 'GET' && reqMethod !== 'HEAD';
      const payload = hasBody ? (Buffer.isBuffer(body) ? body : Buffer.from(String(body))) : Buffer.alloc(0);

      let started = 0;
      done.push(new Promise((resolve) => {
        let settled = false;
        const finish = (value) => {
          if (settled) return;
          settled = true;
          if (value) results[i] = value;
          resolve();
        };

        let socket = null;
        let primedAt = 0;

        /* Hand-built request on the raw socket, so the write path is one
           socket.write call with no ClientRequest bookkeeping between peers. */
        const buildHead = () => {
          let head = `${reqMethod} ${targetUrl.pathname}${targetUrl.search} HTTP/1.1\r\n`;
          if (!Object.keys(requestHeaders).some((key) => key.toLowerCase() === 'host')) {
            head += `Host: ${targetUrl.host}\r\n`;
          }
          for (const [key, value] of Object.entries(requestHeaders)) {
            const name = String(key);
            if (name.toLowerCase() === 'content-length' || name.toLowerCase() === 'connection') continue;
            head += `${name}: ${value}\r\n`;
          }
          if (hasBody) head += `Content-Length: ${payload.length}\r\n`;
          head += 'Connection: keep-alive\r\n\r\n';
          return head;
        };

        const readResponse = () => {
          let buffer = '';
          let parsed = false;
          socket.setTimeout(timeoutMs, () => {
            finish({ ok: false, status: 0, error: 'timeout', timeMs: Date.now() - started, url: targetUrl.toString() });
            socket.destroy();
          });
          socket.on('data', (chunk) => {
            if (parsed) return;
            buffer += chunk.toString('utf8');
            const at = buffer.indexOf('\r\n\r\n');
            if (at < 0) return;
            parsed = true;
            const lines = buffer.slice(0, at).split('\r\n');
            const statusMatch = /^HTTP\/1\.[01]\s+(\d{3})/.exec(lines[0] || '');
            const responseHeaders = {};
            for (const line of lines.slice(1)) {
              const idx = line.indexOf(':');
              if (idx > 0) responseHeaders[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
            }
            finish({
              ok: true,
              status: statusMatch ? Number(statusMatch[1]) : 0,
              headers: responseHeaders,
              body: buffer.slice(at + 4).slice(0, MAX_BODY),
              truncated: false,
              timeMs: Date.now() - started,
              url: targetUrl.toString(),
              location: responseHeaders.location || '',
            });
            socket.destroy();
          });
          socket.on('error', (err) => finish({
            ok: false, status: 0, error: String(err.message || err), timeMs: Date.now() - started, url: targetUrl.toString(),
          }));
          socket.on('close', () => {
            if (!parsed) finish({
              ok: false, status: 0, error: 'connection closed before a response', timeMs: Date.now() - started, url: targetUrl.toString(),
            });
          });
        };

        if (lastByteSync) {
          /* Pure net/tls socket. ClientRequest cannot be used: it buffers the
             head/body and flushes on its own schedule, which re-introduces the
             per-peer stagger (measured 46ms vs a 5ms floor on this host). A raw
             socket plus a hand-built request is the only shape where the last
             byte of every peer leaves in one synchronous pass. */
          const full = Buffer.concat([Buffer.from(buildHead(), 'latin1'), payload]);
          const onConnect = () => {
            primes.push(() => {
              if (!socket || socket.destroyed) return;
              readResponse();
              socket.write(full.length > 1 ? full.subarray(0, full.length - 1) : full);
              releases.push(() => {
                if (!socket || socket.destroyed) return;
                started = Date.now();
                socket.write(full.subarray(full.length - 1));
              });
            });
          };
          connected.push(new Promise((resolve) => {
            let settled = false;
            const settle = () => { if (settled) return; settled = true; resolve(); };
            const timer = setTimeout(settle, timeoutMs);
            timer.unref?.();
            const attach = (sock) => {
              socket = sock;
              try { sock.setNoDelay(true); } catch (_) { /* not tcp */ }
              sock.on('error', (err) => finish({
                ok: false, status: 0, error: String(err.message || err), timeMs: Date.now() - started, url: targetUrl.toString(),
              }));
              if (sock.connecting || sock.connecting === undefined) {
                sock.once(sock.encrypted ? 'secureConnect' : 'connect', () => { clearTimeout(timer); onConnect(); settle(); });
              } else {
                clearTimeout(timer);
                onConnect();
                settle();
              }
            };
            if (proxyDial) {
              proxyDial.dial({
                host: targetUrl.hostname,
                port: Number(targetUrl.port) || (targetUrl.protocol === 'https:' ? 443 : 80),
                secure: targetUrl.protocol === 'https:',
                servername: targetUrl.hostname,
                insecure: opts.insecure,
                timeoutMs,
              }).then((sock) => attach(sock)).catch(() => settle());
            } else if (targetUrl.protocol === 'https:') {
              const tls = require('node:tls');
              attach(tls.connect({
                host: targetUrl.hostname,
                port: Number(targetUrl.port) || 443,
                servername: /^[\d.]+$/.test(targetUrl.hostname) ? undefined : targetUrl.hostname,
                rejectUnauthorized: !opts.insecure,
              }));
            } else {
              const net = require('node:net');
              attach(net.connect({ host: targetUrl.hostname, port: Number(targetUrl.port) || 80 }));
            }
          }));
        } else {
          /* Degraded path: ClientRequest, gated on end(). */
          const lib = targetUrl.protocol === 'https:' ? httpsModule : httpModule;
          const request = lib.request({
            protocol: targetUrl.protocol,
            hostname: targetUrl.hostname,
            port: targetUrl.port || (targetUrl.protocol === 'https:' ? 443 : 80),
            path: `${targetUrl.pathname}${targetUrl.search}`,
            method: reqMethod,
            headers: requestHeaders,
            agent,
            rejectUnauthorized: !opts.insecure,
          }, (response) => {
            const chunks = [];
            response.on('data', (chunk) => chunks.push(chunk));
            response.on('end', () => {
              const responseHeaders = {};
              for (const [key, value] of Object.entries(response.headers)) {
                responseHeaders[key.toLowerCase()] = Array.isArray(value) ? value.join(', ') : value;
              }
              finish({
                ok: true, status: response.statusCode || 0, headers: responseHeaders,
                body: Buffer.concat(chunks).toString('utf8').slice(0, MAX_BODY),
                truncated: false, timeMs: Date.now() - started, url: targetUrl.toString(),
                location: responseHeaders.location || '',
              });
            });
            response.on('error', (err) => finish({
              ok: false, status: 0, error: String(err.message || err), timeMs: Date.now() - started, url: targetUrl.toString(),
            }));
          });
          request.on('error', (err) => finish({
            ok: false, status: 0, error: String(err.message || err), timeMs: Date.now() - started, url: targetUrl.toString(),
          }));
          request.setTimeout(timeoutMs, () => request.destroy(new Error('timeout')));
          request.on('socket', (sock) => {
            socket = sock;
            try { sock.setNoDelay(true); } catch (_) { /* not tcp */ }
            const ready = () => releases.push(() => {
              started = Date.now();
              if (hasBody) request.write(payload);
              request.end();
            });
            if (sock.connecting) sock.once(base.protocol === 'https:' ? 'secureConnect' : 'connect', ready);
            else ready();
          });
          connected.push(new Promise((resolve) => {
            const timer = setTimeout(() => resolve(), timeoutMs);
            timer.unref?.();
            request.once('socket', (sock) => {
              const finish = () => { clearTimeout(timer); resolve(); };
              if (sock.connecting) sock.once(base.protocol === 'https:' ? 'secureConnect' : 'connect', finish);
              else finish();
            });
          }));
        }
      }));
    }

    /* Phase 2: wait for every socket, prime all, then release all in one tick. */
    await Promise.all(connected);
    if (typeof opts.gate === 'function') await opts.gate(list);
    /* Attach the response readers before anything goes on the wire. */
    for (const fn of primes) fn();
    for (const fn of releases) fn();

    await Promise.all(done);
    agent.destroy();
    return results;
  }

  return {
    template,
    target: base.toString(),
    base,
    params,
    options,
    roles: [...roles.keys()],
    roleHeaders: (name) => rolesModule.headersFor(roles, name),
    budget,
    responses,
    controls,
    cancel,
    isCancelled: () => cancelled,
    lastResponse: () => responses[responses.length - 1] || null,
    control: recordControl,
    /* Templates that proxy their own HTTP - the family probes through
       runProbe, the CVE sweep - never touch ctx.http, so their traffic was
       invisible to the meter and the run reported 0 requests. A run that
       says 0 requests reads as "tested, clean" in every export, which is
       the one thing an attempt record must never claim. They charge what
       they spent instead. */
    charge: (n) => {
      const spent = Math.max(0, Math.floor(Number(n) || 0));
      budget.used += spent;
      return budget.used;
    },
    findings,
    logs,
    errors,
    http,
    burst,
    raw,
    url,
    log,
    finding,
    sleep,
    marker: (prefix = 'nx') => `${prefix}${crypto.randomBytes(4).toString('hex')}`,
    encode: encodeURIComponent,
    decode: decodeURIComponent,
  };
}

async function runTemplate(template, input = {}) {
  if (!template) throw new Error('unknown script template');
  const params = mergeParams(template, input.params || {});
  const options = {
    maxRequests: input.maxRequests,
    timeoutMs: input.timeoutMs,
    runTimeoutMs: input.runTimeoutMs,
    userAgent: input.userAgent,
    cookie: input.cookie,
    headers: input.headers,
    roles: input.roles,
    delayMs: input.delayMs,
    accept: input.accept,
    proxy: input.proxy,
    insecure: input.insecure,
    /* Transport overrides must be forwarded explicitly. This object is an
       allowlist, so an option the caller passes but nobody lists here is
       silently dropped: the module works, its unit tests pass, and the probe
       still leaves from the default transport. Both of these were dead at this
       layer until listed. */
    egressHttp: input.egressHttp,
    bodyInject: input.bodyInject,
  };
  const events = [];
  const ctx = createContext({
    template,
    target: input.target,
    params,
    options,
    emit: (event) => {
      events.push(event);
      if (typeof input.onEvent === 'function') input.onEvent(event);
    },
  });

  const startedAt = Date.now();
  const runTimeoutMs = Math.max(1000, Math.min(300_000, Number(options.runTimeoutMs) || DEFAULT_RUN_TIMEOUT_MS));
  let timer;
  try {
    await Promise.race([
      Promise.resolve(template.run(ctx)),
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          ctx.cancel();
          const err = new Error(`script timed out after ${Math.round(runTimeoutMs / 1000)}s`);
          err.code = 'TIMEOUT';
          reject(err);
        }, runTimeoutMs);
        timer.unref?.();
      }),
    ]);
    return {
      ok: true,
      scriptId: template.id,
      name: template.name,
      target: ctx.target,
      findings: ctx.findings,
      logs: ctx.logs,
      requests: ctx.budget.used,
      responses: ctx.responses.slice(-10),
      controls: ctx.controls,
      durationMs: Date.now() - startedAt,
    };
  } catch (err) {
    if (err && err.code === 'TIMEOUT') ctx.cancel();
    return {
      ok: false,
      scriptId: template.id,
      name: template.name,
      target: ctx.target,
      error: err.code === 'BUDGET' ? 'request budget exhausted' : String(err.message || err),
      errorCode: (err && err.code) || null,
      findings: ctx.findings,
      logs: ctx.logs,
      requests: ctx.budget.used,
      responses: ctx.responses.slice(-10),
      controls: ctx.controls,
      durationMs: Date.now() - startedAt,
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function runScript(id, input = {}) {
  const template = registry.get(id);
  if (!template) {
    const err = new Error(`unknown script "${id}"`);
    err.code = 'UNKNOWN_SCRIPT';
    throw err;
  }
  return runTemplate(template, input);
}

module.exports = {
  runTemplate,
  runScript,
  normalizeTarget,
  mergeParams,
  MAX_BODY,
  DEFAULT_BUDGET,
};