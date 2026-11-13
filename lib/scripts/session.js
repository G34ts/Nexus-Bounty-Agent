'use strict';

/**
 * NEXUS-BOUNTY :: suite HTTP session
 * ---------------------------------------------------------------------------
 * The template engine's ctx.http is deliberately stateless: one template, one
 * request at a time. A *suite* needs the opposite — a login, a cookie jar, a
 * redirect policy, multipart uploads and a view of the edge filter that sits
 * between the operator and the app.
 *
 * This client is the single place that talks to the wire for suites. It keeps:
 *   - a cookie jar (Set-Cookie absorbed automatically, Cookie sent back)
 *   - a hard request budget shared by every check in the suite
 *   - manual redirects by default (a 302 is evidence, not something to follow)
 *   - multipart/form-data with a real boundary
 *   - a WAF profile: what blocked us, what got through, and which encoding the
 *     filter is weak against (so later checks start from the winning variant)
 *
 * node:http is used instead of fetch because fetch silently strips Host, Cookie
 * and Origin, and refuses to expose a 302 chain the way a suite needs it.
 */

const httpModule = require('node:http');
const httpsModule = require('node:https');
const crypto = require('node:crypto');
const waf = require('./waf');

const MAX_BODY = 1024 * 1024;
const DEFAULT_UA =
  process.env.NEXUS_SCRIPT_UA ||
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

class BudgetError extends Error {
  constructor(max) {
    super(`request budget exhausted (${max})`);
    this.code = 'BUDGET';
  }
}

function parseCookieString(value) {
  const out = [];
  for (const part of String(value || '').split(';')) {
    const at = part.indexOf('=');
    if (at > 0) out.push([part.slice(0, at).trim(), part.slice(at + 1).trim()]);
  }
  return out;
}

function normalizeBase(input) {
  let raw = String(input || '').trim();
  if (!raw) throw new Error('target is required');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = `https://${raw}`;
  const url = new URL(raw);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('target must be http(s)');
  url.hash = '';
  return url;
}

class Session {
  constructor(options = {}) {
    this.base = normalizeBase(options.target);
    this.jar = new Map();
    for (const [name, value] of parseCookieString(options.cookie)) this.jar.set(name, value);
    this.cookiesSeen = [];
    this.rawSetCookie = [];
    this.userAgent = options.userAgent || DEFAULT_UA;
    /* Same egress as the rest of the scan: without this every session request
       left from the operator while the tools sat behind the proxy. */
    this.proxyDial = options.proxy ? require('../proxy-dial').createDialer(options.proxy) : null;
    this.timeoutMs = Math.max(500, Math.min(60_000, Number(options.timeoutMs) || 12_000));
    this.delayMs = Math.max(0, Math.min(5000, Number(options.delayMs) || 0));
    this.insecure = Boolean(options.insecure);
    this.followSameHost = options.followSameHost !== false;
    this.budget = { used: 0, max: Math.max(1, Math.min(5000, Number(options.maxRequests) || 400)) };
    this.waf = { detected: false, vendor: '', signature: '', blocks: 0, passes: 0, samples: [], learned: {} };
    this.redirects = [];
    this.history = [];
    this.emit = typeof options.onEvent === 'function' ? options.onEvent : () => {};
  }

  cookieHeader() {
    return [...this.jar.entries()].map(([name, value]) => `${name}=${value}`).join('; ');
  }

  absorbSetCookie(setCookie) {
    for (const line of Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : []) {
      const [pair] = String(line).split(';');
      const at = pair.indexOf('=');
      if (at <= 0) continue;
      const name = pair.slice(0, at).trim();
      const value = pair.slice(at + 1).trim();
      if (!name) continue;
      this.jar.set(name, value);
      this.cookiesSeen.push({ name, value });
      if (this.rawSetCookie.length < 40) this.rawSetCookie.push(String(line));
    }
  }

  url(pathOrUrl, query) {
    const next = new URL(pathOrUrl, this.base);
    if (query && typeof query === 'object') {
      for (const [key, value] of Object.entries(query)) {
        if (value === undefined || value === null) continue;
        next.searchParams.set(key, String(value));
      }
    }
    return next.toString();
  }

  async sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, Math.max(0, Math.min(30_000, ms))));
  }

  /** Build a multipart body: parts = [{name, value} | {name, filename, contentType, data}] */
  static multipart(parts) {
    const boundary = `----NexusBoundary${crypto.randomBytes(8).toString('hex')}`;
    const chunks = [];
    for (const part of parts) {
      const filename = part.filename ? `; filename="${String(part.filename).replace(/"/g, '')}"` : '';
      const type = part.contentType ? `\r\nContent-Type: ${part.contentType}` : '';
      chunks.push(Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="${part.name}"${filename}${type}\r\n\r\n`,
      ));
      chunks.push(Buffer.isBuffer(part.data) ? part.data : Buffer.from(String(part.data ?? part.value ?? '')));
      chunks.push(Buffer.from('\r\n'));
    }
    chunks.push(Buffer.from(`--${boundary}--\r\n`));
    return { body: Buffer.concat(chunks), contentType: `multipart/form-data; boundary=${boundary}` };
  }

  async request(pathOrUrl, opts = {}) {
    if (this.budget.used >= this.budget.max) throw new BudgetError(this.budget.max);

    const targetUrl = new URL(pathOrUrl, this.base);
    if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
      return { ok: false, status: 0, error: 'non-http scheme', url: targetUrl.toString(), timeMs: 0, waf: { blocked: false } };
    }
    if (!opts.allowCrossHost && targetUrl.hostname !== this.base.hostname) {
      return {
        ok: false,
        status: 0,
        error: `cross-host request blocked: ${targetUrl.hostname}`,
        url: targetUrl.toString(),
        timeMs: 0,
        waf: { blocked: false },
      };
    }

    this.budget.used += 1;
    if (this.delayMs) await this.sleep(this.delayMs);

    const method = String(opts.method || 'GET').toUpperCase();
    const timeoutMs = Math.max(500, Math.min(60_000, Number(opts.timeoutMs) || this.timeoutMs));
    const headers = {
      'User-Agent': opts.userAgent || this.userAgent,
      Accept: opts.accept || 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Accept-Encoding': 'identity',
      Connection: 'close',
      ...(opts.noCookie ? {} : { Cookie: this.cookieHeader() }),
      ...(opts.headers || {}),
    };

    let body = opts.body;
    if (opts.form && typeof opts.form === 'object') {
      body = new URLSearchParams(opts.form).toString();
      headers['Content-Type'] = headers['Content-Type'] || 'application/x-www-form-urlencoded';
    } else if (opts.json !== undefined) {
      body = JSON.stringify(opts.json);
      headers['Content-Type'] = headers['Content-Type'] || 'application/json';
    } else if (opts.multipart) {
      const built = Session.multipart(opts.multipart);
      body = built.body;
      headers['Content-Type'] = built.contentType;
    }
    if (body !== undefined && body !== null) headers['Content-Length'] = Buffer.byteLength(body);

    const response = await this._send(targetUrl, { method, headers, body, timeoutMs, insecure: opts.insecure });
    const seen = waf.detect(response);
    if (seen.blocked) {
      this.waf.detected = true;
      this.waf.vendor = this.waf.vendor || seen.vendor;
      this.waf.signature = this.waf.signature || seen.signature;
      this.waf.blocks += 1;
      if (this.waf.samples.length < 5) this.waf.samples.push({ url: targetUrl.toString(), signature: seen.signature });
    } else {
      this.waf.passes += 1;
    }
    const out = { ...response, url: targetUrl.toString(), waf: seen, budgetUsed: this.budget.used };
    this.history.push({ method, url: out.url, status: out.status, ms: out.timeMs, blocked: Boolean(seen.blocked) });
    this.emit({ type: 'http', data: { method, url: out.url, status: out.status, ms: out.timeMs, blocked: Boolean(seen.blocked) } });

    /* Follow redirects only when the caller asks. A suite usually wants the
       302 itself; a login flow wants the page behind it. */
    const follow = Math.max(0, Math.min(5, Number(opts.follow) || 0));
    if (follow > 0 && response.status >= 300 && response.status < 400 && response.location) {
      const next = new URL(response.location, targetUrl);
      if (next.hostname === this.base.hostname || opts.allowCrossHost) {
        const followed = await this.request(next.toString(), { ...opts, follow: follow - 1, method: 'GET', body: undefined, form: undefined, json: undefined, multipart: undefined });
        followed.redirects = [{ status: response.status, location: response.location }, ...(followed.redirects || [])];
        return followed;
      }
    }
    return out;
  }

  _send(targetUrl, { method, headers, body, timeoutMs, insecure }) {
    return new Promise((resolve) => {
      const started = Date.now();
      let settled = false;
      const finish = (value) => {
        if (settled) return;
        settled = true;
        resolve(value);
      };
      const lib = targetUrl.protocol === 'https:' ? httpsModule : httpModule;
      const request = lib.request(
        {
          protocol: targetUrl.protocol,
          hostname: targetUrl.hostname,
          port: targetUrl.port || (targetUrl.protocol === 'https:' ? 443 : 80),
          path: `${targetUrl.pathname}${targetUrl.search}`,
          method,
          headers,
          ...(this.proxyDial ? { agent: this.proxyDial.agentFor(targetUrl.protocol) } : {}),
          rejectUnauthorized: !insecure,
        },
        (response) => {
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
            this.absorbSetCookie(response.headers['set-cookie'] || []);
            finish({
              ok: true,
              status: response.statusCode || 0,
              headers: responseHeaders,
              setCookie: response.headers['set-cookie'] || [],
              body: Buffer.concat(chunks).toString('utf8').slice(0, MAX_BODY),
              truncated,
              timeMs: Date.now() - started,
              location: responseHeaders.location || '',
            });
          });
          response.on('error', (err) =>
            finish({ ok: false, status: 0, error: String(err.message || err), timeMs: Date.now() - started, headers: {}, body: '' }),
          );
        },
      );
      request.on('error', (err) => {
        const message = err && err.message === 'timeout' ? 'timeout' : String(err.message || err);
        finish({ ok: false, status: 0, error: message, timeMs: Date.now() - started, headers: {}, body: '' });
      });
      request.setTimeout(timeoutMs, () => request.destroy(new Error('timeout')));
      if (body !== undefined && body !== null && method !== 'GET' && method !== 'HEAD') request.write(body);
      request.end();
    });
  }

  get(pathOrUrl, opts = {}) {
    return this.request(pathOrUrl, { ...opts, method: 'GET' });
  }

  postForm(pathOrUrl, form, opts = {}) {
    return this.request(pathOrUrl, { ...opts, method: 'POST', form });
  }

  /** Scrape a hidden input value (DVWA's user_token, CSRF tokens in general). */
  static token(html, name = 'user_token') {
    const escaped = String(name).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const forward = new RegExp(`name=["']${escaped}["'][^>]*?value=["']([^"']*)["']`, 'i');
    const reverse = new RegExp(`value=["']([^"']*)["'][^>]*?name=["']${escaped}["']`, 'i');
    return (forward.exec(String(html || '')) || reverse.exec(String(html || '')) || [])[1] || '';
  }

  static title(html) {
    return (/<title[^>]*>([\s\S]*?)<\/title>/i.exec(String(html || '')) || [])[1]?.trim() || '';
  }
}

module.exports = { Session, BudgetError, MAX_BODY, parseCookieString, normalizeBase };