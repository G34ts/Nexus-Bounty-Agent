'use strict';

/**
 * NEXUS-BOUNTY :: browser egress for probes
 * ---------------------------------------------------------------------------
 * A fingerprinting WAF (Cloudflare bot management, DataDome, PerimeterX) does
 * not match payloads — it matches the CLIENT. Node's fetch has a TLS handshake
 * and header order no browser produces, so it is refused before any payload is
 * read. No encoding ladder fixes that; the only answer is to send the probe
 * from a real browser.
 *
 * This module exposes the same shape as `ctx.http` but executes the request
 * inside a page via `fetch`, so it carries the browser's TLS fingerprint,
 * header order, cookie jar and challenge clearance.
 *
 * Deliberate limits, because a browser is not a socket:
 *
 *   - it cannot set framing headers (Host, Content-Length, Transfer-Encoding)
 *     or send a malformed request, so smuggling and raw-socket probes must NOT
 *     use this path;
 *   - it is same-origin by default. A cross-origin probe needs CORS and would
 *     be measuring the browser's policy, not the target's behaviour;
 *   - it is slower and budgeted. This is an escape hatch for a blocked class,
 *     not the default transport.
 *
 * Every response is labelled `egress: 'browser'` so an experiment record never
 * confuses a browser result with a direct one — they are different contexts and
 * the learning gate treats them as different buckets.
 */

const FORBIDDEN_HEADERS = /^(?:host|content-length|transfer-encoding|connection|cookie2|proxy-.*|sec-.*)$/i;

/** Headers a browser will refuse to set from fetch(); drop them with a note. */
function allowedHeaders(headers = {}) {
  const out = {};
  const dropped = [];
  for (const [key, value] of Object.entries(headers || {})) {
    if (FORBIDDEN_HEADERS.test(String(key))) { dropped.push(String(key)); continue; }
    out[String(key)] = String(value);
  }
  return { headers: out, dropped };
}

/**
 * Build an http-compatible client bound to a Playwright page.
 *
 * @param {object} input
 * @param {object} input.page       Playwright Page already on the target origin
 * @param {string} input.origin     the origin the page is on; probes stay here
 * @param {number} [input.timeoutMs]
 * @param {number} [input.maxRequests] hard budget for this client
 */
function clientFor({ page, origin, timeoutMs = 15_000, maxRequests = 60 } = {}) {
  if (!page || typeof page.evaluate !== 'function') throw new Error('a Playwright page is required');
  let base;
  try { base = new URL(origin); } catch (_) { throw new Error('origin must be an absolute URL'); }
  let used = 0;

  async function http(url, opts = {}) {
    const started = Date.now();
    let target;
    try { target = new URL(String(url), base); } catch (_) {
      return { ok: false, status: 0, error: 'bad url', url: String(url), timeMs: 0, egress: 'browser' };
    }
    /* Same-origin only: a cross-origin fetch measures CORS, not the target. */
    if (target.origin !== base.origin) {
      return {
        ok: false, status: 0, egress: 'browser', timeMs: 0, url: target.href,
        error: `cross-origin probe refused (${target.origin} != ${base.origin})`,
      };
    }
    if (used >= maxRequests) {
      return { ok: false, status: 0, error: 'browser egress budget exhausted', url: target.href, timeMs: 0, egress: 'browser' };
    }
    used += 1;

    const method = String(opts.method || 'GET').toUpperCase();
    const { headers, dropped } = allowedHeaders(opts.headers || {});
    let body = opts.body;
    if (body !== undefined && body !== null && typeof body === 'object') {
      body = JSON.stringify(body);
      if (!Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) {
        headers['Content-Type'] = 'application/json';
      }
    }

    try {
      const result = await page.evaluate(async ({ href, method, headers, body, timeoutMs }) => {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
          const res = await fetch(href, {
            method,
            headers,
            body: body === undefined || body === null ? undefined : body,
            credentials: 'include',
            redirect: 'manual',
            signal: controller.signal,
          });
          const text = await res.text().catch(() => '');
          const outHeaders = {};
          res.headers.forEach((v, k) => { outHeaders[k] = v; });
          return {
            ok: true,
            status: res.status,
            /* An opaqueredirect response has status 0 and no readable headers;
               say so rather than reporting a fake 200. */
            opaque: res.type === 'opaqueredirect',
            headers: outHeaders,
            location: outHeaders.location || '',
            body: text.slice(0, 200_000),
          };
        } catch (err) {
          return { ok: false, status: 0, error: String(err && err.message || err) };
        } finally {
          clearTimeout(timer);
        }
      }, { href: target.href, method, headers, body: body ?? null, timeoutMs });

      return {
        ...result,
        url: target.href,
        timeMs: Date.now() - started,
        egress: 'browser',
        droppedHeaders: dropped,
      };
    } catch (err) {
      return {
        ok: false, status: 0, error: String(err.message || err).slice(0, 200),
        url: target.href, timeMs: Date.now() - started, egress: 'browser',
      };
    }
  }

  http.egress = 'browser';
  http.used = () => used;
  http.origin = base.origin;
  return http;
}

/**
 * Open a page on the target and return a bound client.
 * The caller owns the browser lifecycle when it passes one in.
 */
async function open({ launch, origin, headers = {}, timeoutMs = 15_000, maxRequests = 60, waitMs = 2500 } = {}) {
  if (typeof launch !== 'function') return { ok: false, error: 'no browser launcher' };
  const launched = await launch();
  if (!launched || launched.error || !launched.browser) {
    return { ok: false, error: launched?.error || 'browser unavailable' };
  }
  const browser = launched.browser;
  let context;
  try {
    context = await browser.newContext({
      ignoreHTTPSErrors: true,
      extraHTTPHeaders: headers && typeof headers === 'object' ? headers : {},
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    });
    const page = await context.newPage();
    await page.goto(origin, { waitUntil: 'domcontentloaded', timeout: timeoutMs });
    if (waitMs) await page.waitForTimeout(waitMs);
    const http = clientFor({ page, origin, timeoutMs, maxRequests });
    return {
      ok: true,
      http,
      page,
      close: async () => {
        try { if (context) await context.close(); } catch (_) { /* ignore */ }
        try { await browser.close(); } catch (_) { /* ignore */ }
      },
    };
  } catch (err) {
    try { if (context) await context.close(); } catch (_) { /* ignore */ }
    try { await browser.close(); } catch (_) { /* ignore */ }
    return { ok: false, error: String(err.message || err).slice(0, 200) };
  }
}

module.exports = { open, clientFor, allowedHeaders, FORBIDDEN_HEADERS };