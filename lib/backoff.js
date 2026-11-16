'use strict';

/**
 * NEXUS-BOUNTY :: transport behaviour
 * ---------------------------------------------------------------------------
 * Two jobs, kept together because both answer "what did the host actually do":
 *
 *   1. classify()    - name the response for what it is. A 403 that is the
 *                      application's own authorisation decision is NOT a WAF
 *                      block, and a 429 is not a filter. Conflating them is how
 *                      a throttled scan gets recorded as "class absent".
 *   2. retryAfterMs() - honour the host's own pacing. Retrying into a 429 at
 *                      full speed is what turns a soft limit into a ban.
 *
 * The learning rule lives in lib/behaviour.js and depends on classify() being
 * honest, not optimistic.
 */

const CHALLENGE = /cf-mitigated|just a moment|attention required|_cf_chl|challenge-platform|px-captcha|incapsula|ddos-guard|sgcaptcha|akamai.*reference #/i;
const FILTER = /request (blocked|rejected)|blocked by (the )?(waf|security policy)|web application firewall|not acceptable.*security|access denied.*(waf|firewall)/i;

function header(headers, name) {
  if (!headers) return '';
  if (typeof headers.get === 'function') return String(headers.get(name) || '');
  const key = Object.keys(headers).find((k) => k.toLowerCase() === name);
  return key ? String(headers[key] || '') : '';
}

/**
 * app        - the application answered (2xx/3xx, or a 4xx with app semantics)
 * auth       - 401/407: identity is missing, so the class was not exercised
 * authz      - 403 with no block-page markers: the app refused this identity.
 *              A usable baseline, but not evidence that a class is absent.
 * challenge  - bot/WAF interstitial (Cloudflare, Akamai, Imperva, ...)
 * filter     - explicit WAF rejection page
 * rate-limit - 429
 * server     - 5xx that is not 503 (the app or its backend broke)
 * throttled-backend - 503: overloaded or shedding load
 * transport  - no response at all
 */
function classify(status, headers = {}, body = '') {
  const s = Number(status) || 0;
  if (!s) return 'transport';
  if (s === 429) return 'rate-limit';
  if (s === 401 || s === 407) return 'auth';
  if (s === 503) return 'throttled-backend';
  if (s === 403) {
    const text = String(body || '');
    if (CHALLENGE.test(text) || header(headers, 'cf-mitigated')) return 'challenge';
    if (text && FILTER.test(text)) return 'filter';
    return 'authz';
  }
  if (s >= 500) return 'server';
  if (s >= 200 && s < 400) return 'app';
  return 'unknown';
}

/** Statuses worth waiting out. A 403 is not one: waiting does not unlock it. */
function isRetryable(status) {
  const s = Number(status) || 0;
  return s === 429 || s === 502 || s === 503 || s === 504;
}

/**
 * Retry-After is either delta-seconds or an HTTP date. Missing/invalid values
 * get a short fixed pause, never zero: an immediate retry is what a naive
 * client does, and it is why the second attempt also fails.
 */
function retryAfterMs(headers, capMs = 15_000) {
  const cap = Math.max(0, Number(capMs) || 0);
  const raw = header(headers, 'retry-after').trim();
  let seconds = NaN;
  if (raw) {
    seconds = Number(raw);
    if (!Number.isFinite(seconds)) {
      const at = Date.parse(raw);
      if (Number.isFinite(at)) seconds = (at - Date.now()) / 1000;
    }
  }
  if (!Number.isFinite(seconds) || seconds < 0) return Math.min(750, cap);
  return Math.min(cap, Math.max(0, Math.round(seconds * 1000)));
}

module.exports = { classify, isRetryable, retryAfterMs, header };
