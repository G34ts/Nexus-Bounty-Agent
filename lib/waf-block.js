'use strict';

/**
 * NEXUS-BOUNTY :: WAF / bot-management block classifier
 * ---------------------------------------------------------------------------
 * One definition, used by both the active probe (lib/inject.js) and the script
 * engine (lib/scripts/engine.js). It lived only in the probe, which meant every
 * Script Library template was blind to a block page: a 403 carrying
 * `{"response":"block"}` looked like an ordinary application answer, and a
 * template comparing two responses read the block as a differential.
 *
 * The rule that keeps this honest:
 *
 *   A block is recognised by its BODY or its HEADERS, never by its status.
 *
 * A 403 is the single most common application answer in this subject matter - it
 * is what a protected page returns, and what a 403-bypass probe is trying to
 * change. Treating "403" as "blocked" made the bypass family skip its own
 * baseline. So status is deliberately not a signal here.
 */

/** Body/header signatures of a block, challenge or bot wall. */
const WAF_BLOCK = new RegExp([
  // vendor error pages
  'incident ID', 'support ID', 'Request Rejected', 'Web Application Firewall',
  "This page can(?:'|’)t be displayed", 'Attention Required! \\| Cloudflare',
  'Just a moment\\.\\.\\.', 'cf-error-details', 'Checking your browser',
  // JSON block bodies (DataDome, PerimeterX, several CDN rulesets)
  '"response"\\s*:\\s*"(?:block|blocked|denied)"',
  '"error"\\s*:\\s*"(?:blocked)"',
  // prose
  'request (?:was )?blocked', 'access (?:is )?denied by', 'blocked by (?:security|waf|firewall)',
  'violat(?:es|ion of) (?:the |our )?security policy', 'not acceptable (?:to|by) (?:our )?security policy',
  'solve the captcha', 'complete the captcha', 'verify you are (?:a )?human', 'datadome', 'perimeterx', '_px(?:hd|captcha)',
  'akamai (?:reference|ghost)', 'sucuri website firewall',
].join('|'), 'i');

/* Edge denial pages that carry none of the prose above, because they are plain
   vendor error templates. Measured on www.coupangplay.com: Akamai answers with
   `200` and a 4,800-byte "Sorry! Access denied" page whose only unique strings
   are the title and the `.error-page` wrapper. The prose list above missed it,
   so api-auth-missing compared two denial pages and coupon-abuse read the
   denial as an accepted coupon. Kept structural (a title plus the page's own
   wrapper) so a paragraph about "access denied" is still not a block. */
const EDGE_DENIAL = /<title>[^<]{0,80}access denied[^<]{0,40}<\/title>[\s\S]{0,4000}\.error-page\b/i;

/** Headers a CDN sets exclusively when it blocks or challenges. */
const WAF_HEADERS = [
  'cf-mitigated',
  'x-datadome',
  'x-px-block',
  'x-sucuri-block',
];

/**
 * CDN headers that also appear on normal HTTP 200 application responses
 * (Akamai edge transform, Imperva proxy info). Only treat them as a WAF block
 * when accompanied by a denied/throttled status (403, 429, 503).
 */
const DENIED_STATUS_WAF_HEADERS = [
  'x-akamai-transformed',
  'x-iinfo',
];
const DENIED_STATUSES = new Set([403, 429, 503]);

/** Lowercased header lookup that tolerates a plain object or a Headers instance. */
function header(res, name) {
  if (!res || !res.headers) return '';
  const want = String(name).toLowerCase();
  const headers = res.headers;
  try {
    if (typeof headers.get === 'function') return String(headers.get(want) || '').trim();
  } catch (_) { /* not a Headers instance */ }
  for (const [key, value] of Object.entries(headers)) {
    if (String(key).toLowerCase() === want) return String(value == null ? '' : value).trim();
  }
  return '';
}

/**
 * Is this response a block/challenge rather than an application answer?
 *
 * @param {object} res { status, body, headers }
 * @returns {boolean}
 */
function isBlocked(res) {
  if (!res) return false;
  const body = String(res.body || '');
  if (WAF_BLOCK.test(body)) return true;
  if (EDGE_DENIAL.test(body)) return true;
  if (WAF_BLOCK.test(header(res, 'server'))) return true;
  if (header(res, 'x-waf') !== '') return true;
  for (const name of WAF_HEADERS) {
    if (header(res, name) !== '') return true;
  }
  const status = Number(res.status) || 0;
  if (DENIED_STATUSES.has(status)) {
    for (const name of DENIED_STATUS_WAF_HEADERS) {
      if (header(res, name) !== '') return true;
    }
  }
  return false;
}

/**
 * The structural edge-denial signature on its own, for callers that need the
 * narrow check: returns the matched line or ''.
 */
function edgeDenial(body) {
  const m = EDGE_DENIAL.exec(String(body || ''));
  return m ? m[0].split('\n')[0].slice(0, 80) : '';
}

/**
 * Why a response was classified as blocked, for a log line. Empty when it was
 * not.
 */
function blockReason(res) {
  if (!res) return '';
  const body = String(res.body || '');
  const m = WAF_BLOCK.exec(body);
  if (m) return `body matched "${m[0].slice(0, 40)}"`;
  const denial = EDGE_DENIAL.exec(body);
  if (denial) return `body matched the edge denial page "${denial[0].split('\n')[0].slice(0, 40)}"`;
  if (WAF_BLOCK.test(header(res, 'server'))) return `server header "${header(res, 'server').slice(0, 30)}"`;
  if (header(res, 'x-waf') !== '') return 'x-waf header present';
  for (const name of WAF_HEADERS) {
    if (header(res, name) !== '') return `${name} header present`;
  }
  const status = Number(res.status) || 0;
  if (DENIED_STATUSES.has(status)) {
    for (const name of DENIED_STATUS_WAF_HEADERS) {
      if (header(res, name) !== '') return `${name} header present on HTTP ${status}`;
    }
  }
  return '';
}

module.exports = { WAF_BLOCK, WAF_HEADERS, DENIED_STATUS_WAF_HEADERS, isBlocked, blockReason, edgeDenial, header };