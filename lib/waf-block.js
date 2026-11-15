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
  '"response"\\s*:\\s*"(?:block|blocked|denied|forbidden)"',
  '"error"\\s*:\\s*"(?:blocked|forbidden|access_denied)"',
  // prose
  'request (?:was )?blocked', 'access (?:is )?denied by', 'blocked by (?:security|waf|firewall)',
  'security policy', 'captcha', 'datadome', 'perimeterx', '_px(?:hd|captcha)',
  'akamai (?:reference|ghost)', 'sucuri website firewall',
].join('|'), 'i');

/** Headers a CDN sets when it blocks, rather than returning a recognisable body. */
const WAF_HEADERS = [
  'cf-mitigated',
  'x-datadome',
  'x-px-block',
  'x-akamai-transformed',
  'x-sucuri-block',
  'x-iinfo',
];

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
  if (WAF_BLOCK.test(String(res.body || ''))) return true;
  if (WAF_BLOCK.test(header(res, 'server'))) return true;
  if (header(res, 'x-waf') !== '') return true;
  for (const name of WAF_HEADERS) {
    if (header(res, name) !== '') return true;
  }
  return false;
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
  if (WAF_BLOCK.test(header(res, 'server'))) return `server header "${header(res, 'server').slice(0, 30)}"`;
  if (header(res, 'x-waf') !== '') return 'x-waf header present';
  for (const name of WAF_HEADERS) {
    if (header(res, name) !== '') return `${name} header present`;
  }
  return '';
}

module.exports = { WAF_BLOCK, WAF_HEADERS, isBlocked, blockReason, header };