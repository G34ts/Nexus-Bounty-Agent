'use strict';

/**
 * NEXUS-BOUNTY :: evidence redaction
 * ---------------------------------------------------------------------------
 * An experiment record is meant to be reconstructable by a reviewer, which is
 * not the same as being a copy of the traffic. Credentials never belong in it,
 * and a raw response body is evidence only up to the point where it identifies
 * the person who owns the session.
 *
 * The shape returned by `evidence()` is always marked `redacted: true` and
 * lists what was removed, so nobody mistakes a cleaned blob for the original.
 */

const SENSITIVE_HEADERS = new Set([
  'authorization',
  'cookie',
  'set-cookie',
  'proxy-authorization',
  'x-api-key',
  'x-auth-token',
  'x-csrf-token',
]);

const SENSITIVE_KEYS = /^(password|passwd|secret|token|api_?key|authorization|cookie|session|otp|totp|credit_?card|cvv|iban)$/i;

const BODY_LIMIT = 400;

/* String leaves need their own pass. Key-name stripping cannot see a credential
   that is embedded in a header line, a curl command, a URL, or a free-text
   reason; those are exactly the fields an attempt record stores. Patterns are
   deliberately conservative: replace the value, keep the shape. */
const STRING_PATTERNS = [
  [/\b(authorization\s*[:=]\s*)(bearer|basic)\s+[A-Za-z0-9._~+\/=-]{6,}/gi, '$1$2 [redacted]'],
  [/\bbearer\s+[A-Za-z0-9._~+\/=-]{8,}/gi, 'Bearer [redacted]'],
  [/(\bcookie\s*[:=]\s*)[^\r\n]+/gi, '$1[redacted]'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/g, '[redacted-jwt]'],
  [/\bAKIA[0-9A-Z]{16}\b/g, '[redacted-aws-key]'],
  [/(https?:\/\/)([^\/\s:@]+):([^\/\s@]+)@/gi, '$1[redacted]@'],
  [/([?&](?:token|api_key|apikey|access_token|refresh_token|secret|password|passwd|sig|signature)=)[^&\s#]+/gi, '$1[redacted]'],
  [/(\b(?:password|passwd|secret|token|api_?key)\b\s*[:=]\s*["']?)[^\s"',;}]{4,}/gi, '$1[redacted]'],
];

function scrub(value) {
  if (value === null || value === undefined) return value;
  let out = String(value);
  for (const [pattern, replacement] of STRING_PATTERNS) out = out.replace(pattern, replacement);
  return out;
}

/** Headers with credential values replaced; the names stay so a reviewer sees
 *  that a session existed without seeing the session. */
function headers(input = {}) {
  const out = {};
  const removed = [];
  for (const [key, value] of Object.entries(input || {})) {
    const lower = String(key).toLowerCase();
    if (SENSITIVE_HEADERS.has(lower)) {
      out[lower] = '[redacted]';
      removed.push(lower);
    } else {
      out[lower] = String(value).slice(0, 300);
    }
  }
  return { headers: out, removed };
}

/** A body is truncated, not stored whole: enough to recognise the response,
 *  not enough to leak a page of someone's account. */
function text(body, limit = BODY_LIMIT) {
  const value = String(body === null || body === undefined ? '' : body);
  if (!value) return { text: '', truncated: false, length: 0 };
  const cut = value.slice(0, Math.max(0, limit));
  return { text: cut, truncated: value.length > cut.length, length: value.length };
}

/**
 * Deep redaction for evidence objects. Keys that look like credentials are
 * dropped entirely (not replaced): a null is also a statement that the value
 * existed, which is exactly what a report should not contain.
 */
function evidence(input, { depth = 0 } = {}) {
  const removed = [];
  const walk = (value, level) => {
    if (level > 6) return '[depth]';
    if (Array.isArray(value)) return value.slice(0, 50).map((entry) => walk(entry, level + 1));
    if (value && typeof value === 'object') {
      const out = {};
      for (const [key, entry] of Object.entries(value)) {
        if (SENSITIVE_KEYS.test(key)) { removed.push(key); continue; }
        out[key] = walk(entry, level + 1);
      }
      return out;
    }
    if (typeof value === 'string') {
      const cleaned = scrub(value);
      if (cleaned.length > 2000) return `${cleaned.slice(0, 2000)}…[+${cleaned.length - 2000}]`;
      return cleaned;
    }
    return value;
  };
  const cleaned = walk(input || {}, depth);
  return { evidence: cleaned, redacted: true, removed: [...new Set(removed)] };
}

module.exports = { headers, text, evidence, scrub, SENSITIVE_HEADERS, SENSITIVE_KEYS, BODY_LIMIT };
