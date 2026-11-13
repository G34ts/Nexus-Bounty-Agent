'use strict';

/**
 * Shared helpers for script templates. Kept out of templates/ so the registry
 * never tries to validate it as a runnable script.
 */

const DB_ERRORS = [
  /SQLITE_ERROR/i,
  /SQL syntax.*MySQL/i,
  /Warning.*mysql_/i,
  /valid MySQL result/i,
  /MySqlException/i,
  /ORA-\d{4,5}/i,
  /Oracle.*ORA-/i,
  /PostgreSQL.*ERROR/i,
  /pg_query\(\)/i,
  /PSQLException/i,
  /Microsoft OLE DB Provider for ODBC Drivers/i,
  /ODBC SQL Server Driver/i,
  /SQLServer JDBC Driver/i,
  /Unclosed quotation mark after the character string/i,
  /quoted string not properly terminated/i,
  /syntax error at or near/i,
  /near ".*": syntax error/i,
  /SQLSTATE\[\d+\]/i,
  /JDBC\s*SQLException/i,
];

function dbError(body) {
  const text = String(body || '');
  for (const re of DB_ERRORS) {
    const match = re.exec(text);
    if (match) return match[0];
  }
  return '';
}

function isHtml(res) {
  const type = String(res?.headers?.['content-type'] || '');
  return /text\/html|application\/xhtml/i.test(type);
}

function header(res, name) {
  return String(res?.headers?.[String(name).toLowerCase()] || '');
}

function snippet(body, needle, radius = 140) {
  const text = String(body || '');
  const at = needle ? text.indexOf(needle) : 0;
  if (at < 0) return text.slice(0, radius * 2);
  return text.slice(Math.max(0, at - radius), Math.min(text.length, at + needle.length + radius));
}

function extractScripts(html, base) {
  const out = [];
  const seen = new Set();
  const re = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi;
  let match;
  while ((match = re.exec(String(html || '')))) {
    try {
      const url = new URL(match[1], base);
      if (url.hostname !== new URL(base).hostname) continue;
      if (!/\.js(?:$|\?)/i.test(url.pathname)) continue;
      const value = url.toString();
      if (!seen.has(value)) { seen.add(value); out.push(value); }
    } catch (_) { /* relative garbage */ }
  }
  return out;
}

function extractForms(html, base) {
  const forms = [];
  const re = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let match;
  while ((match = re.exec(String(html || '')))) {
    const attrs = match[1];
    const inner = match[2];
    const action = /\baction\s*=\s*["']([^"']*)["']/i.exec(attrs)?.[1] || '';
    const method = (/\bmethod\s*=\s*["']([^"']*)["']/i.exec(attrs)?.[1] || 'GET').toUpperCase();
    const inputs = [];
    const inputRe = /<(?:input|textarea|select)\b([^>]*)>/gi;
    let input;
    while ((input = inputRe.exec(inner))) {
      const name = /\bname\s*=\s*["']([^"']+)["']/i.exec(input[1])?.[1];
      if (!name) continue;
      const type = (/\btype\s*=\s*["']([^"']*)["']/i.exec(input[1])?.[1] || 'text').toLowerCase();
      const value = /\bvalue\s*=\s*["']([^"']*)["']/i.exec(input[1])?.[1] || '';
      inputs.push({ name, type, value });
    }
    try {
      forms.push({ action: new URL(action || '', base).toString(), method, inputs, raw: match[0] });
    } catch (_) { /* skip */ }
  }
  return forms;
}

function b64url(value) {
  return Buffer.from(value).toString('base64url');
}

function decodeJwt(token) {
  const parts = String(token || '').split('.');
  if (parts.length < 2) return null;
  try {
    return {
      header: JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')),
      payload: JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')),
      signature: parts[2] || '',
    };
  } catch (_) {
    return null;
  }
}

function forgeNoneJwt(payload, header = {}) {
  const nextHeader = { alg: 'none', typ: 'JWT', ...header };
  const h = b64url(JSON.stringify(nextHeader));
  const p = b64url(JSON.stringify(payload || {}));
  return `${h}.${p}.`;
}

/**
 * HS256 signer for header-injection work: kid path traversal, jku/x5u spoofing
 * and algorithm-confusion probes all need a token the server will verify with a
 * key the attacker chose (an empty file, a known public key, a JWKS document).
 */
function signHs256(payload, secret, header = {}) {
  const crypto = require('node:crypto');
  const nextHeader = { alg: 'HS256', typ: 'JWT', ...header };
  const h = b64url(JSON.stringify(nextHeader));
  const p = b64url(JSON.stringify(payload || {}));
  const key = Buffer.isBuffer(secret) ? secret : Buffer.from(String(secret ?? ''), 'utf8');
  const signature = crypto.createHmac('sha256', key).update(`${h}.${p}`).digest('base64url');
  return `${h}.${p}.${signature}`;
}

function redactSecret(secret) {
  const value = String(secret || '');
  if (value.length <= 8) return value.replace(/.(?=.{2})/g, '*');
  return `${value.slice(0, 6)}…${value.slice(-4)}`;
}

function absolute(base, pathOrUrl) {
  try { return new URL(pathOrUrl, base).toString(); } catch (_) { return ''; }
}

async function mapLimit(items, limit, worker) {
  const list = [...items];
  const out = new Array(list.length);
  let next = 0;
  async function run() {
    while (next < list.length) {
      const index = next++;
      out[index] = await worker(list[index], index);
    }
  }
  await Promise.all(Array.from({ length: Math.max(1, Math.min(limit, list.length)) }, run));
  return out;
}

/* ------------------------------------------------------ xss parse helpers */

/**
 * Is a raw reflection actually inert in the parsed markup?
 *
 * The writeups corpus reject for this class is explicit: search the parsed DOM,
 * not the wire bytes. A payload echoed inside a <textarea>, a comment, a CDATA
 * block, a JSON string or an escaped attribute never executes, and reporting it
 * as confirmed XSS is the single most common false positive in this whole tool.
 *
 * Returns a short reason when the reflection cannot execute, or '' when it sits
 * in a position a browser would parse as markup.
 */
function inertContext(body, index, payload) {
  const text = String(body || '');
  const before = text.slice(0, index);

  /* Comments and CDATA swallow everything until their close. */
  const commentOpen = before.lastIndexOf('<!--');
  const commentClose = before.lastIndexOf('-->');
  if (commentOpen > commentClose) return 'inside an HTML comment';

  const cdataOpen = before.lastIndexOf('<![CDATA[');
  const cdataClose = before.lastIndexOf(']]>');
  if (cdataOpen > cdataClose) return 'inside a CDATA block';

  /* Raw-text elements: their content is text, never markup. */
  for (const tag of ['textarea', 'title', 'xmp', 'noscript', 'style']) {
    const open = before.toLowerCase().lastIndexOf(`<${tag}`);
    const close = before.toLowerCase().lastIndexOf(`</${tag}`);
    if (open > close) return `inside <${tag}> (raw text, not parsed as markup)`;
  }

  /* A JSON body is data, not markup. */
  if (/^\s*[[{]/.test(text)) {
    try { JSON.parse(text); return 'inside a JSON document'; } catch (_) { /* not JSON */ }
  }

  /* An attribute value that the payload cannot break out of. If the injection
     point is inside a quoted attribute and the payload has no matching quote or
     angle bracket that closes it first, it is inert. */
  const lastOpen = before.lastIndexOf('<');
  const lastClose = before.lastIndexOf('>');
  if (lastOpen > lastClose) {
    const tagSoFar = text.slice(lastOpen, index);
    const dq = (tagSoFar.match(/"/g) || []).length;
    const sq = (tagSoFar.match(/'/g) || []).length;
    const inDouble = dq % 2 === 1;
    const inSingle = sq % 2 === 1;
    if (inDouble && !payload.includes('"') && !payload.includes('<')) {
      return 'inside a double-quoted attribute and the payload cannot break out';
    }
    if (inSingle && !payload.includes("'") && !payload.includes('<')) {
      return 'inside a single-quoted attribute and the payload cannot break out';
    }
  }

  /* An encoded payload is text. The caller only reaches here on a raw match, but
     a double-encoded echo (<script>) sits after a raw < in some pages. */
  if (/&lt;|&gt;|&#x?[0-9a-f]+;/i.test(payload)) return 'payload is entity-encoded';

  return '';
}

/** Same question, asked of a payload that was already found in the body. */
function liveReflection(body, payload) {
  const at = String(body || '').indexOf(payload);
  if (at < 0) return false;
  return inertContext(body, at, payload) === '';
}

/* --------------------------------------------------------- value diffing */

/**
 * Values present in `candidate` and absent from `baseline`.
 *
 * The cross-account proof standard ("the body carries values that exist only in
 * account A's object") needs a diff, not a string compare: two objects from the
 * same API differ in id and timestamp even when they are the same record. This
 * extracts the *substantive* values - strings and numbers of a plausible length,
 * with ids and timestamps filtered out - and returns the ones the baseline never
 * had. An empty result means "same record, different id".
 */
function novelValues(baseline, candidate, { limit = 40 } = {}) {
  const values = (text) => {
    const out = new Set();
    const push = (value) => {
      const str = String(value).trim();
      if (str.length < 3 || str.length > 200) return;
      /* Skip the noise that differs between any two objects of the same type. */
      if (/^\d{1,10}$/.test(str)) return;                       // bare numeric id
      if (/^\d{4}-\d{2}-\d{2}T/.test(str)) return;              // timestamp
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(str)) return;       // uuid
      if (/^(true|false|null|none|n\/a|-)$/i.test(str)) return;
      out.add(str);
    };
    /* JSON: every scalar value. Otherwise: every quoted or bare token. */
    if (/^\s*[[{]/.test(text)) {
      const walk = (node) => {
        if (node === null || node === undefined) return;
        if (Array.isArray(node)) return node.forEach(walk);
        if (typeof node === 'object') return Object.values(node).forEach(walk);
        if (typeof node === 'string' || typeof node === 'number') push(node);
      };
      try { walk(JSON.parse(text)); return out; } catch (_) { /* fall through */ }
    }
    for (const match of String(text).matchAll(/[A-Za-z0-9@._%+-]{3,200}/g)) push(match[0]);
    return out;
  };
  const known = values(String(baseline || ''));
  const seen = values(String(candidate || ''));
  const novel = [];
  for (const value of seen) {
    if (known.has(value)) continue;
    novel.push(value);
    if (novel.length >= limit) break;
  }
  return novel;
}

module.exports = {
  novelValues,
  inertContext,
  liveReflection,
  DB_ERRORS,
  dbError,
  isHtml,
  header,
  snippet,
  extractScripts,
  extractForms,
  b64url,
  decodeJwt,
  forgeNoneJwt,
  signHs256,
  redactSecret,
  absolute,
  mapLimit,
};