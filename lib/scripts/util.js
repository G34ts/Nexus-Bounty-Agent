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

module.exports = {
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