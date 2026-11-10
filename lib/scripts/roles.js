'use strict';

/**
 * NEXUS-BOUNTY :: multi-identity session roles
 * ---------------------------------------------------------------------------
 * Every template in this repository could carry exactly one identity: the
 * `Cookie` header or the `Authorization` header on the run. That is enough for
 * a reflected XSS, and it is not enough for the class that pays on an API —
 * access control. `idor-numeric` had to guess a neighbouring id with the
 * *same* token and hope the body differed; `graphql-bola` did the same with
 * aliases. Neither can prove that account B reads account A's object, which is
 * the only thing a triager accepts for BOLA.
 *
 * A role is a named identity: a cookie jar value, an Authorization header, or
 * a set of headers, stored under a short name. Templates then say *who* is
 * asking (`ctx.http(url, { as: 'attacker' })`) instead of assembling headers
 * themselves.
 *
 * Rules that keep this honest:
 *   - roles are named, never index-based: an off-by-one in a template must not
 *     silently test the wrong account;
 *   - framing headers (Host, Content-Length, Transfer-Encoding, Connection) are
 *     rejected: a role carries credentials, not a request shape, and letting it
 *     set Content-Length would turn a role file into a request-smuggling knob;
 *   - `anon` / `none` is a reserved identity that strips credentials, so a
 *     template can always ask "what does an anonymous visitor see?";
 *   - values never reach a log, a finding or an error message. `describe()`
 *     returns names and header *names* only.
 */

const MAX_ROLES = 8;
const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/i;
const RESERVED = new Set(['host', 'content-length', 'transfer-encoding', 'connection']);
const ANON = new Set(['anon', 'anonymous', 'none', 'guest', '']);
const CREDENTIAL_HEADERS = ['cookie', 'authorization'];

function isAnon(name) {
  return ANON.has(String(name ?? '').trim().toLowerCase());
}

/** Header bag for one role. Rejects names that could reshape the request. */
function headerBag(input, label) {
  const out = {};
  for (const [key, value] of Object.entries(input || {})) {
    const name = String(key).trim();
    if (!/^[A-Za-z0-9-]+$/.test(name)) {
      throw new Error(`role ${label}: header name rejected (${name.slice(0, 40)})`);
    }
    if (RESERVED.has(name.toLowerCase())) {
      throw new Error(`role ${label}: "${name}" is a framing header; a role may only carry identity`);
    }
    if (value === undefined || value === null) continue;
    out[name] = String(value);
  }
  return out;
}

/**
 * Accepts the shapes an operator actually has on hand:
 *
 *   [ { "name": "victim",  "cookie": "sid=alice" },
 *     { "name": "attacker", "authorization": "Bearer bob" } ]
 *
 *   { "victim": { "cookie": "sid=alice" }, "attacker": { "token": "bob" } }
 *
 *   { "victim": "sid=alice", "attacker": "sid=bob" }      (bare cookie string)
 *
 * `token` is shorthand for `Authorization: Bearer <token>`.
 */
function normaliseEntry(entry, index, keyName) {
  const name = String(keyName || entry?.name || entry?.role || '').trim();
  const label = name || `#${index + 1}`;
  if (!NAME_RE.test(name)) {
    throw new Error(`role ${label}: name must be 1-32 chars of letters, digits, dash or underscore`);
  }
  const headers = { ...headerBag(entry?.headers, label) };
  if (typeof entry === 'string') {
    if (entry.includes('=')) headers.Cookie = entry;
    else headers.Authorization = `Bearer ${entry}`;
    return { name, headers };
  }
  if (!entry || typeof entry !== 'object') {
    throw new Error(`role ${label}: must be an object or a credential string`);
  }
  if (entry.cookie) headers.Cookie = String(entry.cookie);
  if (entry.authorization) headers.Authorization = String(entry.authorization);
  if (entry.token) headers.Authorization = `Bearer ${String(entry.token).replace(/^Bearer\s+/i, '')}`;
  if (!Object.keys(headers).length) {
    throw new Error(`role ${label}: needs cookie, authorization, token or headers`);
  }
  return { name, headers };
}

/**
 * @param {unknown} input            JSON string, array or name->entry map
 * @param {object}  [fallback]       { cookie, headers } from the single-identity path
 * @returns {Map<string, {name: string, headers: object}>}
 */
function parseRoles(input, fallback = {}) {
  let raw = input;
  if (typeof raw === 'string') {
    const text = raw.trim();
    if (!text) raw = null;
    else {
      try {
        raw = JSON.parse(text);
      } catch (err) {
        throw new Error(`roles: not valid JSON (${String(err.message || err).slice(0, 120)})`);
      }
    }
  }

  const entries = [];
  if (raw === undefined || raw === null) {
    entries.push(...[]);
  } else if (Array.isArray(raw)) {
    raw.forEach((entry, index) => entries.push(normaliseEntry(entry, index)));
  } else if (typeof raw === 'object') {
    for (const [name, entry] of Object.entries(raw)) entries.push(normaliseEntry(entry, entries.length, name));
  } else {
    throw new Error('roles: expected a JSON array or an object map');
  }

  const roles = new Map();
  for (const { name, headers } of entries) {
    if (roles.has(name)) throw new Error(`roles: duplicate name "${name}"`);
    roles.set(name, { name, headers });
  }

  /* Single-identity runs still get a name, so a template can ask for `default`
     and behave exactly as it did before roles existed. */
  if (!roles.size && (fallback.cookie || (fallback.headers && Object.keys(fallback.headers).length))) {
    const headers = { ...headerBag(fallback.headers, 'default') };
    if (fallback.cookie) headers.Cookie = String(fallback.cookie);
    roles.set('default', { name: 'default', headers });
  }

  if (roles.size > MAX_ROLES) throw new Error(`roles: at most ${MAX_ROLES} identities`);
  return roles;
}

/**
 * Apply an identity to a header bag. Called for every request the engine makes,
 * so the semantics have to be boring and predictable:
 *   - no `as`              -> untouched;
 *   - `as: anon|none`      -> credentials removed, nothing added;
 *   - known role           -> credentials replaced by that role's, other
 *                             headers kept (Accept, custom probes, …);
 *   - unknown role         -> throw with the list, never a silent fallback.
 */
function apply(headers, roles, as) {
  if (as === undefined || as === null) return headers;
  const name = String(as).trim();
  if (!name) return headers;
  const out = { ...headers };
  if (isAnon(name)) {
    for (const key of Object.keys(out)) {
      if (CREDENTIAL_HEADERS.includes(key.toLowerCase())) delete out[key];
    }
    return out;
  }
  const role = roles.get(name);
  if (!role) {
    const known = [...roles.keys()].join(', ') || 'none';
    throw new Error(`unknown role "${name}" (available: ${known})`);
  }
  for (const key of Object.keys(out)) {
    if (CREDENTIAL_HEADERS.includes(key.toLowerCase())) delete out[key];
  }
  return { ...out, ...role.headers };
}

/** Headers for a role, for callers that build the wire request by hand. */
function headersFor(roles, as) {
  const name = String(as ?? '').trim();
  if (!name || isAnon(name)) return {};
  const role = roles.get(name);
  if (!role) {
    const known = [...roles.keys()].join(', ') || 'none';
    throw new Error(`unknown role "${name}" (available: ${known})`);
  }
  return { ...role.headers };
}

/** Safe view for logs and API responses: no values, ever. */
function describe(roles) {
  return [...roles.values()].map(({ name, headers }) => {
    const names = Object.keys(headers);
    return {
      name,
      headers: names,
      hasCookie: names.some((key) => key.toLowerCase() === 'cookie'),
      hasAuthorization: names.some((key) => key.toLowerCase() === 'authorization'),
    };
  });
}

module.exports = { parseRoles, apply, headersFor, describe, isAnon, MAX_ROLES };