'use strict';

/**
 * Finding lifecycle: fingerprint, de-duplication and retest diff.
 *
 * The pipeline already de-duplicated *within* one scan (template + endpoint),
 * but nothing survived the scan boundary. Two consequences followed:
 *
 *   1. Scanning the same target twice produced two identical rows, so the
 *      console's total grew every run and the operator could not tell a new
 *      bug from a re-report of last week's bug.
 *   2. "Did the fix land?" had no answer. There was no way to say which
 *      findings stopped appearing between scan N and scan N+1, and no way to
 *      catch a finding that came back after being marked resolved.
 *
 * This module owns the stable identity of a finding and the state machine
 * derived from successive sightings:
 *
 *   new        first time this fingerprint is seen for the target
 *   recurring  seen again in a later scan (still open, nothing changed)
 *   resolved   absent from the newest scan, was present before
 *   regressed  absent for at least one scan, then came back
 *
 * Fingerprint rules, and why they are shaped this way:
 *
 *   - The endpoint is normalised (scheme, default port, trailing slash, case
 *     of host/path, query-parameter order, volatile params) so the same route
 *     reported as `HTTP://API.example.com:80/x/` and `https://api.example.com/x`
 *     collapses to one identity.
 *   - `template_id` is part of the key. Two templates hitting the same URL are
 *     two findings, not one.
 *   - `matcher-name` is part of the key when the proof carries it: one template
 *     with several matchers legitimately reports several distinct issues.
 *   - Nothing user-supplied and volatile (timestamps, extracted values, response
 *     bodies) is ever part of the key. A fingerprint that changes when the
 *     response changes is not a fingerprint.
 */

const crypto = require('node:crypto');

const SENSITIVE_PARAM = /^(?:token|access[_-]?token|id[_-]?token|api[_-]?key|apikey|key|secret|sig|signature|auth|authorization|session|sessionid|sid|sess|jsessionid|phpsessid|csrf|xsrf|nonce|state|ts|timestamp|_t|cb|cache|expires|exp|code)$/i;

/** Query parameters that carry no identity: cache-busters and anti-CSRF noise. */
function isVolatileParam(name) {
  return SENSITIVE_PARAM.test(String(name || ''));
}

/**
 * Normalise an endpoint into the canonical string a fingerprint is built from.
 *
 * Returns `{ key, host, path }` where `key` is scheme-less on purpose: a target
 * moving from http to https is the same attack surface, not a new finding. The
 * port is kept only when it is non-default, because `:80` on http and `:443` on
 * https are noise.
 */
function normalizeEndpoint(endpoint) {
  const raw = String(endpoint || '').trim();
  if (!raw) return { key: '', host: '', path: '' };

  let scheme = '';
  let host = '';
  let pathname = '';
  let search = '';

  const withScheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(raw);
  if (withScheme) {
    scheme = withScheme[1].toLowerCase();
    try {
      const url = new URL(raw);
      host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
      pathname = url.pathname || '/';
      search = url.search || '';
      const port = url.port;
      const isDefault = (scheme === 'http' && port === '80') || (scheme === 'https' && port === '443');
      if (port && !isDefault) host = `${host}:${port}`;
      return finish(host, pathname, search);
    } catch (_) {
      /* fall through to the manual parse */
    }
  }

  /* host:port, host/path, host?query and bare host all arrive here. */
  const authority = raw
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')
    .split('/')[0]
    .split('?')[0]
    .split('#')[0];
  const withoutUser = authority.includes('@')
    ? authority.slice(authority.lastIndexOf('@') + 1)
    : authority;

  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(withoutUser);
  if (v6) {
    host = v6[1].toLowerCase();
    if (v6[2] && v6[2] !== '80' && v6[2] !== '443') host = `[${host}]:${v6[2]}`;
  } else {
    host = withoutUser.toLowerCase();
    const portMatch = /:(\d+)$/.exec(host);
    if (portMatch && (portMatch[1] === '80' || portMatch[1] === '443')) {
      host = host.slice(0, portMatch.index);
    }
  }

  const afterHost = raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').slice(authority.length);
  const qIndex = afterHost.indexOf('?');
  pathname = qIndex >= 0 ? afterHost.slice(0, qIndex).split('#')[0] : afterHost.split('#')[0];
  search = qIndex >= 0 ? afterHost.slice(qIndex).split('#')[0] : '';

  return finish(host, pathname || '/', search);
}

function finish(host, pathname, search) {
  /* A bare IPv6 literal is ambiguous once a port is appended (`::1:8080`), so
     the canonical form keeps the brackets. Without this, `[::1]:8080` and
     `[::1]:9090` would both normalise to something a reader cannot split. */
  const canonicalHost = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  const path = (pathname || '/').replace(/\/+$/, '') || '/';
  let query = '';
  if (search && search.length > 1) {
    /* Parameter order is not identity, volatile params are not identity, and
       repeated names keep their relative order so `?a=1&a=2` != `?a=2&a=1`. */
    const pairs = search
      .slice(1)
      .split('&')
      .filter(Boolean)
      .map((pair) => {
        const eq = pair.indexOf('=');
        const name = eq >= 0 ? pair.slice(0, eq) : pair;
        const value = eq >= 0 ? pair.slice(eq + 1) : '';
        return { name, value };
      })
      .filter((pair) => !isVolatileParam(pair.name))
      .map((pair) => `${pair.name}=${pair.value}`)
      .sort();
    query = pairs.length ? `?${pairs.join('&')}` : '';
  }
  return { key: `${canonicalHost}${path}${query}`, host: canonicalHost, path };
}

/**
 * Stable 16-hex fingerprint for a finding.
 *
 * Inputs are the things that make it *this* issue on *this* route: template,
 * matcher, and normalised endpoint. Everything else is noise.
 */
function fingerprint({ templateId, endpoint, matcher, family } = {}) {
  const { key } = normalizeEndpoint(endpoint);
  const parts = [
    String(templateId || family || 'manual').trim().toLowerCase(),
    String(matcher || '').trim().toLowerCase(),
    key.toLowerCase(),
  ];
  return crypto.createHash('sha256').update(parts.join('\u0000')).digest('hex').slice(0, 16);
}

/** Pull the matcher name out of a stored proof blob without trusting its shape. */
function matcherFromProof(rawProof) {
  if (!rawProof) return '';
  try {
    const parsed = typeof rawProof === 'string' ? JSON.parse(rawProof) : rawProof;
    return parsed && typeof parsed === 'object' ? String(parsed.matcher || '').trim() : '';
  } catch (_) {
    return '';
  }
}

const ORDER = { Critical: 0, High: 1, Med: 2, Low: 3 };

/**
 * Diff two sets of findings (previous run vs current run) by fingerprint.
 *
 * `previous` and `current` are arrays of rows that already carry `fingerprint`.
 * Rows without one are ignored rather than guessed at: a finding that cannot be
 * fingerprinted must not be able to masquerade as a match.
 *
 * Returns `{ added, persistent, resolved }` plus `counts`. `regressed` is called
 * out separately because a bug that comes back is not the same event as a bug
 * that never left, even though both are "present now".
 */
function diff(previous, current, { resolvedHistory = new Set() } = {}) {
  const prev = new Map();
  for (const row of previous || []) {
    const fp = row && row.fingerprint;
    if (!fp) continue;
    if (!prev.has(fp)) prev.set(fp, row);
  }

  const cur = new Map();
  for (const row of current || []) {
    const fp = row && row.fingerprint;
    if (!fp) continue;
    if (!cur.has(fp)) cur.set(fp, row);
  }

  const added = [];
  const persistent = [];
  const regressed = [];

  for (const [fp, row] of cur) {
    if (!prev.has(fp)) {
      if (resolvedHistory.has(fp)) regressed.push(row);
      else added.push(row);
    } else {
      persistent.push(row);
    }
  }

  const resolved = [];
  for (const [fp, row] of prev) {
    if (!cur.has(fp)) resolved.push(row);
  }

  const bySeverity = (rows) => {
    const out = { Critical: 0, High: 0, Med: 0, Low: 0 };
    for (const row of rows) {
      const sev = ORDER[row.severity] !== undefined ? row.severity : 'Low';
      out[sev] += 1;
    }
    return out;
  };

  const sortRows = (rows) =>
    rows
      .slice()
      .sort((a, b) => (ORDER[a.severity] ?? 9) - (ORDER[b.severity] ?? 9));

  return {
    added: sortRows(added),
    persistent: sortRows(persistent),
    regressed: sortRows(regressed),
    resolved: sortRows(resolved),
    counts: {
      added: added.length,
      persistent: persistent.length,
      regressed: regressed.length,
      resolved: resolved.length,
      current: cur.size,
      previous: prev.size,
    },
    bySeverity: {
      added: bySeverity(added),
      persistent: bySeverity(persistent),
      regressed: bySeverity(regressed),
      resolved: bySeverity(resolved),
    },
  };
}

/**
 * Decide the lifecycle state for one fingerprint given what the database knows.
 *
 * Precedence matters: a fingerprint that was resolved and is now present is
 * `regressed`, never `recurring`. `wasResolved` is supplied by the caller from
 * the persisted history so this function stays pure.
 */
function lifecycleState({ seenBefore, wasResolved, present }) {
  if (!present) return 'resolved';
  if (!seenBefore) return 'new';
  return wasResolved ? 'regressed' : 'recurring';
}

module.exports = {
  fingerprint,
  normalizeEndpoint,
  matcherFromProof,
  diff,
  lifecycleState,
  isVolatileParam,
};