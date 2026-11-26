'use strict';

/**
 * NEXUS-BOUNTY :: Private Egress Profiles & Authenticated-Traffic OPSEC Guard
 * ---------------------------------------------------------------------------
 * Complements lib/proxy-pool.js (public scraped recon exits) with operator-owned
 * private egress profiles (SSH SOCKS5 tunnels, WireGuard proxies, Tor, Burp,
 * private residential gateways) that are safe for authenticated traffic.
 *
 * Security boundaries:
 *   - Credentials are NEVER written to config/egress-profiles.json. Optional
 *     auth uses env-var indirection (`authEnv`, e.g. NEXUS_EGRESS_SG_AUTH="u:p")
 *     resolved in memory only when dialling or syncing to ARTEX.
 *   - Every GET / list / error payload returns only `displayUrl` (no userinfo).
 *   - `hasAuthenticatedTraffic()` lets scans, probes, and scripts enforce a hard
 *     fail-closed OPSEC rule: authenticated cookies/tokens/roles are NEVER sent
 *     through the public scraped proxy pool (`proxyMode: 'auto'`).
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const ROOT = path.join(__dirname, '..');
const DEFAULT_FILE = path.join(ROOT, 'config', 'egress-profiles.json');
const ALLOWED_SCHEMES = new Set(['http', 'https', 'socks5', 'socks5h']);
const HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:.]+\])$/i;
const AUTH_ENV_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const ID_RE = /^[a-z0-9][a-z0-9_-]{1,63}$/;
const MAX_PROFILES = 40;

function storePath() {
  return process.env.NEXUS_EGRESS_PROFILES
    ? path.resolve(process.env.NEXUS_EGRESS_PROFILES)
    : DEFAULT_FILE;
}

function readRaw() {
  try {
    const doc = JSON.parse(fs.readFileSync(storePath(), 'utf8'));
    return Array.isArray(doc && doc.profiles) ? doc.profiles : [];
  } catch (_) {
    return [];
  }
}

function writeRaw(profiles) {
  const file = storePath();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify({ profiles: profiles.slice(0, MAX_PROFILES) }, null, 2), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, file);
}

function slugify(raw) {
  const s = String(raw || '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '_')
    .replace(/^[_-]+|[_-]+$/g, '')
    .slice(0, 48);
  return s ? `egress_${s}` : `egress_${crypto.randomBytes(4).toString('hex')}`;
}

function toPublicView(row) {
  if (!row || typeof row !== 'object') return null;
  const authEnv = row.authEnv && AUTH_ENV_RE.test(row.authEnv) ? row.authEnv : '';
  const hasAuth = Boolean(authEnv && String(process.env[authEnv] || '').trim());
  const displayUrl = `${row.scheme}://${row.host}:${row.port}`;
  return {
    id: String(row.id),
    name: String(row.name || displayUrl).slice(0, 80),
    kind: 'private',
    scheme: row.scheme,
    host: row.host,
    port: Number(row.port),
    displayUrl,
    authEnv: authEnv || null,
    hasAuth,
    allowAuthTraffic: row.allowAuthTraffic !== false,
    syncArtexDefault: row.syncArtexDefault !== false,
    notes: String(row.notes || '').slice(0, 240),
    lastCheck: row.lastCheck || null,
    updatedAt: row.updatedAt || null,
  };
}

function validateInput(input = {}) {
  const name = String(input.name || '').trim().slice(0, 80);
  if (!name) return { ok: false, error: 'NAME_REQUIRED', detail: 'Profile name is required' };

  let scheme = String(input.scheme || '').trim().toLowerCase();
  let host = String(input.host || '').trim();
  let port = Number(input.port);

  /* Also support pasting a single proxy URL (e.g. socks5://127.0.0.1:1080) without credentials */
  if (input.url && (!host || !port)) {
    const rawUrl = String(input.url).trim();
    let parsed;
    try { parsed = new URL(rawUrl); } catch (_) {
      return { ok: false, error: 'BAD_PROXY_URL', detail: 'Proxy URL must be valid http(s):// or socks5(h)://host:port' };
    }
    if (parsed.username || parsed.password) {
      return {
        ok: false,
        error: 'INLINE_CREDENTIALS_FORBIDDEN',
        detail: 'Do not embed proxy passwords in the URL; store user:pass in an environment variable and set authEnv instead.',
      };
    }
    scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
    host = parsed.hostname;
    port = Number(parsed.port) || (scheme === 'https' ? 443 : scheme === 'http' ? 80 : 1080);
  }

  if (!ALLOWED_SCHEMES.has(scheme)) {
    return { ok: false, error: 'BAD_SCHEME', detail: 'scheme must be http, https, socks5, or socks5h' };
  }
  if (!host || host.length > 253 || /[\s@/\\]/.test(host) || !HOST_RE.test(host)) {
    return { ok: false, error: 'BAD_HOST', detail: 'host must be a valid hostname or IP address without credentials or path' };
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: 'BAD_PORT', detail: 'port must be an integer between 1 and 65535' };
  }

  const authEnv = String(input.authEnv || '').trim();
  if (authEnv && !AUTH_ENV_RE.test(authEnv)) {
    return { ok: false, error: 'BAD_AUTH_ENV', detail: 'authEnv must be an uppercase env var name (e.g. NEXUS_EGRESS_SG_AUTH)' };
  }

  const rawId = String(input.id || '').trim().toLowerCase();
  if (rawId && !ID_RE.test(rawId)) {
    return { ok: false, error: 'BAD_ID', detail: 'id must be lowercase alphanumeric/hyphen/underscore (2–64 chars)' };
  }

  return {
    ok: true,
    record: {
      id: rawId || slugify(name),
      name,
      kind: 'private',
      scheme,
      host: host.toLowerCase(),
      port,
      authEnv: authEnv || '',
      allowAuthTraffic: input.allowAuthTraffic !== false,
      syncArtexDefault: input.syncArtexDefault !== false,
      notes: String(input.notes || '').trim().slice(0, 240),
      lastCheck: null,
      updatedAt: new Date().toISOString(),
    },
  };
}

function list() {
  return readRaw().map(toPublicView).filter(Boolean);
}

function get(id) {
  const target = String(id || '').trim();
  if (!target) return null;
  const found = readRaw().find((r) => r && r.id === target);
  return found ? toPublicView(found) : null;
}

function save(input = {}) {
  const checked = validateInput(input);
  if (!checked.ok) return checked;
  const rows = readRaw();
  const existing = rows.find((r) => r && r.id === checked.record.id);
  const record = {
    ...checked.record,
    lastCheck: existing ? (existing.lastCheck || null) : null,
  };
  const next = [record, ...rows.filter((r) => r && r.id !== record.id)].slice(0, MAX_PROFILES);
  writeRaw(next);
  return { ok: true, profile: toPublicView(record) };
}

function remove(id) {
  const target = String(id || '').trim();
  if (!target) return { ok: false, error: 'BAD_ID', detail: 'profile id is required' };
  const rows = readRaw();
  const next = rows.filter((r) => r && r.id !== target);
  if (next.length === rows.length) {
    return { ok: false, error: 'NOT_FOUND', detail: `egress profile "${target}" not found` };
  }
  writeRaw(next);
  return { ok: true, id: target };
}

function recordCheck(id, result = {}) {
  const target = String(id || '').trim();
  if (!target) return null;
  const rows = readRaw();
  const idx = rows.findIndex((r) => r && r.id === target);
  if (idx < 0) return null;
  rows[idx] = {
    ...rows[idx],
    lastCheck: {
      ok: Boolean(result.ok),
      ip: String(result.ip || '').slice(0, 64),
      ms: Number.isFinite(Number(result.ms)) ? Math.round(Number(result.ms)) : null,
      error: result.ok ? null : String(result.error || 'check failed').slice(0, 160),
      at: new Date().toISOString(),
    },
  };
  writeRaw(rows);
  return toPublicView(rows[idx]);
}

function resolveProxyUrl(id) {
  const target = String(id || '').trim();
  if (!target) return { ok: false, error: 'NO_PROFILE', detail: 'proxyProfileId is required when proxyMode=profile' };
  const row = readRaw().find((r) => r && r.id === target);
  if (!row) return { ok: false, error: 'PROFILE_NOT_FOUND', detail: `egress profile "${target}" not found` };

  const displayUrl = `${row.scheme}://${row.host}:${row.port}`;
  let proxyUrl = displayUrl;
  if (row.authEnv) {
    const rawCreds = String(process.env[row.authEnv] || '').trim();
    if (!rawCreds) {
      return {
        ok: false,
        error: 'AUTH_ENV_UNSET',
        detail: `Environment variable ${row.authEnv} is required by egress profile "${row.name}" but is not set.`,
      };
    }
    const colon = rawCreds.indexOf(':');
    const user = colon >= 0 ? rawCreds.slice(0, colon) : rawCreds;
    const pass = colon >= 0 ? rawCreds.slice(colon + 1) : '';
    proxyUrl = `${row.scheme}://${encodeURIComponent(user)}:${encodeURIComponent(pass)}@${row.host}:${row.port}`;
  }

  return {
    ok: true,
    profile: toPublicView(row),
    proxyUrl,
    displayUrl,
  };
}

/**
 * Detect whether a scan / probe / script request carries authenticated session
 * material (cookies, Authorization headers, or authenticated role definitions).
 * Used to fail closed when proxyMode='auto' (untrusted public proxy pool).
 */
function hasAuthenticatedTraffic(options = {}) {
  if (!options || typeof options !== 'object') return false;
  if (typeof options.cookie === 'string' && options.cookie.trim()) return true;
  if (Array.isArray(options.headers)) {
    for (const h of options.headers) {
      const s = String(h || '');
      if (/^\s*(?:cookie|authorization|x-api-key|x-auth-token|x-access-token)\s*:/i.test(s)) return true;
    }
  } else if (options.headers && typeof options.headers === 'object') {
    for (const k of Object.keys(options.headers)) {
      if (/^(?:cookie|authorization|x-api-key|x-auth-token|x-access-token)$/i.test(k) && String(options.headers[k] || '').trim()) {
        return true;
      }
    }
  }
  const checkRoleObj = (r) => {
    if (!r || typeof r !== 'object') return false;
    if ((typeof r.cookie === 'string' && r.cookie.trim()) || (typeof r.authorization === 'string' && r.authorization.trim())) {
      return true;
    }
    if (r.headers && typeof r.headers === 'object' && Object.keys(r.headers).length > 0) {
      return true;
    }
    if (Array.isArray(r.headers) && r.headers.length > 0) {
      return true;
    }
    return false;
  };
  if (Array.isArray(options.roles) && options.roles.length > 0) {
    for (const r of options.roles) {
      if (checkRoleObj(r)) return true;
    }
  } else if (options.roles && typeof options.roles === 'object') {
    for (const r of Object.values(options.roles)) {
      if (checkRoleObj(r)) return true;
    }
  } else if (typeof options.roles === 'string' && options.roles.trim()) {
    try {
      const parsed = JSON.parse(options.roles);
      if (hasAuthenticatedTraffic({ roles: parsed })) return true;
    } catch (_) {
      return true;
    }
  }
  if (options.browserSession === true || options.authProfile || options.authSession) return true;
  return false;
}

module.exports = {
  storePath,
  list,
  get,
  save,
  remove,
  recordCheck,
  resolveProxyUrl,
  hasAuthenticatedTraffic,
  validateInput,
  ALLOWED_SCHEMES,
};
