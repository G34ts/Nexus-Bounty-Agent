'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.5 Visual Role Access Matrix (BOLA / BFLA Heatmap)
 * ---------------------------------------------------------------------------
 * Bounded cross-role authorization differ comparing `{ anon, userA, userB, admin }`
 * across a curated list of in-scope endpoints.
 *
 * Security & OPSEC boundaries:
 *   - NEVER runs over a public scraped proxy pool (`proxyMode === 'auto'` is
 *     refused fail-closed with HTTP 422 `PUBLIC_PROXY_AUTH_BLOCKED`).
 *   - Enforces scope & SSRF checks on every URL before sending any request.
 *   - Hard caps: max 25 endpoints, max 100 total requests per run.
 *   - All cookies, Authorization headers, and body secrets are redacted via
 *     `lib/redact.js` before returning any cell or snippet.
 */

const redactor = require('./redact');
const egressProfiles = require('./egress-profiles');

const MAX_ENDPOINTS = 25;
const MAX_REQUESTS = 100;
const ADMIN_ROLE_RE = /^(?:admin|superadmin|root|staff|mod|moderator|owner_admin)$/i;
const ANON_ROLE_RE = /^(?:anon|anonymous|unauth|guest|public)$/i;
const ADMIN_PATH_RE = /\/(?:admin|internal|manage|management|staff|backoffice|superuser|audit-logs?|roles?|permissions?)(?:\/|$)/i;
const OBJECT_ID_PATH_RE = /\/(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|usr_[a-z0-9]+|ord_[a-z0-9]+|inv_[a-z0-9]+|org_[a-z0-9]+)(?:\/|$)/i;

function normalizeRoles(rawRoles, includeAnon = true) {
  const list = [];
  const pushRole = (name, def = {}) => {
    const cleanName = String(name || '').trim().slice(0, 40);
    if (!cleanName) return;
    const headers = {};
    if (def && def.headers && typeof def.headers === 'object') {
      for (const [k, v] of Object.entries(def.headers)) {
        if (k && v !== undefined && v !== null) headers[String(k).trim()] = String(v);
      }
    }
    if (def && typeof def.cookie === 'string' && def.cookie.trim()) {
      headers.Cookie = def.cookie.trim();
    }
    if (def && typeof def.authorization === 'string' && def.authorization.trim()) {
      headers.Authorization = def.authorization.trim();
    }
    list.push({ name: cleanName, headers });
  };

  if (Array.isArray(rawRoles)) {
    for (const r of rawRoles) {
      if (r && typeof r === 'object') pushRole(r.name || r.role || r.id, r);
    }
  } else if (rawRoles && typeof rawRoles === 'object') {
    for (const [name, def] of Object.entries(rawRoles)) {
      pushRole(name, def && typeof def === 'object' ? def : {});
    }
  }

  if (includeAnon && !list.some((r) => ANON_ROLE_RE.test(r.name))) {
    list.unshift({ name: 'anon', headers: {} });
  }
  return list.slice(0, 8);
}

function extractTopLevelJsonKeys(bodyText) {
  const s = String(bodyText || '').trim();
  if (!s || (s[0] !== '{' && s[0] !== '[')) return [];
  try {
    const parsed = JSON.parse(s);
    if (Array.isArray(parsed)) {
      const first = parsed[0];
      return first && typeof first === 'object' && !Array.isArray(first)
        ? Object.keys(first).sort().slice(0, 30)
        : ['[array]'];
    }
    if (parsed && typeof parsed === 'object') {
      return Object.keys(parsed).sort().slice(0, 30);
    }
  } catch (_) { /* non-JSON body */ }
  return [];
}

function responsesLookSimilar(a, b) {
  if (!a || !b) return false;
  if (a.status < 200 || a.status >= 300 || b.status < 200 || b.status >= 300) return false;
  if (a.jsonKeys.length > 0 && b.jsonKeys.length > 0) {
    const setA = new Set(a.jsonKeys);
    const overlap = b.jsonKeys.filter((k) => setA.has(k)).length;
    const ratio = overlap / Math.max(a.jsonKeys.length, b.jsonKeys.length);
    if (ratio >= 0.6) return true;
  }
  const maxLen = Math.max(a.bodyLength, b.bodyLength, 1);
  const diffRatio = Math.abs(a.bodyLength - b.bodyLength) / maxLen;
  return diffRatio <= 0.25 && a.bodyLength > 0 && b.bodyLength > 0;
}

function classifyMatrixRow(endpointUrl, cells = []) {
  const byRole = new Map(cells.map((c) => [c.role, c]));
  const anon = cells.find((c) => ANON_ROLE_RE.test(c.role)) || null;
  const admins = cells.filter((c) => ADMIN_ROLE_RE.test(c.role));
  const nonAdmins = cells.filter((c) => !ADMIN_ROLE_RE.test(c.role) && !ANON_ROLE_RE.test(c.role));

  const is2xx = (c) => c && c.status >= 200 && c.status < 300;
  const isDenied = (c) => c && (c.status === 401 || c.status === 403 || c.status === 404);

  let pathname = '';
  try { pathname = new URL(endpointUrl).pathname; } catch (_) { pathname = String(endpointUrl || ''); }

  /* 1. Explicit administrative path accessible to anon or non-admin -> BFLA */
  const adminOk = admins.find(is2xx) || null;
  if (ADMIN_PATH_RE.test(pathname)) {
    const breach = [anon, ...nonAdmins].filter(Boolean).find((c) => is2xx(c) && (!adminOk || responsesLookSimilar(adminOk, c)));
    if (breach) {
      return {
        verdict: 'bfla_suspect',
        severity: 'High',
        reason: `Administrative path ${pathname} returned HTTP ${breach.status} to non-admin role "${breach.role}".`,
      };
    }
  }

  /* 2. BOLA / IDOR check: two distinct non-admin roles both get 2xx with matching shape when anon is denied (or on object-ID path) */
  if (nonAdmins.length >= 2) {
    const owner = nonAdmins[0];
    const peers = nonAdmins.slice(1);
    if (is2xx(owner)) {
      const peerHit = peers.find((p) => is2xx(p) && responsesLookSimilar(owner, p));
      if (peerHit && ((!anon || isDenied(anon)) || OBJECT_ID_PATH_RE.test(pathname))) {
        return {
          verdict: 'bola_suspect',
          severity: 'High',
          reason: `Peer role "${peerHit.role}" received HTTP ${peerHit.status} matching "${owner.role}"'s response structure on ${pathname}${anon ? ` (anon got HTTP ${anon.status})` : ''}.`,
        };
      }
    }
  }

  /* 3. Non-admin-path BFLA check: admin succeeds and anon or a lone non-admin also succeeds with identical shape */
  if (adminOk) {
    const lowPrivBreach = [anon, ...(nonAdmins.length === 1 ? nonAdmins : [])].filter(Boolean).find((c) => is2xx(c) && responsesLookSimilar(adminOk, c));
    if (lowPrivBreach) {
      return {
        verdict: 'bfla_suspect',
        severity: 'High',
        reason: `Role "${lowPrivBreach.role}" received HTTP ${lowPrivBreach.status} matching admin role "${adminOk.role}" on ${pathname}.`,
      };
    }
  }

  /* 3. Clean isolation */
  const anyOk = cells.some(is2xx);
  const anyDenied = cells.some(isDenied);
  if (anyOk && anyDenied) {
    return {
      verdict: 'isolated',
      severity: 'Info',
      reason: 'Authorization boundary enforced (unauthorized roles denied).',
    };
  }
  if (anon && is2xx(anon)) {
    return {
      verdict: 'public',
      severity: 'Info',
      reason: 'Endpoint responded 2xx to unauthenticated requests.',
    };
  }
  return {
    verdict: 'inconclusive',
    severity: 'Info',
    reason: `No role returned 2xx (${cells.map((c) => `${c.role}:${c.status || 'err'}`).join(', ')}).`,
  };
}

async function runAuthMatrix({
  endpoints = [],
  roles = [],
  includeAnon = true,
  method = 'GET',
  proxyMode = 'off',
  timeoutMs = 10_000,
  maxEndpoints = MAX_ENDPOINTS,
  maxRequests = MAX_REQUESTS,
  scopeCheck = null,
  assertPublicHost = null,
  fetchImpl = global.fetch,
} = {}) {
  const normRoles = normalizeRoles(roles, includeAnon);
  if (!normRoles.length) {
    return { ok: false, status: 400, error: 'ROLES_REQUIRED', detail: 'Provide at least one role identity to test.' };
  }

  /* Hard OPSEC guard: NEVER send authenticated role sessions through public proxy pools */
  const hasAuth = normRoles.some((r) => Object.keys(r.headers).length > 0);
  if (String(proxyMode || 'off').toLowerCase() === 'auto' && (hasAuth || egressProfiles.hasAuthenticatedTraffic({ roles }))) {
    return {
      ok: false,
      status: 422,
      error: 'PUBLIC_PROXY_AUTH_BLOCKED',
      detail: 'Role Access Matrix refuses to send authenticated sessions over a public proxy pool. Use Direct or a Private egress profile.',
    };
  }

  const epCap = Math.max(1, Math.min(MAX_ENDPOINTS, Number(maxEndpoints) || MAX_ENDPOINTS));
  const reqCap = Math.max(1, Math.min(MAX_REQUESTS, Number(maxRequests) || MAX_REQUESTS));
  const reqMethod = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(String(method || 'GET').toUpperCase())
    ? String(method || 'GET').toUpperCase()
    : 'GET';

  const cleanEndpoints = (Array.isArray(endpoints) ? endpoints : [])
    .map((e) => (typeof e === 'string' ? { url: e.trim(), method: reqMethod } : {
      url: String(e?.url || '').trim(),
      method: String(e?.method || reqMethod).toUpperCase(),
      body: e?.body,
    }))
    .filter((e) => /^https?:\/\//i.test(e.url))
    .slice(0, epCap);

  if (!cleanEndpoints.length) {
    return { ok: false, status: 400, error: 'ENDPOINTS_REQUIRED', detail: 'Provide at least one valid http(s) endpoint URL.' };
  }

  let totalRequests = 0;
  const rows = [];
  const skipped = [];

  for (const ep of cleanEndpoints) {
    let parsed;
    try { parsed = new URL(ep.url); } catch (_) { skipped.push({ url: redactor.scrub(ep.url), reason: 'invalid URL' }); continue; }
    if (typeof scopeCheck === 'function') {
      const sc = scopeCheck(parsed.toString());
      if (sc && sc.ok === false) {
        skipped.push({ url: redactor.scrub(parsed.toString()), reason: sc.reason || 'out of scope' });
        continue;
      }
    }
    if (typeof assertPublicHost === 'function') {
      const pub = await assertPublicHost(parsed.hostname.toLowerCase());
      if (!pub.ok) {
        skipped.push({ url: redactor.scrub(parsed.toString()), reason: pub.reason || 'blocked non-public host' });
        continue;
      }
    }

    const cells = [];
    for (const role of normRoles) {
      if (totalRequests >= reqCap) break;
      totalRequests += 1;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), Math.max(1000, Math.min(20_000, Number(timeoutMs) || 10_000)));
      const started = Date.now();
      try {
        const init = {
          method: ep.method,
          redirect: 'manual',
          headers: { Accept: 'application/json, text/plain, */*', ...role.headers },
          signal: controller.signal,
        };
        if (ep.body !== undefined && !['GET', 'HEAD'].includes(ep.method)) {
          init.body = typeof ep.body === 'string' ? ep.body : JSON.stringify(ep.body);
          if (!init.headers['Content-Type'] && !init.headers['content-type']) {
            init.headers['Content-Type'] = 'application/json';
          }
        }
        const res = await fetchImpl(parsed.toString(), init);
        clearTimeout(timer);
        const bodyText = await res.text();
        const scrubbedSnippet = redactor.scrub(bodyText).slice(0, 200);
        cells.push({
          role: role.name,
          status: res.status,
          ms: Date.now() - started,
          bodyLength: Buffer.byteLength(bodyText, 'utf8'),
          jsonKeys: extractTopLevelJsonKeys(bodyText),
          contentType: String(res.headers.get('content-type') || '').split(';')[0].trim().slice(0, 60),
          snippet: scrubbedSnippet,
        });
      } catch (err) {
        clearTimeout(timer);
        cells.push({
          role: role.name,
          status: 0,
          ms: Date.now() - started,
          bodyLength: 0,
          jsonKeys: [],
          contentType: '',
          error: redactor.scrub(String(err.message || err)).slice(0, 120),
        });
      }
    }

    const classification = classifyMatrixRow(parsed.toString(), cells);
    rows.push({
      url: redactor.scrub(parsed.toString()),
      method: ep.method,
      cells,
      ...classification,
    });
  }

  const flagged = rows.filter((r) => r.verdict === 'bola_suspect' || r.verdict === 'bfla_suspect');
  return {
    ok: true,
    roles: normRoles.map((r) => r.name),
    totalRequests,
    counts: {
      tested: rows.length,
      skipped: skipped.length,
      bolaSuspects: rows.filter((r) => r.verdict === 'bola_suspect').length,
      bflaSuspects: rows.filter((r) => r.verdict === 'bfla_suspect').length,
      isolated: rows.filter((r) => r.verdict === 'isolated').length,
      flagged: flagged.length,
    },
    rows,
    skipped,
  };
}

module.exports = {
  MAX_ENDPOINTS,
  MAX_REQUESTS,
  normalizeRoles,
  classifyMatrixRow,
  runAuthMatrix,
};
