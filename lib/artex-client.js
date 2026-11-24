'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX REST client, handoff builder & finding reconciliation
 * ---------------------------------------------------------------------------
 * The MCP bridge (lib/mcp-bridge.js) handles ARTEX -> Nexus (read-only ledger
 * queries). This module handles the complementary Nexus -> ARTEX direction:
 *
 *   1. Read health, LLM profiles, MCP server registrations, tasks and findings.
 *   2. Create a scoped ARTEX task from a completed Nexus scan and push assets.
 *   3. Reconcile ARTEX findings against Nexus verdicts on the shared key
 *      (origin + pathname + normalized family/title) so a refuted Nexus finding
 *      re-raised by ARTEX is surfaced as an explicit CONFLICT, never merged.
 *   4. Build a deterministic, redacted handoff bundle (JSON or Markdown) that
 *      works both via REST and via copy-paste when ARTEX_TOKEN is unset.
 *
 * Security boundaries:
 *   - Tokens and credentials live in memory only, never written to SQLite or
 *     returned by any status/error payload.
 *   - Every upstream URL is validated (http/https only, no userinfo).
 *   - Every error message is passed through lib/redact.js before returning.
 */

const fs = require('node:fs');
const path = require('node:path');
const redactor = require('./redact');
const proofGate = require('./proof-gate');

const DEFAULT_TIMEOUT_MS = 12_000;
const DEFAULT_LINKS_PATH = path.join(__dirname, '..', 'config', 'artex-links.json');

function validateBaseUrl(raw) {
  const value = String(raw || '').trim();
  if (!value) return { ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' };
  let parsed;
  try { parsed = new URL(value); } catch (_) {
    return { ok: false, error: 'INVALID_ARTEX_URL', detail: 'ARTEX_URL must be a valid http(s) URL' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'INVALID_ARTEX_URL', detail: 'ARTEX_URL scheme must be http or https' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'INVALID_ARTEX_URL', detail: 'credentials are not permitted in ARTEX_URL' };
  }
  return { ok: true, url: parsed.origin + parsed.pathname.replace(/\/+$/, '') };
}

function scrubDetail(text, secrets = []) {
  let out = redactor.scrub(String(text || '')).slice(0, 400);
  for (const s of secrets) {
    if (s && s.length >= 4) out = out.split(s).join('[redacted]');
  }
  return out;
}

function createClient({
  url = process.env.ARTEX_URL || '',
  token = process.env.ARTEX_TOKEN || '',
  username = process.env.ARTEX_USER || '',
  password = process.env.ARTEX_PASSWORD || '',
  timeoutMs = DEFAULT_TIMEOUT_MS,
  fetchImpl = global.fetch,
} = {}) {
  const checked = validateBaseUrl(url);
  let activeToken = String(token || '').trim();
  const secrets = () => [activeToken, password].filter(Boolean);

  function configured() {
    return checked.ok;
  }

  function statusSummary() {
    if (!checked.ok) {
      return { configured: false, hasToken: false, url: null, mode: 'rest-not-configured' };
    }
    const hasAuth = Boolean(activeToken || (username && password));
    return {
      configured: true,
      hasToken: Boolean(activeToken),
      hasLoginHelper: Boolean(username && password),
      url: checked.url,
      mode: hasAuth ? 'rest-ready' : 'rest-no-token',
    };
  }

  async function request(method, pathname, { body = undefined, auth = true } = {}) {
    if (!checked.ok) {
      return { ok: false, status: 0, error: checked.error, detail: checked.detail };
    }
    if (typeof fetchImpl !== 'function') {
      return { ok: false, status: 0, error: 'FETCH_UNAVAILABLE', detail: 'fetch is unavailable in this runtime' };
    }
    const target = `${checked.url}${pathname.startsWith('/') ? pathname : `/${pathname}`}`;
    const headers = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (auth && activeToken) headers.Authorization = `Bearer ${activeToken}`;

    const started = Date.now();
    try {
      const res = await fetchImpl(target, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(Math.max(1000, Math.min(60_000, Number(timeoutMs) || DEFAULT_TIMEOUT_MS))),
      });
      const text = await res.text();
      let data = null;
      try { data = text ? JSON.parse(text) : null; } catch (_) { data = null; }
      const ms = Date.now() - started;
      if (!res.ok) {
        return {
          ok: false,
          status: res.status,
          ms,
          error: `ARTEX_HTTP_${res.status}`,
          detail: scrubDetail((data && (data.error || data.message || data.detail)) || text || `HTTP ${res.status}`, secrets()),
          data,
        };
      }
      return { ok: true, status: res.status, ms, data, text };
    } catch (err) {
      return {
        ok: false,
        status: 0,
        ms: Date.now() - started,
        error: 'ARTEX_UNREACHABLE',
        detail: scrubDetail(err && err.message ? err.message : String(err), secrets()),
      };
    }
  }

  async function ensureAuth() {
    if (activeToken) return { ok: true };
    if (!username || !password) {
      return { ok: false, status: 401, error: 'ARTEX_AUTH_MISSING', detail: 'set ARTEX_TOKEN (or ARTEX_USER/ARTEX_PASSWORD)' };
    }
    const login = await request('POST', '/api/auth/login', {
      auth: false,
      body: { username, password },
    });
    if (!login.ok) return login;
    const jwt = login.data && (login.data.token || login.data.access_token || login.data.jwt);
    if (!jwt) {
      return { ok: false, status: 502, error: 'ARTEX_LOGIN_NO_TOKEN', detail: 'ARTEX login response contained no JWT' };
    }
    activeToken = String(jwt).trim();
    return { ok: true };
  }

  async function authed(method, pathname, opts = {}) {
    const ready = await ensureAuth();
    if (!ready.ok) return ready;
    return request(method, pathname, { ...opts, auth: true });
  }

  return {
    configured,
    statusSummary,
    health: async () => {
      const h = await request('GET', '/api/health', { auth: false });
      const r = await request('GET', '/api/ready', { auth: false });
      return {
        ok: h.ok && r.ok,
        health: h,
        ready: r,
        ms: (h.ms || 0) + (r.ms || 0),
      };
    },
    listLlmProfiles: () => authed('GET', '/api/llm/profiles'),
    listMcpServers: () => authed('GET', '/api/mcp'),
    registerMcpServer: ({ name = 'nexus', url: mcpUrl, bridgeToken }) => authed('POST', '/api/mcp', {
      body: {
        name,
        transport: 'http',
        url: mcpUrl,
        env: { Authorization: `Bearer ${bridgeToken}` },
      },
    }),
    setAgentVisibility: (agentKey, { mcp = [], skill = [] } = {}) => authed('PUT', `/api/agents/${encodeURIComponent(agentKey)}/visibility`, {
      body: { mcp, skill },
    }),
    getAgentVisibility: (agentKey) => authed('GET', `/api/agents/${encodeURIComponent(agentKey)}/visibility`),
    listTasks: () => authed('GET', '/api/tasks'),
    createTask: ({ name, description = '', goal = '', timeoutSeconds = 3600 } = {}) => authed('POST', '/api/tasks', {
      body: {
        name: String(name || 'Nexus handoff').slice(0, 160),
        description: String(description || '').slice(0, 4000),
        goal: String(goal || '').slice(0, 4000),
        timeout_seconds: Math.max(60, Math.min(86400, Number(timeoutSeconds) || 3600)),
      },
    }),
    pushTaskAssets: (taskId, assets = []) => authed('POST', `/api/tasks/${encodeURIComponent(String(taskId))}/assets`, {
      body: { assets },
    }),
    taskCoverage: (taskId) => authed('GET', `/api/tasks/${encodeURIComponent(String(taskId))}/coverage`),
    taskFindings: (taskId) => authed('GET', `/api/exploration/findings?task=${encodeURIComponent(String(taskId))}`),
  };
}

/* ---------------------------------------------------------- link persistence */

function linksPath() {
  return process.env.NEXUS_ARTEX_LINKS
    ? path.resolve(process.env.NEXUS_ARTEX_LINKS)
    : DEFAULT_LINKS_PATH;
}

function readLinks() {
  try {
    const raw = fs.readFileSync(linksPath(), 'utf8');
    const doc = JSON.parse(raw);
    return Array.isArray(doc && doc.links) ? doc.links : [];
  } catch (_) {
    return [];
  }
}

function saveLink(entry) {
  const file = linksPath();
  const existing = readLinks().filter((row) => !(row.scanId === entry.scanId && String(row.taskId) === String(entry.taskId)));
  const record = {
    scanId: String(entry.scanId || ''),
    taskId: String(entry.taskId || ''),
    taskName: String(entry.taskName || '').slice(0, 160),
    target: String(entry.target || '').slice(0, 200),
    focus: String(entry.focus || 'gaps').slice(0, 60),
    assetsPushed: Number(entry.assetsPushed) || 0,
    assetPushError: entry.assetPushError ? String(entry.assetPushError).slice(0, 200) : null,
    createdAt: entry.createdAt || new Date().toISOString(),
  };
  existing.unshift(record);
  const trimmed = existing.slice(0, 100);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify({ links: trimmed }, null, 2), 'utf8');
  fs.renameSync(tmp, file);
  return record;
}

/* ----------------------------------------------------- finding reconciliation */

function normalizeEndpointKey(rawUrl) {
  const value = String(rawUrl || '').trim();
  if (!value) return '';
  try {
    const u = new URL(value);
    const pathname = u.pathname.replace(/\/+$/, '') || '/';
    return `${u.origin.toLowerCase()}${pathname}`;
  } catch (_) {
    return value.split('?')[0].split('#')[0].replace(/\/+$/, '').toLowerCase();
  }
}

const CLASS_ALIASES = [
  ['sqli', /\bsql[\s_-]*injection\b|\bsqli\b/i],
  ['nosqli', /\bnosql[\s_-]*injection\b|\bnosqli\b/i],
  ['xss', /\bcross[\s_-]*site[\s_-]*scripting\b|\bxss\b/i],
  ['ssrf', /\bserver[\s_-]*side[\s_-]*request[\s_-]*forgery\b|\bssrf\b/i],
  ['ssti', /\btemplate[\s_-]*injection\b|\bssti\b/i],
  ['lfi', /\bpath[\s_-]*traversal\b|\blocal[\s_-]*file[\s_-]*inclusion\b|\blfi\b|\bdirectory[\s_-]*traversal\b/i],
  ['xxe', /\bxml[\s_-]*external[\s_-]*entity\b|\bxxe\b/i],
  ['cmdi', /\bcommand[\s_-]*injection\b|\bcmdi\b|\brce\b/i],
  ['crlf', /\bcrlf\b|\bheader[\s_-]*injection\b/i],
  ['jwt', /\bjwt\b|\bjson[\s_-]*web[\s_-]*token\b/i],
  ['graphql', /\bgraphql\b/i],
  ['proto', /\bprototype[\s_-]*pollution\b|\bproto\b/i],
  ['cors', /\bcors\b/i],
  ['idor', /\bidor\b|\bbola\b|\bbroken[\s_-]*object[\s_-]*level\b|\binsecure[\s_-]*direct[\s_-]*object\b/i],
  ['csrf', /\bcsrf\b|\bcross[\s_-]*site[\s_-]*request[\s_-]*forgery\b/i],
  ['oauth', /\boauth\b/i],
  ['smuggling', /\bsmuggling\b|\bdesync\b/i],
  ['race', /\brace[\s_-]*condition\b|\btoctou\b/i],
  ['redirect', /\bopen[\s_-]*redirect\b|\bredirect\b/i],
  ['deser', /\bdeserializ|\bdeser\b/i],
  ['jndi', /\bjndi\b|\blog4shell\b/i],
  ['cache', /\bcache[\s_-]*(?:poison|deception)\b/i],
  ['clickjacking', /\bclickjacking\b/i],
  ['header', /\bsecurity[\s_-]*header|\bmissing[\s_-]*header|\bhost[\s_-]*header/i],
];

function normalizeClassKey(item) {
  const src = [
    item && item.template_id,
    item && item.detector,
    item && item.category,
    item && item.type,
    item && item.title,
    item && item.name,
  ].filter(Boolean).join(' ').toLowerCase();
  for (const [canon, re] of CLASS_ALIASES) {
    if (re.test(src)) return canon;
  }
  return src.replace(/^(script|family):/, '').replace(/[^a-z0-9]+/g, '-').slice(0, 48) || 'unknown';
}

function findingIdentityKey(item) {
  const endpoint = normalizeEndpointKey(item && (item.endpoint || item.url || item.target || item.asset));
  const cls = normalizeClassKey(item);
  return `${endpoint}|${cls}`;
}

/**
 * Reconcile ARTEX findings against Nexus findings using shared identity key
 * (origin + pathname + normalized vulnerability class).
 *
 * Nexus remains the reportability authority: if ARTEX reports an open finding
 * that matches a Nexus `refuted` or `closed:*` record, mark `conflict: true`.
 */
function reconcileFindings(nexusFindings = [], artexFindings = []) {
  const nexusByKey = new Map();
  for (const nf of Array.isArray(nexusFindings) ? nexusFindings : []) {
    const key = findingIdentityKey(nf);
    if (!nexusByKey.has(key)) nexusByKey.set(key, []);
    nexusByKey.get(key).push(nf);
  }

  const rows = [];
  let conflicts = 0;
  let matched = 0;
  let artexOnly = 0;

  for (const af of Array.isArray(artexFindings) ? artexFindings : []) {
    const key = findingIdentityKey(af);
    const hits = nexusByKey.get(key) || [];
    const artexStatus = String(af.status || af.report_state || 'open').toLowerCase();
    const artexClosed = /false|refut|closed|reject|invalid|duplicate/.test(artexStatus);

    if (!hits.length) {
      artexOnly += 1;
      rows.push({
        key,
        artex: {
          id: af.id ?? null,
          title: af.title || af.name || 'Untitled ARTEX finding',
          severity: af.severity || null,
          endpoint: af.endpoint || af.url || null,
          status: artexStatus,
        },
        nexus: null,
        relation: 'artex-only',
        conflict: false,
        note: 'Not in Nexus ledger yet; verify against Nexus proof contract before reporting.',
      });
      continue;
    }

    matched += 1;
    /* Every Nexus row sharing this identity key counts, not just the first.
       hits[0] alone made the verdict order-dependent: the same data reported
       `conflicts: 0` when a confirmed row preceded a refuted one on the same
       endpoint+class, and `conflicts: 1` when the order was reversed. Two rows
       on one key is the normal cross-scan case, so a refuted row could sit
       invisible behind a confirmed one and ARTEX would re-file it as aligned. */
    const primary = hits.find((row) => {
      const a = String(row.technical_assessment || 'unreviewed');
      return a === 'refuted' || String(row.triage || '').startsWith('closed:');
    }) || hits[0];
    const assessment = String(primary.technical_assessment || 'unreviewed');
    const triage = String(primary.triage || '');
    const nexusRejected = assessment === 'refuted' || triage.startsWith('closed:');
    /* Any OTHER row on the same key that Nexus refused, so the note can name it
       even when the primary row is the reportable one. */
    const alsoRejected = hits.filter((row) => row !== primary
      && (String(row.technical_assessment || '') === 'refuted' || String(row.triage || '').startsWith('closed:')));
    const conflict = !artexClosed && (nexusRejected || alsoRejected.length > 0);
    if (conflict) conflicts += 1;

    rows.push({
      key,
      artex: {
        id: af.id ?? null,
        title: af.title || af.name || 'Untitled ARTEX finding',
        severity: af.severity || null,
        endpoint: af.endpoint || af.url || null,
        status: artexStatus,
      },
      nexus: {
        id: primary.id,
        title: primary.title,
        severity: primary.severity,
        endpoint: primary.endpoint,
        assessment,
        disposition: primary.reporting_disposition || 'not_assessed',
        triage: primary.triage || null,
        reportable: proofGate.isReportable(primary),
      },
      relation: conflict ? 'conflict' : 'aligned',
      conflict,
      note: conflict
        ? `CONFLICT: ARTEX status is "${artexStatus}" but Nexus refused this endpoint+class on ${[primary, ...alsoRejected].map((row) => `#${row.id} (${String(row.technical_assessment || 'unreviewed')}${row.triage ? `/${row.triage}` : ''})`).join(' and ')}. Call nexus_reconstruct(${(alsoRejected[0] || primary).id}) before reporting.`
        : `Matched Nexus #${primary.id} (${assessment}/${primary.reporting_disposition || 'not_assessed'}).`,
      /* The whole set, so a reviewer can see every Nexus row this key covers
         rather than only the one that decided the verdict. */
      nexusIds: hits.map((row) => row.id),
    });
  }

  return {
    counts: {
      artexTotal: rows.length,
      nexusTotal: Array.isArray(nexusFindings) ? nexusFindings.length : 0,
      matched,
      artexOnly,
      conflicts,
    },
    rows,
  };
}

/* ------------------------------------------------------------ handoff bundle */

const FOCUS_GOALS = {
  gaps: 'Focus on untested and WAF-filtered detector classes from nexus_scan_coverage and endpoints from nexus_scan_surface. Do not re-run no-signal classes without new inputs.',
  'business-logic': 'Use nexus_scan_surface to target multi-step business logic, BOLA/IDOR, auth/session boundaries, race conditions, and chained low-to-high escalations that deterministic scanners miss.',
  'auth-bola': 'Focus on authorization boundaries, cross-account IDOR/BOLA, JWT/OAuth edge cases, and privilege escalation across the discovered endpoints.',
  'verify-candidates': 'Inspect withheld candidates via nexus_scan_candidates, nexus_reconstruct, and nexus_finding_repro. Capture live proxy baseline/test/control evidence to confirm or refute each candidate.',
};

function buildHandoffBundle({
  scan = {},
  target = {},
  coverage = null,
  surface = null,
  candidates = null,
  scope = null,
  focus = 'gaps',
} = {}) {
  const focusKey = FOCUS_GOALS[focus] ? focus : 'gaps';
  const targetDomain = (target && target.apex_domain) || (scan && scan.target) || 'unknown';
  const scanId = (scan && scan.id) || '';
  const gaps = (coverage && coverage.gaps) || {};
  const untested = Array.isArray(gaps.untested) ? gaps.untested.slice(0, 25).map((g) => g.id || g) : [];
  const filtered = Array.isArray(gaps.filtered) ? gaps.filtered.slice(0, 20).map((g) => g.id || g) : [];
  const throttled = Array.isArray(gaps.throttled) ? gaps.throttled.slice(0, 20).map((g) => g.id || g) : [];
  const endpoints = Array.isArray(surface && surface.endpoints) ? surface.endpoints.slice(0, 60).map((u) => redactor.scrub(u)) : [];
  const points = Array.isArray(surface && surface.points)
    ? surface.points.slice(0, 40).map((p) => ({
      url: redactor.scrub(p.url || ''),
      method: p.method || 'GET',
      in: p.in || 'query',
      param: p.param || '',
    }))
    : [];
  const withheld = Array.isArray(candidates && candidates.withheld)
    ? candidates.withheld.slice(0, 20).map((row) => ({
      id: row.id,
      severity: row.severity,
      title: row.title,
      endpoint: redactor.scrub(row.endpoint || ''),
      state: row.state,
      conflict: Boolean(row.conflict),
    }))
    : [];

  const prompt = [
    `You are investigating authorized target ${targetDomain} using Nexus scan ${scanId}.`,
    `1. First call nexus_target_profile({"scanId":"${scanId}"}) and obey all scope boundaries strictly.`,
    `2. Call nexus_scan_coverage({"scanId":"${scanId}"}) and nexus_scan_surface({"scanId":"${scanId}"}).`,
    `3. ${FOCUS_GOALS[focusKey]}`,
    `4. Before reporting any finding on an endpoint Nexus already saw, call nexus_scan_candidates({"scanId":"${scanId}"}) and nexus_reconstruct({"findingId":<id>}). Never quote a refuted Nexus finding as confirmed unless you capture fresh contradictory baseline/test/control traffic.`,
  ].join('\n');

  return {
    schema: 'nexus-artex-handoff/v1',
    generated_at: new Date().toISOString(),
    scan: {
      id: scanId,
      target: targetDomain,
      status: scan.status || null,
      headline: (coverage && coverage.headline) || null,
    },
    focus: focusKey,
    goal: prompt,
    scope: scope || null,
    gaps: { untested, filtered, throttled },
    surface: {
      liveHosts: Array.isArray(surface && surface.liveHosts) ? surface.liveHosts.slice(0, 40) : [],
      endpoints,
      points,
    },
    candidates: {
      counts: (candidates && candidates.counts) || { total: 0, reportable: 0, withheld: 0 },
      withheld,
    },
    note: 'Redacted handoff summary. No tokens, cookies or raw HTTP response bodies are included.',
  };
}

function handoffBundleToMarkdown(bundle) {
  const lines = [
    `# Nexus -> ARTEX Handoff: ${bundle.scan.target} (${bundle.scan.id})`,
    '',
    `- **Generated:** ${bundle.generated_at}`,
    `- **Focus:** ${bundle.focus}`,
    `- **Headline:** ${bundle.scan.headline || 'n/a'}`,
    `- **Findings:** ${bundle.candidates.counts.reportable} reportable · ${bundle.candidates.counts.withheld} withheld`,
    '',
    '## Opus 5.5 Task Goal',
    '',
    '```text',
    bundle.goal,
    '```',
    '',
    '## Coverage Gaps',
    `- **Untested (${bundle.gaps.untested.length}):** ${bundle.gaps.untested.join(', ') || 'none'}`,
    `- **WAF-Filtered (${bundle.gaps.filtered.length}):** ${bundle.gaps.filtered.join(', ') || 'none'}`,
    `- **Throttled (${bundle.gaps.throttled.length}):** ${bundle.gaps.throttled.join(', ') || 'none'}`,
    '',
    `## Top Discovered Endpoints (${bundle.surface.endpoints.length})`,
    ...(bundle.surface.endpoints.length
      ? bundle.surface.endpoints.slice(0, 30).map((u) => `- \`${u}\``)
      : ['- *(none recorded)*']),
    '',
    `## Injectable Surface Points (${bundle.surface.points.length})`,
    ...(bundle.surface.points.length
      ? bundle.surface.points.slice(0, 25).map((p) => `- \`${p.method} ${p.url}\` · \`${p.in}:${p.param}\``)
      : ['- *(none mined)*']),
    '',
  ];
  return lines.join('\n');
}

module.exports = {
  validateBaseUrl,
  createClient,
  readLinks,
  saveLink,
  normalizeEndpointKey,
  normalizeClassKey,
  findingIdentityKey,
  reconcileFindings,
  buildHandoffBundle,
  handoffBundleToMarkdown,
  FOCUS_GOALS,
};
