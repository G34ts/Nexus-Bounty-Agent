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

function scrubDetail(text, secrets = [], maxLen = 400) {
  let out = redactor.scrub(String(text || '')).slice(0, maxLen);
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
    const first = await request(method, pathname, { ...opts, auth: true });
    /* Short-lived JWTs expire during long sessions. When the opt-in login helper
       is configured, re-authenticate once on 401 and retry the request. */
    if (first.status === 401 && username && password) {
      activeToken = '';
      const refreshed = await ensureAuth();
      if (!refreshed.ok) return refreshed;
      return request(method, pathname, { ...opts, auth: true });
    }
    return first;
  }

  function isUnsupportedStatus(status) {
    return status === 404 || status === 405 || status === 501;
  }

  const chatPathOverride = String(process.env.ARTEX_CHAT_PATH || '').trim();
  const ssePathOverride = String(process.env.ARTEX_SSE_PATH || '').trim();

  function chatEndpointsFor(taskId) {
    const encoded = encodeURIComponent(String(taskId));
    const list = [];
    if (chatPathOverride) {
      list.push(chatPathOverride.replace(/\{id\}|:id/g, encoded));
    }
    /* Live ARTEX v0.7.0 native main-agent task chat comes first */
    list.push(`/api/tasks/${encoded}/chat`);
    list.push('/api/chat');
    list.push(`/api/tasks/${encoded}/messages`);
    return [...new Set(list)];
  }

  function sseEndpointsFor(taskId) {
    const encoded = encodeURIComponent(String(taskId));
    const list = [];
    if (ssePathOverride) {
      list.push(ssePathOverride.replace(/\{id\}|:id/g, encoded));
    }
    /* Live ARTEX v0.7.0 exploration SSE stream comes first */
    list.push(`/api/exploration/activity/stream?task=${encoded}`);
    list.push(`/api/events?task=${encoded}`);
    list.push(`/api/tasks/${encoded}/events`);
    list.push(`/api/tasks/${encoded}/stream`);
    list.push(`/api/activity/stream?task=${encoded}`);
    return [...new Set(list)];
  }

  async function fetchSseOnce(pathname, signal) {
    const target = `${checked.url}${pathname.startsWith('/') ? pathname : `/${pathname}`}`;
    const headers = {
      Accept: 'text/event-stream',
      'Cache-Control': 'no-cache',
    };
    if (activeToken) headers.Authorization = `Bearer ${activeToken}`;

    const connectController = new AbortController();
    const onParentAbort = () => connectController.abort();
    if (signal) {
      if (signal.aborted) connectController.abort();
      else signal.addEventListener('abort', onParentAbort, { once: true });
    }
    const connectTimer = setTimeout(
      () => connectController.abort(),
      Math.max(1500, Math.min(30_000, Number(timeoutMs) || DEFAULT_TIMEOUT_MS)),
    );

    try {
      const res = await fetchImpl(target, {
        method: 'GET',
        headers,
        signal: connectController.signal,
      });
      clearTimeout(connectTimer);
      return { ok: true, res, cleanup: () => { if (signal) signal.removeEventListener('abort', onParentAbort); } };
    } catch (err) {
      clearTimeout(connectTimer);
      if (signal) signal.removeEventListener('abort', onParentAbort);
      return {
        ok: false,
        status: 0,
        error: 'ARTEX_UNREACHABLE',
        detail: scrubDetail(err && err.message ? err.message : String(err), secrets()),
      };
    }
  }

  return {
    configured,
    statusSummary,
    scrub: (text, maxLen = 16000) => scrubDetail(text, secrets(), maxLen),
    openTaskUrl: (taskId) => {
      if (!checked.ok || !taskId) return null;
      return `${checked.url}/tasks/${encodeURIComponent(String(taskId))}`;
    },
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
    listAgents: () => authed('GET', '/api/agents'),
    getSettings: () => authed('GET', '/api/settings'),
    updateSettings: (patch = {}) => authed('PUT', '/api/settings', { body: patch }),
    setGlobalProxy: (proxyUrl = '') => authed('PUT', '/api/settings', {
      body: { global_proxy: String(proxyUrl || '').trim() },
    }),
    listMcpServers: () => authed('GET', '/api/mcp'),
    registerMcpServer: ({ name = 'nexus', url: mcpUrl, bridgeToken, enabled = true }) => authed('POST', '/api/mcp', {
      body: {
        name,
        transport: 'http',
        url: mcpUrl,
        enabled: enabled !== false,
        env: { Authorization: `Bearer ${bridgeToken}` },
      },
    }),
    refreshMcpServer: (id) => authed('POST', `/api/mcp/${encodeURIComponent(String(id))}/refresh`),
    setAgentVisibility: (agentKey, { mcp = [], skill = [] } = {}) => authed('PUT', `/api/agents/${encodeURIComponent(agentKey)}/visibility`, {
      body: { mcp, skill },
    }),
    getAgentVisibility: (agentKey) => authed('GET', `/api/agents/${encodeURIComponent(agentKey)}/visibility`),
    listTasks: () => authed('GET', '/api/tasks'),
    taskDetail: (taskId) => authed('GET', `/api/tasks/${encodeURIComponent(String(taskId))}`),
    createTask: ({
      name,
      description = '',
      goal = '',
      timeoutSeconds,
      sourceTaskIds = [],
      seedFirstIntent = false,
      targetGate = false,
      llmProfileIds = null,
      llmRotate = null,
    } = {}) => {
      const defaultTimeout = Number(process.env.ARTEX_TASK_TIMEOUT_SECONDS) || 14400;
      const body = {
        name: String(name || 'Nexus handoff').slice(0, 160),
        description: String(description || '').slice(0, 4000),
        goal: String(goal || '').slice(0, 4000),
        timeout_seconds: Math.max(60, Math.min(86400, Number(timeoutSeconds) || defaultTimeout)),
      };
      if (seedFirstIntent) body.seed_first_intent = true;
      if (targetGate) body.target_gate = true;
      if (Array.isArray(sourceTaskIds) && sourceTaskIds.length) {
        body.source_task_ids = sourceTaskIds.map((x) => String(x)).filter(Boolean).slice(0, 5);
      }
      const envIds = String(process.env.ARTEX_LLM_PROFILE_IDS || '')
        .split(',')
        .map((s) => Number(s.trim()))
        .filter((n) => Number.isInteger(n) && n > 0);
      const rawIds = Array.isArray(llmProfileIds)
        ? llmProfileIds.map((n) => Number(n)).filter((n) => Number.isInteger(n) && n > 0)
        : envIds;
      const uniqueIds = [...new Set(rawIds)].slice(0, 8);
      if (uniqueIds.length) {
        body.llm_profile_ids = uniqueIds;
        const envRotate = /^(1|true|yes|on)$/i.test(String(process.env.ARTEX_LLM_ROTATE || '').trim());
        const effectiveRotate = llmRotate !== null && llmRotate !== undefined ? Boolean(llmRotate) : envRotate;
        if (effectiveRotate && uniqueIds.length >= 2) body.llm_rotate = true;
      }
      return authed('POST', '/api/tasks', { body });
    },
    getTaskLlm: (taskId) => authed('GET', `/api/tasks/${encodeURIComponent(String(taskId))}/llm`),
    setTaskLlm: (taskId, { llmProfileIds = [], llmRotate = false } = {}) => {
      const ids = [...new Set((Array.isArray(llmProfileIds) ? llmProfileIds : [])
        .map((n) => Number(n))
        .filter((n) => Number.isInteger(n) && n > 0))].slice(0, 8);
      return authed('PUT', `/api/tasks/${encodeURIComponent(String(taskId))}/llm`, {
        body: {
          llm_profile_ids: ids,
          llm_rotate: Boolean(llmRotate) && ids.length >= 2,
        },
      });
    },
    ensureTaskRotation: async (taskId, { llmProfileIds = null, llmRotate = null, parentTaskId = '' } = {}) => {
      let ids = Array.isArray(llmProfileIds)
        ? llmProfileIds.map((n) => Number(n)).filter((n) => Number.isInteger(n) && n > 0)
        : [];
      let rotate = typeof llmRotate === 'boolean' ? llmRotate : null;

      /* 1. Inherit parent task's LLM chain when continuing a task */
      if (!ids.length && parentTaskId) {
        try {
          const parentLlm = await authed('GET', `/api/tasks/${encodeURIComponent(String(parentTaskId))}/llm`);
          const pData = parentLlm.ok && parentLlm.data ? parentLlm.data : null;
          const pIds = pData && Array.isArray(pData.llm_profile_ids || pData.profile_ids)
            ? (pData.llm_profile_ids || pData.profile_ids).map(Number).filter((n) => Number.isInteger(n) && n > 0)
            : [];
          if (pIds.length) {
            ids = pIds;
            if (rotate === null && typeof pData.llm_rotate === 'boolean') rotate = pData.llm_rotate;
          }
        } catch (_) {}
      }

      /* 2. Fall back to ARTEX_LLM_PROFILE_IDS / ARTEX_LLM_ROTATE env defaults */
      if (!ids.length) {
        ids = String(process.env.ARTEX_LLM_PROFILE_IDS || '')
          .split(',')
          .map((s) => Number(s.trim()))
          .filter((n) => Number.isInteger(n) && n > 0);
        if (rotate === null) {
          rotate = /^(1|true|yes|on)$/i.test(String(process.env.ARTEX_LLM_ROTATE || '').trim());
        }
      }

      const uniqueIds = [...new Set(ids)].slice(0, 8);
      if (!uniqueIds.length) return { ok: true, skipped: true, llmProfileIds: [], llmRotate: false };
      const finalRotate = Boolean(rotate) && uniqueIds.length >= 2;
      const res = await authed('PUT', `/api/tasks/${encodeURIComponent(String(taskId))}/llm`, {
        body: { llm_profile_ids: uniqueIds, llm_rotate: finalRotate },
      });
      return { ...res, llmProfileIds: uniqueIds, llmRotate: finalRotate };
    },
    controlTask: (taskId, action = 'resume') => authed(
      'POST',
      `/api/tasks/${encodeURIComponent(String(taskId))}/control`,
      { body: { action: action === 'pause' ? 'pause' : 'resume' } },
    ),
    rerunBlockedIntents: (taskId) => authed(
      'POST',
      `/api/tasks/${encodeURIComponent(String(taskId))}/intents/rerun-blocked`,
    ),
    rerunIntent: (taskId, intentId) => authed(
      'POST',
      `/api/tasks/${encodeURIComponent(String(taskId))}/intents/${encodeURIComponent(String(intentId))}/rerun`,
    ),
    taskGraph: (taskId) => authed(
      'GET',
      `/api/exploration/graph?task=${encodeURIComponent(String(taskId))}`,
    ),
    taskBroadcast: (taskId, { page = 1, size = 30, kind = '', state = '', q = '', order = 'desc' } = {}) => {
      const params = new URLSearchParams({
        task: String(taskId),
        page: String(Math.max(1, Number(page) || 1)),
        size: String(Math.max(1, Math.min(100, Number(size) || 30))),
      });
      if (kind) params.set('kind', String(kind));
      if (state) params.set('state', String(state));
      if (q) params.set('q', String(q).slice(0, 200));
      if (order === 'asc') params.set('order', 'asc');
      return authed('GET', `/api/exploration/nodes?${params.toString()}`);
    },
    pushTaskAssets: (taskId, assets = []) => authed('POST', `/api/tasks/${encodeURIComponent(String(taskId))}/assets`, {
      body: { assets },
    }),
    listTaskScope: (taskId) => authed('GET', `/api/tasks/${encodeURIComponent(String(taskId))}/scope`),
    addTaskScope: (taskId, { kind = 'subdomain', value = '', reason = '' } = {}) => authed(
      'POST',
      `/api/tasks/${encodeURIComponent(String(taskId))}/scope`,
      {
        body: {
          kind: String(kind || 'subdomain').slice(0, 32),
          value: String(value || '').trim().slice(0, 260),
          reason: String(reason || '').trim().slice(0, 300),
        },
      },
    ),
    listTaskConstraints: (taskId) => authed('GET', `/api/tasks/${encodeURIComponent(String(taskId))}/constraints`),
    addTaskConstraint: (taskId, { kind = 'deny', text = '' } = {}) => authed(
      'POST',
      `/api/tasks/${encodeURIComponent(String(taskId))}/constraints`,
      {
        body: {
          kind: String(kind || 'deny').toLowerCase() === 'allow' ? 'allow' : 'deny',
          text: String(text || '').trim().slice(0, 1000),
        },
      },
    ),
    addTaskCredential: (taskId, { domain = '', username = '', password = '', source = 'nexus-roles', note = '' } = {}) => authed(
      'POST',
      `/api/tasks/${encodeURIComponent(String(taskId))}/credentials`,
      {
        body: {
          domain: String(domain || '').trim().slice(0, 200),
          username: String(username || '').trim().slice(0, 200),
          password: String(password || '').slice(0, 4000),
          source: String(source || 'nexus-roles').trim().slice(0, 60),
          note: String(note || '').trim().slice(0, 500),
        },
      },
    ),
    taskCoverage: (taskId) => authed('GET', `/api/tasks/${encodeURIComponent(String(taskId))}/coverage`),
    taskOutcome: (taskId) => authed('GET', `/api/tasks/${encodeURIComponent(String(taskId))}/outcome`),
    taskFindings: (taskId) => authed('GET', `/api/exploration/findings?task=${encodeURIComponent(String(taskId))}`),
    findingDetail: (findingId) => authed('GET', `/api/exploration/findings/${encodeURIComponent(String(findingId))}`),
    findingTraffic: async (findingId) => {
      const res = await authed('GET', `/api/exploration/findings/${encodeURIComponent(String(findingId))}/traffic`);
      if (!res.ok) return { ...res, bindings: [] };
      const bindings = Array.isArray(res.data && res.data.bindings)
        ? res.data.bindings
        : (Array.isArray(res.data) ? res.data : []);
      return { ...res, bindings };
    },
    retestFinding: (findingId) => authed(
      'POST',
      `/api/exploration/findings/${encodeURIComponent(String(findingId))}/retests`,
      { body: {} },
    ),
    taskIntents: (taskId) => authed('GET', `/api/exploration/intents?task=${encodeURIComponent(String(taskId))}`),
    taskNodes: (taskId, { kind = 'fact' } = {}) => authed(
      'GET',
      `/api/exploration/nodes?task=${encodeURIComponent(String(taskId))}${kind ? `&kind=${encodeURIComponent(String(kind))}` : ''}`,
    ),
    taskModelUsage: (taskId) => authed('GET', `/api/llm/records/by-model?task=${encodeURIComponent(String(taskId))}`),
    createConversation: ({ agentKey = 'auto', title = 'Nexus Program Intake', llmProfileId = null, targetGate = false } = {}) => {
      const body = {
        agent_key: String(agentKey || 'auto').slice(0, 120),
        title: String(title || 'Nexus Program Intake').slice(0, 180),
        target_gate: Boolean(targetGate),
      };
      if (llmProfileId !== null && llmProfileId !== undefined && Number.isFinite(Number(llmProfileId)) && Number(llmProfileId) > 0) {
        body.llm_profile_id = Number(llmProfileId);
      }
      return authed('POST', '/api/conversations', { body });
    },
    sendConversationMessage: (conversationId, message) => authed(
      'POST',
      `/api/conversations/${encodeURIComponent(String(conversationId))}/messages`,
      { body: { message: String(message || '').slice(0, 48_000) } },
    ),
    conversationMessages: (conversationId, { since = null, limit = 100 } = {}) => {
      const params = new URLSearchParams();
      if (since !== null && since !== undefined) params.set('since', String(since));
      else params.set('limit', String(Math.max(1, Math.min(200, Number(limit) || 100))));
      return authed('GET', `/api/conversations/${encodeURIComponent(String(conversationId))}/messages?${params.toString()}`);
    },
    conversationMessageDetail: (conversationId, seq) => authed(
      'GET',
      `/api/conversations/${encodeURIComponent(String(conversationId))}/messages/${encodeURIComponent(String(seq))}`,
    ),
    deleteConversation: (conversationId) => authed(
      'DELETE',
      `/api/conversations/${encodeURIComponent(String(conversationId))}`,
    ),
    taskTokens: (taskId) => authed('GET', `/api/exploration/tokens?task=${encodeURIComponent(String(taskId))}`),
    taskMainSessions: (taskId) => authed('GET', `/api/exploration/main-sessions?task=${encodeURIComponent(String(taskId))}`),
    taskReport: async (taskId) => {
      const res = await authed('GET', `/api/report?task=${encodeURIComponent(String(taskId))}`);
      if (!res.ok) return { ...res, markdown: '' };
      const raw = typeof res.text === 'string' && res.text.trim()
        ? res.text
        : (res.data && typeof res.data.report === 'string' ? res.data.report : '');
      return { ...res, markdown: scrubDetail(raw, secrets(), 120_000) };
    },
    taskMessages: async (taskId) => {
      const encoded = encodeURIComponent(String(taskId));
      const candidates = [...chatEndpointsFor(taskId), `/api/conversations?task=${encoded}`];
      let last = null;
      for (const route of candidates) {
        const pathname = route === '/api/chat' ? `/api/chat?task=${encoded}` : route;
        const res = await authed('GET', pathname);
        if (res.ok) {
          return { ...res, route: pathname, unsupported: false, messages: normalizeChatMessages(res.data) };
        }
        last = { ...res, route: pathname };
        if (!isUnsupportedStatus(res.status)) return { ...last, unsupported: false, messages: [] };
      }
      return { ...(last || { ok: false, status: 404, error: 'ARTEX_CHAT_UNSUPPORTED', detail: 'chat route unavailable' }), unsupported: true, messages: [] };
    },
    sendTaskMessage: async (taskId, content, { agent = '' } = {}) => {
      const text = String(content || '').trim().slice(0, 8000);
      const candidates = chatEndpointsFor(taskId);
      let last = null;
      for (const route of candidates) {
        const body = route === '/api/chat'
          ? { task_id: String(taskId), task: String(taskId), content: text, message: text, ...(agent ? { agent: String(agent) } : {}) }
          : { content: text, message: text, ...(agent ? { agent: String(agent) } : {}) };
        const res = await authed('POST', route, { body });
        if (res.ok) {
          return { ...res, route, unsupported: false, messages: normalizeChatMessages(res.data) };
        }
        last = { ...res, route };
        if (!isUnsupportedStatus(res.status)) return { ...last, unsupported: false, messages: [] };
      }
      return { ...(last || { ok: false, status: 404, error: 'ARTEX_CHAT_UNSUPPORTED', detail: 'chat route unavailable' }), unsupported: true, messages: [] };
    },
    sendIntentMessage: async (taskId, intentId, content) => {
      const tid = encodeURIComponent(String(taskId));
      const iid = encodeURIComponent(String(intentId).replace(/^intent:/i, ''));
      const text = String(content || '').trim().slice(0, 8000);
      return authed('POST', `/api/tasks/${tid}/intents/${iid}/messages`, {
        body: { content: text, message: text },
      });
    },
    dropTaskHint: async (taskId, { text = '', session = '', asConstraint = false } = {}) => {
      const clean = String(text || '').trim().slice(0, 1500);
      if (!clean) return { ok: false, status: 400, error: 'EMPTY_HINT', detail: 'Hint text is required' };
      const tid = encodeURIComponent(String(taskId));
      const formatted = `[OPERATOR HINT] ${clean}`;
      const intentMatch = /^intent:(\d+)$/i.exec(String(session || '').trim());
      if (intentMatch) {
        const direct = await authed('POST', `/api/tasks/${tid}/intents/${encodeURIComponent(intentMatch[1])}/messages`, {
          body: { content: formatted, message: formatted },
        });
        if (direct.ok) return { ...direct, deliveredVia: `intent:${intentMatch[1]}` };
        if (!isUnsupportedStatus(direct.status)) return { ...direct, deliveredVia: `intent:${intentMatch[1]}` };
      }
      if (asConstraint) {
        const cr = await authed('POST', `/api/tasks/${tid}/constraints`, {
          body: { kind: 'allow', text: formatted.slice(0, 1000) },
        });
        if (cr.ok) return { ...cr, deliveredVia: 'constraint' };
      }
      const candidates = chatEndpointsFor(taskId);
      let last = null;
      for (const route of candidates) {
        const body = route === '/api/chat'
          ? { task_id: String(taskId), task: String(taskId), content: formatted, message: formatted }
          : { content: formatted, message: formatted };
        const res = await authed('POST', route, { body });
        if (res.ok) return { ...res, route, deliveredVia: 'board-chat' };
        last = { ...res, route };
        if (!isUnsupportedStatus(res.status)) return { ...last, deliveredVia: 'board-chat' };
      }
      /* Fallback to task constraint so the hint is never lost even if chat route is disabled */
      const fallback = await authed('POST', `/api/tasks/${tid}/constraints`, {
        body: { kind: 'allow', text: formatted.slice(0, 1000) },
      });
      if (fallback.ok) return { ...fallback, deliveredVia: 'constraint-fallback' };
      return last || fallback;
    },
    taskApprovals: async (taskId) => {
      /* Live ARTEX v0.7.0 exposes GET /api/intercept/pending ({ pending: [...] });
         fall back to /api/approvals?task=... for alternate builds and fixtures. */
      const encoded = encodeURIComponent(String(taskId));
      const routes = [`/api/intercept/pending?task=${encoded}`, `/api/approvals?task=${encoded}`];
      let last = null;
      for (const pathname of routes) {
        const res = await authed('GET', pathname);
        if (res.ok) {
          const raw = Array.isArray(res.data)
            ? res.data
            : (res.data && (res.data.pending || res.data.approvals || res.data.items)) || [];
          const normalized = raw.map(normalizeApproval).filter(Boolean);
          const filtered = normalized.filter((a) => !a.taskId || String(a.taskId) === String(taskId));
          return { ...res, route: pathname, unsupported: false, approvals: filtered };
        }
        last = { ...res, route: pathname };
        if (!isUnsupportedStatus(res.status)) return { ...last, unsupported: false, approvals: [] };
      }
      return { ...(last || { ok: false, status: 404 }), unsupported: true, approvals: [] };
    },
    decideApproval: async (approvalId, decision, { reason = '' } = {}) => {
      const rawAction = String(decision || '').toLowerCase().trim();
      const isAlwaysAllow = rawAction === 'always-allow' || rawAction === 'always_allow' || rawAction === 'always';
      const isApprove = isAlwaysAllow || rawAction === 'approve' || rawAction === 'allow' || rawAction === 'allowed';
      const isDeny = rawAction === 'deny' || rawAction === 'denied';
      if (!isApprove && !isDeny) {
        return { ok: false, status: 400, error: 'INVALID_DECISION', detail: 'decision must be approve, always-allow, or deny' };
      }
      const encoded = encodeURIComponent(String(approvalId));
      const cleanReason = reason ? String(reason).slice(0, 500) : '';

      if (isAlwaysAllow) {
        const aaRes = await authed('POST', `/api/intercept/pending/${encoded}/always-allow`, { body: {} });
        if (aaRes.ok) return { ...aaRes, route: `/api/intercept/pending/${encoded}/always-allow`, unsupported: false };
        if (!isUnsupportedStatus(aaRes.status)) return { ...aaRes, route: `/api/intercept/pending/${encoded}/always-allow`, unsupported: false };
      }

      /* Live ARTEX v0.7.0 POST /api/intercept/pending/{id}/decide strictly requires
         {"decision": "allowed" | "denied"}; legacy / fixture routes accept "approve" | "deny". */
      const artexPayload = {
        decision: isApprove ? 'allowed' : 'denied',
        ...(cleanReason ? { reason: cleanReason } : {}),
      };
      const legacyAction = isApprove ? 'approve' : 'deny';
      const legacyPayload = {
        decision: legacyAction,
        approved: isApprove,
        ...(cleanReason ? { reason: cleanReason } : {}),
      };
      const attempts = [
        { pathname: `/api/intercept/pending/${encoded}/decide`, body: artexPayload },
        { pathname: `/api/intercept/${encoded}/decision`, body: legacyPayload },
        { pathname: `/api/approvals/${encoded}/decision`, body: legacyPayload },
      ];
      let last = null;
      for (const { pathname, body } of attempts) {
        const res = await authed('POST', pathname, { body });
        if (res.ok) return { ...res, route: pathname, unsupported: false };
        last = { ...res, route: pathname };
        if (!isUnsupportedStatus(res.status)) return { ...last, unsupported: false };
      }
      return { ...(last || { ok: false, status: 404 }), unsupported: true };
    },
    batchDecideApprovals: async (approvalIds, decision) => {
      const ids = (Array.isArray(approvalIds) ? approvalIds : [])
        .map((v) => String(v || '').trim())
        .filter(Boolean);
      if (!ids.length) {
        return { ok: false, status: 400, error: 'EMPTY_APPROVAL_IDS', detail: 'ids must be a non-empty array' };
      }
      const rawAction = String(decision || '').toLowerCase().trim();
      const isApprove = rawAction === 'approve' || rawAction === 'allow' || rawAction === 'allowed';
      const isDeny = rawAction === 'deny' || rawAction === 'denied';
      if (!isApprove && !isDeny) {
        return { ok: false, status: 400, error: 'INVALID_DECISION', detail: 'decision must be approve or deny' };
      }
      const artexIds = ids.map((id) => (/^\d+$/.test(id) ? Number(id) : id));
      const res = await authed('POST', '/api/intercept/pending/batch-decide', {
        body: { ids: artexIds, decision: isApprove ? 'allowed' : 'denied' },
      });
      if (res.ok) return { ...res, route: '/api/intercept/pending/batch-decide', unsupported: false };
      if (!isUnsupportedStatus(res.status)) return { ...res, route: '/api/intercept/pending/batch-decide', unsupported: false };
      return { ...res, unsupported: true };
    },
    taskUsage: async (taskId, taskObj = null) => {
      const encoded = encodeURIComponent(String(taskId));
      const routes = [
        `/api/exploration/tokens?task=${encoded}`,
        `/api/tasks/${encoded}/usage`,
        `/api/llm/usage?task=${encoded}`,
        `/api/usage?task=${encoded}`,
      ];
      let last = null;
      for (const pathname of routes) {
        const res = await authed('GET', pathname);
        if (res.ok) {
          const usage = normalizeUsage(
            (res.data && res.data.total && typeof res.data.total === 'object') ? res.data.total : res.data,
          );
          const sessionTokens = (res.data && Array.isArray(res.data.sessions))
            ? res.data.sessions.map((s) => ({
              session: String(s.session || ''),
              inputTokens: Number(s.input_tokens) || 0,
              outputTokens: Number(s.output_tokens) || 0,
              cacheReadTokens: Number(s.cache_read_tokens) || 0,
              cacheWriteTokens: Number(s.cache_write_tokens) || 0,
              totalTokens: (Number(s.input_tokens) || 0) + (Number(s.output_tokens) || 0),
            }))
            : [];
          return { ...res, route: pathname, unsupported: false, usage, sessionTokens };
        }
        last = { ...res, route: pathname };
        if (!isUnsupportedStatus(res.status)) return { ...last, unsupported: false, usage: null, sessionTokens: [] };
      }
      const fallback = normalizeUsage(taskObj);
      if (fallback) {
        return { ok: true, status: 200, route: 'task-detail', unsupported: false, usage: fallback, sessionTokens: [] };
      }
      return { ...(last || { ok: false, status: 404 }), unsupported: true, usage: null, sessionTokens: [] };
    },
    taskActivity: async (taskId, { session = '', limit = 200 } = {}) => {
      const encoded = encodeURIComponent(String(taskId));
      const lim = Math.max(10, Math.min(500, Number(limit) || 200));
      const sessQs = session ? `&session=${encodeURIComponent(String(session))}` : '';
      const routes = [
        `/api/exploration/activity/history?task=${encoded}&limit=${lim}${sessQs}`,
        `/api/exploration/activity?task=${encoded}&limit=${lim}`,
        `/api/tasks/${encoded}/activity`,
        `/api/activity?task=${encoded}`,
        `/api/conversations/${encoded}/activities`,
      ];
      let last = null;
      for (const pathname of routes) {
        const res = await authed('GET', pathname);
        if (res.ok) {
          return { ...res, route: pathname, unsupported: false, activity: normalizeActivity(res.data) };
        }
        last = { ...res, route: pathname };
        if (!isUnsupportedStatus(res.status)) return { ...last, unsupported: false, activity: [] };
      }
      return { ...(last || { ok: false, status: 404 }), unsupported: true, activity: [] };
    },
    taskActivityDetail: async (taskId, seq) => {
      const encodedTask = encodeURIComponent(String(taskId));
      const encodedSeq = encodeURIComponent(String(seq));
      const res = await authed('GET', `/api/exploration/activity/${encodedSeq}?task=${encodedTask}`);
      if (!res.ok) return { ...res, detail: '', untrusted: false };
      const raw = (res.data && typeof res.data.detail === 'string')
        ? res.data.detail
        : (res.data && typeof res.data.content === 'string'
          ? res.data.content
          : (typeof res.text === 'string' ? res.text : ''));
      const scrubbed = scrubDetail(raw, secrets(), 24_000);
      const unwrapped = unwrapUntrustedOutput(scrubbed);
      return {
        ...res,
        detail: unwrapped.text,
        untrusted: unwrapped.untrusted,
      };
    },
    taskSessions: async (taskId) => {
      const [tokensRes, intentsRes, mainRes] = await Promise.all([
        authed('GET', `/api/exploration/tokens?task=${encodeURIComponent(String(taskId))}`),
        authed('GET', `/api/exploration/intents?task=${encodeURIComponent(String(taskId))}`),
        authed('GET', `/api/exploration/main-sessions?task=${encodeURIComponent(String(taskId))}`),
      ]);
      const tokenMap = new Map();
      if (tokensRes.ok && tokensRes.data && Array.isArray(tokensRes.data.sessions)) {
        for (const s of tokensRes.data.sessions) {
          tokenMap.set(String(s.session || ''), {
            inputTokens: Number(s.input_tokens) || 0,
            outputTokens: Number(s.output_tokens) || 0,
            cacheReadTokens: Number(s.cache_read_tokens) || 0,
            cacheWriteTokens: Number(s.cache_write_tokens) || 0,
          });
        }
      }
      const sessions = [];
      const mainList = (mainRes.ok && mainRes.data && Array.isArray(mainRes.data.sessions))
        ? mainRes.data.sessions
        : [{ seq: 0 }];
      for (const ms of mainList) {
        const seqNum = Number(ms.seq) || 0;
        const key = `main:${seqNum}`;
        sessions.push({
          id: key,
          group: 'main',
          label: `Main Agent · Session #${seqNum + 1}`,
          state: 'ready',
          tokens: tokenMap.get(key) || null,
        });
      }
      sessions.push({
        id: 'plan',
        group: 'planner',
        label: 'Planner · situational analysis',
        state: 'ready',
        tokens: tokenMap.get('plan') || null,
      });
      sessions.push({
        id: 'system',
        group: 'system',
        label: 'System events · LLM failover',
        state: 'ready',
        tokens: tokenMap.get('system') || null,
      });

      const rawIntents = intentsRes.ok
        ? (Array.isArray(intentsRes.data) ? intentsRes.data : (intentsRes.data && intentsRes.data.intents) || [])
        : [];
      for (const intent of rawIntents) {
        const id = String(intent.id || '');
        if (!id) continue;
        let summary = '';
        if (typeof intent.payload === 'string') {
          try {
            const p = JSON.parse(intent.payload);
            summary = p.summary || p.title || p.description || '';
          } catch (_) {
            summary = intent.payload;
          }
        } else if (intent.payload && typeof intent.payload === 'object') {
          summary = intent.payload.summary || intent.payload.title || intent.payload.description || '';
        }
        const key = `intent:${id}`;
        sessions.push({
          id: key,
          intentId: id,
          group: 'worker',
          label: `#${id} ${redactor.scrub(String(summary || 'Worker intent')).slice(0, 90)}`,
          state: String(intent.state || intent.status || 'open').toLowerCase(),
          priority: Number(intent.priority) || 0,
          ts: intent.ts || null,
          tokens: tokenMap.get(key) || null,
        });
      }

      /* Include any token-bearing intent session not in the intents array */
      const existingIds = new Set(sessions.map((s) => s.id));
      for (const [k, tok] of tokenMap.entries()) {
        if (!existingIds.has(k) && k.startsWith('intent:')) {
          const id = k.slice(7);
          sessions.push({
            id: k,
            intentId: id,
            group: 'worker',
            label: `#${id} Worker session`,
            state: 'done',
            priority: 0,
            ts: null,
            tokens: tok,
          });
        }
      }

      const total = tokensRes.ok && tokensRes.data && tokensRes.data.total
        ? normalizeUsage(tokensRes.data.total)
        : null;

      return { ok: true, sessions, total };
    },
    openEventStream: async (taskId, { signal } = {}) => {
      if (!checked.ok) {
        return { ok: false, status: 0, error: checked.error, detail: checked.detail, unsupported: false };
      }
      if (typeof fetchImpl !== 'function') {
        return { ok: false, status: 0, error: 'FETCH_UNAVAILABLE', detail: 'fetch is unavailable in this runtime', unsupported: false };
      }
      const ready = await ensureAuth();
      if (!ready.ok) return { ...ready, unsupported: false };

      const candidates = sseEndpointsFor(taskId);
      let last = null;
      for (const pathname of candidates) {
        if (signal && signal.aborted) {
          return { ok: false, status: 0, error: 'ABORTED', detail: 'stream aborted', unsupported: false };
        }
        let attempt = await fetchSseOnce(pathname, signal);
        if (!attempt.ok) return { ...attempt, route: pathname, unsupported: false };

        let { res, cleanup } = attempt;
        if (res.status === 401 && username && password) {
          try { if (res.body && res.body.cancel) await res.body.cancel(); } catch (_) {}
          cleanup();
          activeToken = '';
          const refreshed = await ensureAuth();
          if (!refreshed.ok) return { ...refreshed, route: pathname, unsupported: false };
          attempt = await fetchSseOnce(pathname, signal);
          if (!attempt.ok) return { ...attempt, route: pathname, unsupported: false };
          ({ res, cleanup } = attempt);
        }

        const ctype = String((res.headers && res.headers.get && res.headers.get('content-type')) || '').toLowerCase();
        if (res.ok && ctype.includes('text/event-stream') && res.body) {
          return { ok: true, status: res.status, res, cleanup, route: pathname, unsupported: false };
        }

        const status = res.status;
        let detailText = '';
        try {
          if (res.body && res.body.cancel) await res.body.cancel();
        } catch (_) {}
        cleanup();

        if (res.ok) {
          last = { ok: false, status: 406, route: pathname, error: 'ARTEX_NOT_SSE', detail: `route returned ${ctype || 'non-stream'}` };
          continue;
        }
        last = {
          ok: false,
          status,
          route: pathname,
          error: `ARTEX_HTTP_${status}`,
          detail: scrubDetail(detailText || `HTTP ${status}`, secrets()),
        };
        if (!isUnsupportedStatus(status)) return { ...last, unsupported: false };
      }
      return {
        ...(last || { ok: false, status: 404, error: 'ARTEX_SSE_UNSUPPORTED', detail: 'no SSE route available' }),
        unsupported: true,
      };
    },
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
    timeoutSeconds: Number(entry.timeoutSeconds) > 0 ? Math.round(Number(entry.timeoutSeconds)) : null,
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
    item && item.vulnclass,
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
  'new-deploy': 'Focus EXCLUSIVELY on newly deployed endpoints, JS routes, and newly appeared parameters from the surface delta since the previous scan. Do not spend turns re-testing unchanged legacy endpoints unless chaining directly from a newly deployed route.',
};

function buildHandoffBundle({
  scan = {},
  target = {},
  coverage = null,
  surface = null,
  surfaceDelta = null,
  candidates = null,
  scope = null,
  architecture = null,
  program = null,
  programConstraints = '',
  sprintFocus = '',
  focus = 'gaps',
} = {}) {
  const focusKey = FOCUS_GOALS[focus] ? focus : 'gaps';
  const targetDomain = (target && target.apex_domain) || (scan && scan.target) || 'unknown';
  const scanId = (scan && scan.id) || '';
  const gaps = (coverage && coverage.gaps) || {};
  const untested = Array.isArray(gaps.untested) ? gaps.untested.slice(0, 25).map((g) => g.id || g) : [];
  const filtered = Array.isArray(gaps.filtered) ? gaps.filtered.slice(0, 20).map((g) => g.id || g) : [];
  const throttled = Array.isArray(gaps.throttled) ? gaps.throttled.slice(0, 20).map((g) => g.id || g) : [];
  const useDelta = focusKey === 'new-deploy' && surfaceDelta && typeof surfaceDelta === 'object' && surfaceDelta.hasBaseline;
  const rawEndpoints = useDelta
    ? (Array.isArray(surfaceDelta.addedEndpoints) ? surfaceDelta.addedEndpoints : [])
    : (Array.isArray(surface && surface.endpoints) ? surface.endpoints : []);
  const rawPoints = useDelta
    ? (Array.isArray(surfaceDelta.addedPoints) ? surfaceDelta.addedPoints : [])
    : (Array.isArray(surface && surface.points) ? surface.points : []);
  const endpoints = rawEndpoints.slice(0, 60).map((u) => redactor.scrub(u));
  const points = rawPoints
    .slice(0, 40).map((p) => ({
      url: redactor.scrub(p.url || ''),
      method: p.method || 'GET',
      in: p.in || 'query',
      param: p.param || '',
    }));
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

  const archNotes = [];
  if (architecture && typeof architecture === 'object') {
    if (architecture.techStack) archNotes.push(`Tech stack: ${architecture.techStack}`);
    if (architecture.appArchitecture) archNotes.push(`Architecture: ${architecture.appArchitecture}`);
    if (architecture.externalApiOrigins) archNotes.push(`External out-of-scope API origins: ${architecture.externalApiOrigins}`);
    if (architecture.artexNotApplicable) archNotes.push(`Prior ARTEX not_applicable classes (skip unless new surface appears): ${architecture.artexNotApplicable}`);
    if (architecture.artexCovered) archNotes.push(`Prior ARTEX no_issue_found classes (deprioritize): ${architecture.artexCovered}`);
  }

  const promptLines = [
    `You are investigating authorized target ${targetDomain} using Nexus scan ${scanId}.`,
    `1. First call nexus_target_profile({"scanId":"${scanId}"}) and obey all scope boundaries strictly.`,
    `2. Call nexus_scan_coverage({"scanId":"${scanId}"}) and nexus_scan_surface({"scanId":"${scanId}"}).`,
    `3. ${FOCUS_GOALS[focusKey]}`,
    `4. Before reporting any finding on an endpoint Nexus already saw, call nexus_scan_candidates({"scanId":"${scanId}"}) and nexus_reconstruct({"findingId":<id>}). Never quote a refuted Nexus finding as confirmed unless you capture fresh contradictory baseline/test/control traffic.`,
    `5. Self-confirmation gate (3 passes required before recording/confirming ANY finding): (a) Pass 1: baseline + exploit test + benign control; (b) Pass 2: reproduce deterministically from a fresh clean session; (c) Pass 3: actively falsify — reject unguessable UUIDv4 capability tokens without a leak vector, mere reflections, or program-excluded classes as facts rather than findings.`,
    `6. Focused planning discipline (max_intents=2): emit at most 2 high-conviction, mutually independent intents per planning cycle so workers go deep instead of spraying wide shallow probes; absorb any [OPERATOR HINT] immediately without pausing.`,
  ];
  if (useDelta && surfaceDelta.summary) {
    promptLines.push(`5. New-deploy surface delta: ${surfaceDelta.summary}. Newly deployed endpoints (${endpoints.length}): ${endpoints.slice(0, 15).join(', ') || 'none'}.`);
  }
  if (archNotes.length) {
    promptLines.push(`${promptLines.length}. Known target intelligence (avoid wasting turns re-proving dead ends): ${archNotes.join(' | ')}.`);
  }
  const cleanProgramNote = typeof programConstraints === 'string'
    ? redactor.scrub(programConstraints).trim().slice(0, 1200)
    : '';
  if (cleanProgramNote) {
    promptLines.push(`${promptLines.length}. Program rules & strict exclusions: ${cleanProgramNote}`);
  }
  const cleanSprintFocus = typeof sprintFocus === 'string'
    ? redactor.scrub(sprintFocus).trim().slice(0, 400)
    : '';
  if (cleanSprintFocus) {
    promptLines.push(`${promptLines.length}. STRICT SUBSYSTEM SPRINT PIN: Focus exclusively on "${cleanSprintFocus}". Keep each worker intent under 25 tool calls and abort immediately on 3 consecutive WAF blocks.`);
  }
  const prompt = promptLines.join('\n');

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
    program: program || null,
    architecture: architecture || null,
    gaps: { untested, filtered, throttled },
    surfaceDelta: useDelta ? {
      previousScanId: surfaceDelta.previousScanId || null,
      hasChanges: Boolean(surfaceDelta.hasChanges),
      counts: surfaceDelta.counts || null,
      summary: surfaceDelta.summary || '',
    } : null,
    surface: {
      liveHosts: useDelta
        ? (Array.isArray(surfaceDelta.addedHosts) ? surfaceDelta.addedHosts.slice(0, 40) : [])
        : (Array.isArray(surface && surface.liveHosts) ? surface.liveHosts.slice(0, 40) : []),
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
    ...(bundle.program ? [
      `- **Program:** ${bundle.program.name}${bundle.program.platform ? ` (${bundle.program.platform})` : ''}`,
      ...(bundle.program.outOfScopeHosts && bundle.program.outOfScopeHosts.length
        ? [`- **Strict Out-of-Scope Hosts:** ${bundle.program.outOfScopeHosts.join(', ')}`]
        : []),
      ...(bundle.program.excludedClasses && bundle.program.excludedClasses.length
        ? [`- **Excluded Classes:** ${bundle.program.excludedClasses.join(', ')}`]
        : []),
      ...(bundle.program.rateLimit ? [`- **Rate Ceiling:** <= ${bundle.program.rateLimit} req/s`] : []),
    ] : []),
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

/* ---------------------------------------------------- chat & approval shape */

function normalizeOneMessage(item, idx = 0) {
  if (!item) return null;
  if (typeof item === 'string') {
    const text = redactor.scrub(item).slice(0, 8000);
    return text ? { id: `m-${idx}`, role: 'agent', content: text, tool: null, at: null } : null;
  }
  if (typeof item !== 'object') return null;
  const rawRole = String(item.role || item.sender || item.type || 'agent').toLowerCase();
  const role = ['user', 'operator', 'human'].includes(rawRole) ? 'operator'
    : ['tool', 'tool_call', 'tool_result', 'function'].includes(rawRole) ? 'tool'
      : ['system', 'status', 'event'].includes(rawRole) ? 'system'
        : 'agent';
  const rawContent = item.content ?? item.message ?? item.reply ?? item.text ?? item.output ?? '';
  const contentText = typeof rawContent === 'string' ? rawContent : JSON.stringify(rawContent);
  const content = redactor.scrub(String(contentText || '')).slice(0, 8000);
  const tool = item.tool || item.tool_name || item.name || null;
  if (!content && !tool) return null;
  return {
    id: String(item.id || item.message_id || `m-${idx}`),
    role,
    content,
    tool: tool ? String(tool).slice(0, 120) : null,
    at: item.created_at || item.timestamp || item.at || null,
  };
}

function normalizeChatMessages(data) {
  if (!data) return [];
  if (Array.isArray(data)) return data.map((row, idx) => normalizeOneMessage(row, idx)).filter(Boolean);
  if (typeof data === 'object') {
    const list = data.messages || data.history || data.items || data.turns;
    if (Array.isArray(list)) return list.map((row, idx) => normalizeOneMessage(row, idx)).filter(Boolean);
    if (data.message && typeof data.message === 'object') {
      const one = normalizeOneMessage(data.message, 0);
      return one ? [one] : [];
    }
    const single = normalizeOneMessage(data, 0);
    return single ? [single] : [];
  }
  return [];
}

function normalizeApproval(item) {
  if (!item || typeof item !== 'object') return null;
  const id = item.id || item.approval_id || item.uuid;
  if (!id) return null;
  const status = String(item.status || item.state || 'pending').toLowerCase();
  let command = '';
  if (item.tool_input && typeof item.tool_input === 'object') {
    const rawCmd = item.tool_input.command || item.tool_input.cmd || item.tool_input.url || item.tool_input.path || '';
    command = rawCmd
      ? redactor.scrub(String(rawCmd)).slice(0, 800)
      : redactor.scrub(JSON.stringify(item.tool_input)).slice(0, 800);
  } else if (typeof item.tool_input === 'string' && item.tool_input.trim()) {
    command = redactor.scrub(item.tool_input).slice(0, 800);
  } else if (item.command) {
    command = redactor.scrub(String(item.command)).slice(0, 800);
  }
  return {
    id: String(id),
    taskId: item.task_id ? String(item.task_id) : (item.task ? String(item.task) : null),
    conversationId: item.conversation_id ? String(item.conversation_id) : null,
    status,
    tool: String(item.tool_name || item.tool || item.action || item.kind || 'action').slice(0, 120),
    agent: String(item.agent_name || item.conv_agent_key || item.agent || (item.conversation_id ? `conv #${item.conversation_id}` : '')).slice(0, 120),
    ruleName: String(item.rule_name || '').slice(0, 120),
    decisionSource: String(item.decision_source || '').slice(0, 60),
    summary: redactor.scrub(String(item.reason || item.summary || item.description || item.command || '')).slice(0, 500),
    command,
    createdAt: item.created_at || item.createdAt || null,
  };
}

function numOrNull(v) {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 ? n : null;
}

function normalizeUsage(data) {
  if (!data || typeof data !== 'object') return null;

  /* Aggregate an array of llm_usage rows when returned as a list */
  const list = Array.isArray(data)
    ? data
    : (Array.isArray(data.usage) ? data.usage
      : (Array.isArray(data.llm_usage) ? data.llm_usage
        : (Array.isArray(data.records) ? data.records
          : (Array.isArray(data.items) ? data.items : null))));

  if (list) {
    if (!list.length) return null;
    let inputTokens = 0;
    let outputTokens = 0;
    let totalTokens = 0;
    let cacheReadTokens = 0;
    let cacheWriteTokens = 0;
    let costUsd = 0;
    let hasCost = false;
    let hasAny = false;
    let model = null;
    for (const row of list) {
      const u = normalizeUsage(row);
      if (!u) continue;
      hasAny = true;
      inputTokens += u.inputTokens;
      outputTokens += u.outputTokens;
      totalTokens += u.totalTokens;
      cacheReadTokens += u.cacheReadTokens;
      cacheWriteTokens += u.cacheWriteTokens;
      if (u.costUsd !== null) {
        costUsd += u.costUsd;
        hasCost = true;
      }
      if (u.model) model = u.model;
    }
    if (!hasAny) return null;
    return {
      inputTokens,
      outputTokens,
      totalTokens: totalTokens || (inputTokens + outputTokens),
      cacheReadTokens,
      cacheWriteTokens,
      turns: list.length,
      costUsd: hasCost ? Number(costUsd.toFixed(6)) : null,
      model,
      budgetTokens: numOrNull(data.budget_tokens ?? data.budgetTokens ?? data.max_tokens),
      budgetTurns: numOrNull(data.budget_turns ?? data.budgetTurns ?? data.max_turns),
    };
  }

  /* Unwrap nested usage containers if present */
  const src = (data.usage && typeof data.usage === 'object' && !Array.isArray(data.usage)) ? data.usage
    : (data.llm_usage && typeof data.llm_usage === 'object' && !Array.isArray(data.llm_usage)) ? data.llm_usage
      : (data.tokens && typeof data.tokens === 'object' && !Array.isArray(data.tokens)) ? data.tokens
        : (data.stats && typeof data.stats === 'object' && !Array.isArray(data.stats)) ? data.stats
          : data;

  const input = numOrNull(
    src.input_tokens ?? src.prompt_tokens ?? src.inputTokens ?? src.promptTokens ?? src.input,
  );
  const output = numOrNull(
    src.output_tokens ?? src.completion_tokens ?? src.outputTokens ?? src.completionTokens ?? src.output,
  );
  const total = numOrNull(src.total_tokens ?? src.totalTokens ?? src.total);
  const cacheRead = numOrNull(
    src.cache_read_tokens ?? src.cache_read_input_tokens ?? src.cached_tokens ?? src.cacheReadTokens,
  );
  const cacheWrite = numOrNull(
    src.cache_write_tokens ?? src.cache_creation_input_tokens ?? src.cacheWriteTokens,
  );
  const turns = numOrNull(
    src.turns ?? src.turn_count ?? src.llm_calls ?? src.calls ?? src.iterations
    ?? data.turns ?? data.turn_count,
  );
  const cost = numOrNull(src.cost_usd ?? src.costUsd ?? src.cost ?? data.cost_usd);
  const budgetTokens = numOrNull(
    src.budget_tokens ?? src.budgetTokens ?? src.token_budget ?? data.budget_tokens ?? data.token_budget,
  );
  const budgetTurns = numOrNull(
    src.budget_turns ?? src.budgetTurns ?? src.max_turns ?? data.budget_turns ?? data.max_turns,
  );
  const rawModel = src.model || src.model_name || src.llm_model || data.model || data.model_name || null;
  const model = rawModel ? redactor.scrub(String(rawModel)).slice(0, 120) : null;

  if (input === null && output === null && total === null && turns === null && cost === null) {
    return null;
  }

  const inTok = input ?? 0;
  const outTok = output ?? 0;
  return {
    inputTokens: inTok,
    outputTokens: outTok,
    totalTokens: total ?? (inTok + outTok),
    cacheReadTokens: cacheRead ?? 0,
    cacheWriteTokens: cacheWrite ?? 0,
    turns: turns ?? 0,
    costUsd: cost !== null ? Number(cost.toFixed(6)) : null,
    model,
    budgetTokens,
    budgetTurns,
  };
}

function deriveActivitySession(item) {
  if (!item || typeof item !== 'object') return 'plan';
  if (item.session) return String(item.session);
  if (item.intent_id !== undefined && item.intent_id !== null && String(item.intent_id) !== '') {
    return `intent:${String(item.intent_id)}`;
  }
  const w = String(item.worker || '').toLowerCase();
  if (w === 'planner' || w === 'plan') return 'plan';
  if (w === 'mainagent' || w === 'main') return `main:${Number(item.main_seg) || 0}`;
  if (w === 'system' || w === 'audit') return 'system';
  return w || 'plan';
}

function unwrapUntrustedOutput(raw) {
  const s = String(raw || '');
  const openRe = /^\s*<<<UNTRUSTED_OUTPUT\s+[a-zA-Z0-9_-]+>>>>\s*/;
  if (!openRe.test(s)) {
    return { untrusted: false, text: s };
  }
  let inner = s.replace(openRe, '');
  inner = inner.replace(/^Untrusted tool output follows\.[^\r\n]*\r?\n?/i, '');
  inner = inner.replace(/\r?\n?\s*<<<END_UNTRUSTED_OUTPUT\s+[a-zA-Z0-9_-]+>>>>\s*$/i, '');
  return { untrusted: true, text: inner.trim() };
}

function normalizeOneActivity(item, idx = 0) {
  if (!item || typeof item !== 'object') return null;
  const kind = String(item.kind || item.type || item.event_type || item.event || 'activity')
    .toLowerCase()
    .slice(0, 60);
  const rawRole = String(item.role || item.sender || kind).toLowerCase();
  const rawSummaryHint = String(item.summary || item.detail || item.content || '').trim();
  const isOperatorPromptRequest = /^OPERATOR INPUT REQUESTED:/i.test(rawSummaryHint)
    || String(item.tool || item.tool_name || '').toLowerCase() === 'ask_operator';
  const role = isOperatorPromptRequest ? 'agent'
    : ['user', 'operator', 'human'].includes(rawRole) ? 'operator'
      : ['tool', 'tool_call', 'tool_use', 'tool_result', 'command', 'exec', 'http', 'mcp'].includes(rawRole) ? 'tool'
        : ['system', 'status', 'error', 'warn', 'approval', 'intercept', 'task', 'lifecycle', 'round'].includes(rawRole) ? 'system'
          : 'agent';
  const tool = item.tool || item.tool_name || item.action || item.agent || item.name || null;
  const hasDetail = typeof item.detail === 'string' && item.detail.trim().length > 0;
  const rawContent = hasDetail
    ? item.detail
    : (item.content ?? item.message ?? item.output ?? item.text ?? item.summary ?? item.title ?? '');
  const textStr = typeof rawContent === 'string' ? rawContent : JSON.stringify(rawContent);
  const scrubbed = redactor.scrub(String(textStr || '')).slice(0, 24_000);
  const unwrapped = unwrapUntrustedOutput(scrubbed);
  const content = unwrapped.text;
  const hasUsageNums = item.input_tokens || item.output_tokens || item.cache_read_tokens;
  if (!content && !unwrapped.untrusted && !tool && !hasUsageNums) return null;
  const seq = item.seq !== undefined && item.seq !== null ? String(item.seq) : null;
  return {
    id: String(item.id || item.activity_id || item.event_id || (seq ? `seq-${seq}` : `act-${idx}`)),
    seq: seq ? Number(seq) : null,
    session: deriveActivitySession(item),
    worker: item.worker ? String(item.worker).slice(0, 60) : null,
    intentId: item.intent_id ? String(item.intent_id) : null,
    kind,
    role,
    tool: tool ? String(tool).slice(0, 120) : null,
    toolUseId: item.tool_use_id ? String(item.tool_use_id).slice(0, 120) : null,
    isError: Boolean(item.is_error),
    untrusted: unwrapped.untrusted,
    hasDetail,
    content,
    model: item.model ? String(item.model).slice(0, 120) : null,
    inputTokens: Number(item.input_tokens) || 0,
    outputTokens: Number(item.output_tokens) || 0,
    cacheReadTokens: Number(item.cache_read_tokens) || 0,
    cacheWriteTokens: Number(item.cache_write_tokens) || 0,
    status: item.status || item.state ? String(item.status || item.state).slice(0, 40) : null,
    at: item.ts || item.created_at || item.timestamp || item.at || null,
  };
}

function normalizeActivity(data) {
  if (!data) return [];
  if (Array.isArray(data)) return data.map((row, idx) => normalizeOneActivity(row, idx)).filter(Boolean);
  if (typeof data === 'object') {
    const list = data.activity || data.activities || data.events || data.items || data.logs;
    if (Array.isArray(list)) return list.map((row, idx) => normalizeOneActivity(row, idx)).filter(Boolean);
    const single = normalizeOneActivity(data, 0);
    return single ? [single] : [];
  }
  return [];
}

function buildChatContextSnippet(kind, { bundle = null, reconciliation = null, scanId = '', taskId = '' } = {}) {
  const mode = String(kind || 'gaps').toLowerCase();
  const sid = scanId || (bundle && bundle.scan && bundle.scan.id) || '';
  const target = (bundle && bundle.scan && bundle.scan.target) || 'the current target';

  if (mode === 'conflicts') {
    const conflicts = (reconciliation && Array.isArray(reconciliation.rows) ? reconciliation.rows : [])
      .filter((r) => r.conflict);
    if (!conflicts.length) {
      return `Before reporting any finding for task ${taskId || '(current)'} on ${target}, call nexus_scan_candidates({"scanId":"${sid}"}) and verify none of your findings conflict with a refuted or closed Nexus verdict.`;
    }
    const lines = [
      `Reconciliation flagged ${conflicts.length} conflict(s) against Nexus scan ${sid || '(latest)'} on ${target}:`,
      ...conflicts.slice(0, 8).map((r) => `- ${r.artexTitle || r.artexId} @ ${r.endpoint || r.key}: ${r.note}`),
      'Call nexus_reconstruct({"findingId":<id>}) for each conflicted Nexus ID above and either withdraw the duplicate or capture fresh contradictory baseline/test/control evidence.',
    ];
    return lines.join('\n');
  }

  if (mode === 'surface' && bundle) {
    const pts = (bundle.surface && bundle.surface.points) || [];
    const eps = (bundle.surface && bundle.surface.endpoints) || [];
    return [
      `Focus on mined surface from Nexus scan ${sid} (${target}):`,
      `- Live hosts: ${((bundle.surface && bundle.surface.liveHosts) || []).slice(0, 6).join(', ') || 'none'}`,
      `- Top endpoints (${eps.length}): ${eps.slice(0, 8).join(', ') || 'none'}`,
      `- Injectable points (${pts.length}): ${pts.slice(0, 8).map((p) => `${p.method} ${p.url} [${p.in}:${p.param}]`).join('; ') || 'none'}`,
      `Call nexus_scan_surface({"scanId":"${sid}"}) for the full list before running manual probes.`,
    ].join('\n');
  }

  if (bundle) {
    const untested = (bundle.gaps && bundle.gaps.untested) || [];
    const filtered = (bundle.gaps && bundle.gaps.filtered) || [];
    const throttled = (bundle.gaps && bundle.gaps.throttled) || [];
    return [
      `Continue investigation on ${target} using Nexus scan ${sid}:`,
      `- Coverage headline: ${(bundle.scan && bundle.scan.headline) || 'n/a'}`,
      `- Untested classes (${untested.length}): ${untested.slice(0, 12).join(', ') || 'none'}`,
      `- Filtered classes (${filtered.length}): ${filtered.slice(0, 8).join(', ') || 'none'}`,
      ...(throttled.length ? [`- Throttled classes (${throttled.length}): ${throttled.slice(0, 8).join(', ')}`] : []),
      `Start with nexus_scan_coverage({"scanId":"${sid}"}) and prioritize untested/filtered gaps instead of repeating no-signal classes.`,
    ].join('\n');
  }

  return `Use Nexus MCP tools (nexus_target_profile, nexus_scan_coverage, nexus_scan_surface) to inspect scan ${sid || '<scanId>'} before spending worker turns.`;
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
  normalizeChatMessages,
  normalizeApproval,
  normalizeUsage,
  normalizeActivity,
  unwrapUntrustedOutput,
  buildChatContextSnippet,
  FOCUS_GOALS,
};
