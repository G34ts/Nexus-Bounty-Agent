'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX Live SSE Relay, Polling Fallback & Session Activity Routes
 * Extracted from routes/artex-chat.js (Phase 3C).
 */

const { createWatchdog } = require('../lib/artex-watchdog');

function clampMs(raw, fallback, min, max) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function createStreamHelpers({ artexUpstream, artexClient }) {
  function isAskOperatorItem(item) {
    if (!item || typeof item !== 'object') return false;
    const tool = String(item.tool || '').toLowerCase();
    const content = String(item.content || '');
    return tool === 'ask_operator' || /^OPERATOR INPUT REQUESTED:/i.test(content.trim());
  }

  function extractAskQuestion(item) {
    if (!item || typeof item !== 'object') return '';
    const raw = String(item.content || '').trim();
    if (/^OPERATOR INPUT REQUESTED:/i.test(raw)) {
      return raw.replace(/^OPERATOR INPUT REQUESTED:\s*/i, '').trim();
    }
    const stripped = raw.replace(/^ask_operator\s*/i, '').trim();
    if (stripped.startsWith('{')) {
      try {
        const parsed = JSON.parse(stripped);
        if (parsed && typeof parsed.question === 'string' && parsed.question.trim()) {
          return parsed.question.trim();
        }
      } catch (_) { /* fall through */ }
    }
    return raw;
  }

  async function hydrateActivityDetails(taskId, activity = [], { maxItems = 24 } = {}) {
    if (!Array.isArray(activity) || !activity.length || typeof artexUpstream.taskActivityDetail !== 'function') {
      return activity;
    }
    /* Always hydrate result/text/user/ask_operator rows first (so multi-line work summaries
       and worker operator requests are never cut off), then recent untrusted tool_result rows. */
    const priority = [];
    const secondary = [];
    for (let i = activity.length - 1; i >= 0; i -= 1) {
      const item = activity[i];
      if (!item || !item.seq || item.hasDetail) continue;
      if (item.kind === 'result' || item.kind === 'text' || item.kind === 'user' || isAskOperatorItem(item)) {
        priority.push(item);
      } else if (item.kind === 'tool_result' && (item.untrusted || !item.content)) {
        secondary.push(item);
      }
    }
    const targets = [...priority, ...secondary].slice(0, maxItems);
    if (!targets.length) return activity;

    await Promise.all(targets.map(async (item) => {
      try {
        const res = await artexUpstream.taskActivityDetail(taskId, item.seq);
        if (res && res.ok && res.detail) {
          item.content = res.detail;
          item.untrusted = Boolean(item.untrusted || res.untrusted);
          item.hasDetail = true;
        }
      } catch (_) {
        /* best-effort detail hydration */
      }
    }));
    return activity;
  }

  async function fetchOperatorRequests(taskId, sessions = []) {
    const pausedWorkers = (Array.isArray(sessions) ? sessions : [])
      .filter((s) => s && s.group === 'worker' && String(s.state || '').toLowerCase() === 'paused' && s.intentId)
      .slice(0, 6);
    if (!pausedWorkers.length || typeof artexUpstream.taskActivity !== 'function') return [];

    const results = await Promise.all(pausedWorkers.map(async (w) => {
      try {
        const actRes = await artexUpstream.taskActivity(taskId, { session: w.id, limit: 30 });
        const list = (actRes && actRes.ok && Array.isArray(actRes.activity)) ? actRes.activity : [];
        let best = null;
        for (let i = list.length - 1; i >= 0; i -= 1) {
          if (isAskOperatorItem(list[i])) {
            best = list[i];
            break;
          }
        }
        if (best && best.seq && !best.hasDetail) {
          await hydrateActivityDetails(taskId, [best], { maxItems: 1 });
        }
        const question = best
          ? extractAskQuestion(best)
          : `Worker #${w.intentId} is paused waiting for operator input. Open its session to inspect context or send a reply below.`;
        return {
          intentId: String(w.intentId),
          session: w.id,
          label: w.label || `Worker #${w.intentId}`,
          question: String(question || '').slice(0, 6000),
          seq: best && best.seq ? best.seq : null,
          at: (best && best.at) || w.ts || null,
        };
      } catch (_) {
        return {
          intentId: String(w.intentId),
          session: w.id,
          label: w.label || `Worker #${w.intentId}`,
          question: `Worker #${w.intentId} is paused waiting for operator input.`,
          seq: null,
          at: w.ts || null,
        };
      }
    }));
    return results.filter(Boolean);
  }

  function enrichTaskTimeout(taskObj, taskId) {
    if (!taskObj || typeof taskObj !== 'object') return taskObj;
    const hasTimeout = Number(taskObj.timeout_seconds || taskObj.timeoutSeconds) > 0;
    if (hasTimeout) return taskObj;
    try {
      const links = typeof artexClient.readLinks === 'function' ? artexClient.readLinks() : [];
      const match = (Array.isArray(links) ? links : []).find((l) => String(l.taskId) === String(taskId));
      if (match && Number(match.timeoutSeconds) > 0) {
        return { ...taskObj, timeout_seconds: Number(match.timeoutSeconds) };
      }
    } catch (_) { /* best effort */ }
    return taskObj;
  }

  async function fetchTaskSnapshot(taskId, { session = '', limit = 200 } = {}) {
    const [taskRes, msgRes, appRes, actRes, sessRes, outRes] = await Promise.all([
      artexUpstream.taskDetail(taskId),
      artexUpstream.taskMessages(taskId),
      artexUpstream.taskApprovals(taskId),
      artexUpstream.taskActivity(taskId, { session, limit }),
      artexUpstream.taskSessions(taskId),
      artexUpstream.taskOutcome(taskId),
    ]);
    if (actRes && Array.isArray(actRes.activity) && actRes.activity.length) {
      await hydrateActivityDetails(taskId, actRes.activity);
    }

    const rawTaskObj = taskRes.ok
      ? ((taskRes.data && (taskRes.data.task || taskRes.data)) || null)
      : null;
    const taskObj = enrichTaskTimeout(rawTaskObj, taskId);

    const sessions = (sessRes && sessRes.sessions) || [];
    const [usageRes, operatorRequests] = await Promise.all([
      artexUpstream.taskUsage(taskId, taskObj),
      fetchOperatorRequests(taskId, sessions),
    ]);
    const outcomeObj = outRes.ok && outRes.data ? outRes.data : null;
    const outcomeUsage = outcomeObj && outcomeObj.tokens ? artexClient.normalizeUsage(outcomeObj.tokens) : null;
    const effectiveUsage = usageRes.usage || (sessRes && sessRes.total) || outcomeUsage || null;

    const errors = {};
    if (!taskRes.ok) errors.task = { status: taskRes.status, error: taskRes.error, detail: taskRes.detail };
    if (!msgRes.ok) errors.chat = { status: msgRes.status, error: msgRes.error, detail: msgRes.detail, route: msgRes.route };
    if (!appRes.ok) errors.approvals = { status: appRes.status, error: appRes.error, detail: appRes.detail };
    if (!usageRes.ok && !usageRes.unsupported) errors.usage = { status: usageRes.status, error: usageRes.error, detail: usageRes.detail };
    if (!actRes.ok && !actRes.unsupported) errors.activity = { status: actRes.status, error: actRes.error, detail: actRes.detail };

    const hardAuthError = [taskRes, msgRes, appRes].find((r) => !r.ok && (r.status === 401 || r.status === 403));

    return {
      taskRes,
      msgRes,
      appRes,
      usageRes,
      actRes,
      taskObj,
      outcome: outcomeObj,
      sessions,
      messages: msgRes.messages || [],
      activity: actRes.activity || [],
      usage: effectiveUsage,
      sessionTokens: usageRes.sessionTokens || [],
      approvals: (appRes.approvals || []).filter((a) => a.status === 'pending' || a.status === 'waiting'),
      operatorRequests,
      openUrl: artexUpstream.openTaskUrl(taskId),
      errors: Object.keys(errors).length ? errors : null,
      hardAuthError: hardAuthError || null,
    };
  }

  function scrubPayload(obj) {
    const raw = JSON.stringify(obj);
    return typeof artexUpstream.scrub === 'function' ? artexUpstream.scrub(raw, 128_000) : raw;
  }

  function classifySseFrame(eventName, dataStr, seq) {
    const ev = String(eventName || 'message').trim().toLowerCase();
    let parsed = null;
    try { parsed = dataStr ? JSON.parse(dataStr) : null; } catch (_) { parsed = null; }

    if (!parsed || typeof parsed !== 'object') {
      const text = String(dataStr || '').trim();
      if (!text) return [];
      return [{
        event: 'activity',
        data: {
          id: `sse-${seq}`,
          session: 'plan',
          kind: ev || 'event',
          role: 'agent',
          tool: null,
          content: typeof artexUpstream.scrub === 'function' ? artexUpstream.scrub(text, 4000) : text.slice(0, 4000),
          at: new Date().toISOString(),
        },
      }];
    }

    const out = [];
    const kind = String(parsed.type || parsed.event || parsed.kind || ev || '').toLowerCase();

    /* ARTEX v0.7.0 native exploration activity frames always carry worker + kind/seq */
    if (parsed.worker && (parsed.seq !== undefined || parsed.kind)) {
      const acts = artexClient.normalizeActivity(parsed);
      for (const a of acts) {
        if (a.kind === 'usage') {
          const u = artexClient.normalizeUsage(parsed);
          if (u) out.push({ event: 'usage_delta', data: { session: a.session, ...u } });
        } else {
          out.push({ event: 'activity', data: a });
        }
      }
      return out;
    }

    /* Token usage can arrive as its own event OR piggybacked on a message/step frame */
    const usage = artexClient.normalizeUsage(parsed);
    if (usage) {
      out.push({ event: 'usage', data: usage });
    }

    if (/approval|intercept/.test(kind) || /approval|intercept/.test(ev)) {
      const appItem = artexClient.normalizeApproval(parsed.approval || parsed.item || parsed);
      if (appItem) out.push({ event: 'approval', data: appItem });
      return out;
    }

    if (kind === 'task' || kind === 'task_status' || kind === 'status' || ev === 'task') {
      const t = parsed.task || parsed;
      out.push({
        event: 'task',
        data: {
          id: t.id ?? null,
          status: t.status || t.state || null,
          name: t.name || null,
          model: t.model || null,
        },
      });
      if (parsed.message || parsed.content || parsed.detail) {
        const acts = artexClient.normalizeActivity({ ...parsed, id: parsed.id || `sse-${seq}`, kind: kind || 'status' });
        for (const a of acts) out.push({ event: 'activity', data: a });
      }
      return out;
    }

    if (/delta|chunk|token_chunk|stream/.test(kind) || typeof parsed.delta === 'string') {
      const deltaText = String(parsed.delta ?? parsed.chunk ?? parsed.text ?? parsed.content ?? '');
      if (deltaText) {
        out.push({
          event: 'delta',
          data: {
            id: String(parsed.message_id || parsed.id || `stream-${seq}`),
            role: ['user', 'operator'].includes(String(parsed.role || '').toLowerCase()) ? 'operator' : 'agent',
            delta: typeof artexUpstream.scrub === 'function' ? artexUpstream.scrub(deltaText, 8000) : deltaText.slice(0, 8000),
            tool: parsed.tool || parsed.tool_name || null,
            at: parsed.created_at || parsed.timestamp || parsed.at || new Date().toISOString(),
          },
        });
      }
      return out;
    }

    if (/message|chat|assistant|reply/.test(kind) || /message|chat/.test(ev) || (parsed.role && (parsed.content || parsed.message))) {
      const msgs = artexClient.normalizeChatMessages(parsed.message || parsed);
      for (const m of msgs) out.push({ event: 'message', data: m });
      return out;
    }

    if (/usage|token|cost/.test(kind) || /usage|token/.test(ev)) {
      return out;
    }

    const acts = artexClient.normalizeActivity({ ...parsed, id: parsed.id || `sse-${seq}`, kind: kind || ev || 'activity' });
    for (const a of acts) out.push({ event: 'activity', data: a });
    return out;
  }

  return {
    clampMs,
    isAskOperatorItem,
    extractAskQuestion,
    hydrateActivityDetails,
    fetchOperatorRequests,
    fetchTaskSnapshot,
    scrubPayload,
    classifySseFrame,
  };
}

function registerArtexStreamRoutes(app, {
  artexUpstream,
  artexClient,
  asyncRoute,
  sanitizeProfileList,
  sanitizeAgentList,
  sanitizeFindingList,
  helpers = null,
}) {
  const {
    isAskOperatorItem,
    extractAskQuestion,
    hydrateActivityDetails,
    fetchOperatorRequests,
    fetchTaskSnapshot,
    scrubPayload,
    classifySseFrame,
  } = helpers || createStreamHelpers({ artexUpstream, artexClient });

  /* Load full activity trace for one ARTEX session (main:0, plan, system, intent:<id>). */
  app.get('/api/artex/tasks/:id/sessions/:session/activity', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    const session = String(req.params.session || '').trim();
    const limit = Math.max(20, Math.min(500, Number(req.query.limit) || 250));
    if (!taskId || !session) return res.status(400).json({ ok: false, error: 'INVALID_PARAMS' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const actRes = await artexUpstream.taskActivity(taskId, { session, limit });
    if (!actRes.ok && !actRes.unsupported) {
      return res.status(actRes.status >= 400 ? actRes.status : 502).json({
        ok: false,
        error: actRes.error,
        detail: actRes.detail,
      });
    }
    const hydrated = await hydrateActivityDetails(taskId, actRes.activity || [], { maxItems: 30 });
    return res.json({
      ok: true,
      taskId,
      session,
      route: actRes.route || null,
      activity: hydrated,
    });
  }));

  /* Fetch full scrubbed detail for a single ARTEX activity event (tool_result, thinking, result). */
  app.get('/api/artex/tasks/:id/activity/:seq', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    const seq = String(req.params.seq || '').trim();
    if (!taskId || !/^\d+$/.test(seq)) return res.status(400).json({ ok: false, error: 'INVALID_PARAMS' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const det = await artexUpstream.taskActivityDetail(taskId, seq);
    if (!det.ok) {
      return res.status(det.status >= 400 ? det.status : 502).json({
        ok: false,
        error: det.error,
        detail: det.detail,
      });
    }
    return res.json({
      ok: true,
      taskId,
      seq: Number(seq),
      detail: det.detail || '',
      untrusted: Boolean(det.untrusted),
    });
  }));

  /* Live SSE stream for an ARTEX task: proxies upstream ARTEX SSE frames in real time
     (/api/exploration/activity/stream?task=:id) plus sessions, findings, approvals, and
     live token usage, falling back cleanly to live polling if upstream SSE is 404. */
  app.get('/api/artex/tasks/:id/stream', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    const session = String(req.query.session || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({
        ok: false,
        error: 'ARTEX_URL_UNSET',
        detail: 'Set ARTEX_URL and ARTEX_TOKEN (or ARTEX_USER/ARTEX_PASSWORD) to stream live ARTEX telemetry.',
      });
    }

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    if (typeof res.flushHeaders === 'function') res.flushHeaders();

    let closed = false;
    const upstreamController = new AbortController();
    let pollTimer = null;
    let usageTimer = null;
    let heartbeatTimer = null;
    let streamCleanup = null;

    const cleanup = () => {
      if (closed) return;
      closed = true;
      try { upstreamController.abort(); } catch (_) {}
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      if (usageTimer) { clearInterval(usageTimer); usageTimer = null; }
      if (heartbeatTimer) { clearInterval(heartbeatTimer); heartbeatTimer = null; }
      if (streamCleanup) {
        try { streamCleanup(); } catch (_) {}
        streamCleanup = null;
      }
    };

    req.on('close', cleanup);
    res.on('close', cleanup);

    const sendEvent = (event, payload) => {
      if (closed || res.writableEnded) return;
      res.write(`event: ${event}\ndata: ${scrubPayload(payload)}\n\n`);
    };

    heartbeatTimer = setInterval(() => {
      if (!closed && !res.writableEnded) res.write(': keepalive\n\n');
    }, 15_000);
    if (heartbeatTimer.unref) heartbeatTimer.unref();

    const [snap, initProfRes, initAgentsRes] = await Promise.all([
      fetchTaskSnapshot(taskId, { session: session || 'plan', limit: 200 }),
      artexUpstream.listLlmProfiles(),
      artexUpstream.listAgents(),
    ]);
    if (closed) return;
    const initProfiles = initProfRes && initProfRes.ok ? sanitizeProfileList(initProfRes.data) : [];
    const initAgents = initAgentsRes && initAgentsRes.ok ? sanitizeAgentList(initAgentsRes.data) : [];

    if (snap.hardAuthError && !snap.msgRes.ok && !snap.taskRes.ok) {
      sendEvent('error', {
        status: snap.hardAuthError.status,
        error: snap.hardAuthError.error,
        detail: snap.hardAuthError.detail,
        openUrl: snap.openUrl,
      });
      cleanup();
      return res.end();
    }

    const seenMsgIds = new Set(snap.messages.map((m) => m.id));
    const seenActIds = new Set(snap.activity.map((a) => a.id));
    let lastUsageJson = JSON.stringify(snap.usage || null);
    let lastSessionsJson = JSON.stringify(snap.sessions || []);
    let lastApprovalsJson = JSON.stringify(snap.approvals || []);
    let lastOpReqJson = JSON.stringify(snap.operatorRequests || []);
    let lastTaskStatus = snap.taskObj ? String(snap.taskObj.status || '') : '';
    let lastUsageEventAt = 0;

    const watchdog = createWatchdog();
    if (snap.usage) watchdog.recordUsage(snap.usage);
    for (const act of snap.activity) watchdog.recordActivity(act);
    let lastWatchdogJson = '';
    const emitWatchdogIfChanged = (force = false) => {
      const wd = watchdog.snapshot();
      const j = JSON.stringify(wd);
      if (force || j !== lastWatchdogJson) {
        lastWatchdogJson = j;
        sendEvent('watchdog', wd);
      }
    };

    const upstreamStream = await artexUpstream.openEventStream(taskId, { signal: upstreamController.signal });
    if (closed) {
      if (upstreamStream.cleanup) upstreamStream.cleanup();
      return;
    }

    const mode = upstreamStream.ok ? 'sse' : 'poll';
    sendEvent('snapshot', {
      taskId,
      session: session || 'plan',
      mode,
      sseRoute: upstreamStream.ok ? upstreamStream.route : null,
      task: snap.taskObj,
      outcome: snap.outcome,
      sessions: snap.sessions,
      profiles: initProfiles,
      agents: initAgents,
      messages: snap.messages,
      activity: snap.activity,
      usage: snap.usage,
      approvals: snap.approvals,
      operatorRequests: snap.operatorRequests || [],
      watchdog: watchdog.snapshot(),
      chatRoute: snap.msgRes.route || null,
      chatUnsupported: Boolean(snap.msgRes.unsupported),
      openUrl: snap.openUrl,
      errors: snap.errors,
    });

    const pollIntervalMs = clampMs(process.env.ARTEX_STREAM_POLL_MS, 2500, 200, 15_000);
    const usageIntervalMs = clampMs(process.env.ARTEX_STREAM_USAGE_MS, 5000, 300, 30_000);

    const startPollingLoop = () => {
      if (closed || pollTimer) return;
      let inFlight = false;
      pollTimer = setInterval(async () => {
        if (closed || inFlight) return;
        inFlight = true;
        try {
          const next = await fetchTaskSnapshot(taskId, { session: session || 'plan', limit: 200 });
          if (closed) return;
          for (const m of next.messages) {
            if (!seenMsgIds.has(m.id)) {
              seenMsgIds.add(m.id);
              sendEvent('message', m);
            }
          }
          for (const a of next.activity) {
            if (!seenActIds.has(a.id)) {
              seenActIds.add(a.id);
              watchdog.recordActivity(a);
              sendEvent('activity', a);
            }
          }
          const usageJson = JSON.stringify(next.usage || null);
          if (usageJson !== lastUsageJson) {
            lastUsageJson = usageJson;
            if (next.usage) {
              watchdog.recordUsage(next.usage);
              sendEvent('usage', next.usage);
            }
          }
          emitWatchdogIfChanged();
          const sessJson = JSON.stringify(next.sessions || []);
          if (sessJson !== lastSessionsJson) {
            lastSessionsJson = sessJson;
            sendEvent('sessions', { sessions: next.sessions, total: next.usage });
          }
          const appJson = JSON.stringify(next.approvals || []);
          if (appJson !== lastApprovalsJson) {
            lastApprovalsJson = appJson;
            sendEvent('approvals', { approvals: next.approvals });
          }
          const opReqJson = JSON.stringify(next.operatorRequests || []);
          if (opReqJson !== lastOpReqJson) {
            lastOpReqJson = opReqJson;
            sendEvent('operator_requests', { requests: next.operatorRequests || [] });
          }
          const nextStatus = next.taskObj ? String(next.taskObj.status || '') : '';
          if (next.taskObj && nextStatus !== lastTaskStatus) {
            lastTaskStatus = nextStatus;
            sendEvent('task', next.taskObj);
          }
        } catch (err) {
          if (!closed) {
            sendEvent('status', { mode: 'poll', warn: true, detail: `Poll tick error: ${err.message}` });
          }
        } finally {
          inFlight = false;
        }
      }, pollIntervalMs);
      if (pollTimer.unref) pollTimer.unref();
    };

    if (!upstreamStream.ok) {
      startPollingLoop();
      return;
    }

    streamCleanup = upstreamStream.cleanup || null;

    /* Periodic telemetry, model-routing & session roster sync while SSE is active */
    let usageInFlight = false;
    let lastModelsJson = '';
    usageTimer = setInterval(async () => {
      if (closed || usageInFlight) return;
      usageInFlight = true;
      try {
        const [taskRes, appRes, sessRes, outRes, profRes, agentsRes] = await Promise.all([
          artexUpstream.taskDetail(taskId),
          artexUpstream.taskApprovals(taskId),
          artexUpstream.taskSessions(taskId),
          artexUpstream.taskOutcome(taskId),
          artexUpstream.listLlmProfiles(),
          artexUpstream.listAgents(),
        ]);
        const rawTObj = taskRes.ok ? ((taskRes.data && (taskRes.data.task || taskRes.data)) || null) : null;
        const tObj = rawTObj ? enrichTaskTimeout(rawTObj, taskId) : null;
        const uRes = await artexUpstream.taskUsage(taskId, tObj);
        if (closed) return;
        const effUsage = uRes.usage || (sessRes && sessRes.total) || null;
        const uJson = JSON.stringify(effUsage);
        if (effUsage && uJson !== lastUsageJson) {
          lastUsageJson = uJson;
          watchdog.recordUsage(effUsage);
          sendEvent('usage', effUsage);
          emitWatchdogIfChanged();
        }
        const profiles = profRes && profRes.ok ? sanitizeProfileList(profRes.data) : null;
        const agents = agentsRes && agentsRes.ok ? sanitizeAgentList(agentsRes.data) : null;
        const modelsJson = JSON.stringify({ profiles, agents });
        const sJson = JSON.stringify((sessRes && sessRes.sessions) || []);
        if (sJson !== lastSessionsJson || modelsJson !== lastModelsJson) {
          lastSessionsJson = sJson;
          lastModelsJson = modelsJson;
          sendEvent('sessions', {
            sessions: (sessRes && sessRes.sessions) || [],
            total: effUsage,
            outcome: outRes.ok ? outRes.data : null,
            ...(profiles ? { profiles } : {}),
            ...(agents ? { agents } : {}),
          });
        }
        const nextOpReqs = await fetchOperatorRequests(taskId, (sessRes && sessRes.sessions) || []);
        const nextOpReqJson = JSON.stringify(nextOpReqs);
        if (nextOpReqJson !== lastOpReqJson) {
          lastOpReqJson = nextOpReqJson;
          sendEvent('operator_requests', { requests: nextOpReqs });
        }
        if (appRes.ok) {
          const pending = (appRes.approvals || []).filter((a) => a.status === 'pending' || a.status === 'waiting');
          const aJson = JSON.stringify(pending);
          if (aJson !== lastApprovalsJson) {
            lastApprovalsJson = aJson;
            sendEvent('approvals', { approvals: pending });
          }
        }
        const nextStatus = tObj ? String(tObj.status || '') : '';
        if (tObj && nextStatus !== lastTaskStatus) {
          lastTaskStatus = nextStatus;
          sendEvent('task', tObj);
        }
      } catch (_) {
        /* best effort telemetry tick */
      } finally {
        usageInFlight = false;
      }
    }, usageIntervalMs);
    if (usageTimer.unref) usageTimer.unref();

    /* Pump upstream SSE body incrementally into scrubbed client SSE frames */
    const reader = upstreamStream.res.body.getReader();
    const decoder = new TextDecoder('utf-8');
    let buffer = '';
    let seq = 0;

    try {
      while (!closed) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        let splitIdx;
        while ((splitIdx = buffer.search(/\r?\n\r?\n/)) !== -1) {
          const rawFrame = buffer.slice(0, splitIdx);
          const sepMatch = buffer.slice(splitIdx).match(/^\r?\n\r?\n/);
          buffer = buffer.slice(splitIdx + (sepMatch ? sepMatch[0].length : 2));

          let eventName = 'message';
          const dataLines = [];
          for (const line of rawFrame.split(/\r?\n/)) {
            if (!line || line.startsWith(':')) continue;
            if (line.startsWith('event:')) eventName = line.slice(6).trim();
            else if (line.startsWith('data:')) dataLines.push(line.slice(5).replace(/^ /, ''));
          }
          if (!dataLines.length) continue;

          seq += 1;
          const items = classifySseFrame(eventName, dataLines.join('\n'), seq);
          for (const item of items) {
            if (item.event === 'usage') {
              lastUsageEventAt = Date.now();
              lastUsageJson = JSON.stringify(item.data);
              watchdog.recordUsage(item.data);
            } else if (item.event === 'usage_delta') {
              watchdog.recordUsageDelta(item.data);
            } else if (item.event === 'message' && item.data && item.data.id) {
              seenMsgIds.add(item.data.id);
            } else if (item.event === 'activity' && item.data && item.data.id) {
              seenActIds.add(item.data.id);
              watchdog.recordActivity(item.data);
              const askOp = isAskOperatorItem(item.data);
              if (item.data.seq && !item.data.hasDetail && (
                item.data.kind === 'result'
                || item.data.kind === 'text'
                || item.data.kind === 'user'
                || askOp
                || (item.data.kind === 'tool_result' && (item.data.untrusted || !item.data.content))
              )) {
                await hydrateActivityDetails(taskId, [item.data], { maxItems: 1 });
              }
              if (askOp && item.data.session && /^intent:\d+$/i.test(item.data.session)) {
                const iid = item.data.session.slice(7);
                sendEvent('operator_request', {
                  intentId: iid,
                  session: item.data.session,
                  label: `Worker #${iid}`,
                  question: extractAskQuestion(item.data).slice(0, 6000),
                  seq: item.data.seq || null,
                  at: item.data.at || new Date().toISOString(),
                });
              }
            }
            sendEvent(item.event, item.data);
            if (item.event === 'usage' || item.event === 'usage_delta' || item.event === 'activity') {
              emitWatchdogIfChanged();
            }
          }
        }
      }
    } catch (_) {
      /* abort or upstream close handled below */
    } finally {
      try { reader.releaseLock(); } catch (_) {}
      if (streamCleanup) {
        try { streamCleanup(); } catch (_) {}
        streamCleanup = null;
      }
      if (usageTimer) { clearInterval(usageTimer); usageTimer = null; }
    }

    if (!closed) {
      sendEvent('status', { mode: 'poll', detail: 'Upstream SSE closed; continuing with live polling.' });
      startPollingLoop();
    }
  }));
}

module.exports = { createStreamHelpers, registerArtexStreamRoutes };
