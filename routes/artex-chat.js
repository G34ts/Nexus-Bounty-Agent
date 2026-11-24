'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX live workspace, SSE relay & approval proxy routes
 * ---------------------------------------------------------------------------
 * Kept in its own route module rather than appending to server.js.
 *
 * Security & contract rules:
 *   - Mounted behind server.js's rate limiter and X-Nexus-Token auth middleware.
 *   - ARTEX_TOKEN and login credentials remain in server memory only.
 *   - Every upstream ARTEX route is treated as unstable: a 404/405/501 disables
 *     only that sub-panel (sessions, activity, findings, coverage, report, usage,
 *     SSE or approvals) with its exact HTTP status, never crashing the page.
 *   - Every relayed SSE payload is scrubbed of secrets before writing to res.
 *   - Chat and approval actions never alter Nexus finding verdicts or bypass
 *     proofGate.isReportable().
 */

function clampMs(raw, fallback, min, max) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function registerArtexChatRoutes(app, {
  artexUpstream,
  artexClient,
  proxyPool = null,
  store,
  asyncRoute,
  buildBundleForScan,
}) {
  function sanitizeProfileList(data) {
    const arr = Array.isArray(data) ? data : (data && data.profiles) || [];
    return arr.map((p) => ({
      id: p.id !== undefined ? String(p.id) : null,
      name: String(p.name || p.model || 'LLM').slice(0, 80),
      model: String(p.model || '').slice(0, 120),
      format: String(p.format || '').slice(0, 40),
    }));
  }

  function sanitizeAgentList(data) {
    const arr = (data && Array.isArray(data.agents)) ? data.agents : (Array.isArray(data) ? data : []);
    return arr.map((a) => ({
      key: String(a.key || '').slice(0, 40),
      name: String(a.name || a.key || '').slice(0, 80),
      role: String(a.role || a.key || '').slice(0, 40),
      enabled: a.enabled !== false,
      llmProfileId: a.llm_profile_id !== undefined && a.llm_profile_id !== null ? String(a.llm_profile_id) : null,
    }));
  }

  function sanitizeFindingList(data) {
    const arr = Array.isArray(data) ? data : (data && data.findings) || [];
    return arr.map((f) => ({
      id: String(f.id || f.finding_id || ''),
      findingId: f.finding_id ? String(f.finding_id) : null,
      name: typeof artexUpstream.scrub === 'function' ? artexUpstream.scrub(String(f.name || f.title || 'Untitled finding'), 300) : String(f.name || f.title || 'Untitled finding').slice(0, 300),
      vulnclass: String(f.vulnclass || f.category || f.type || '').slice(0, 80),
      severity: String(f.severity || 'info').toLowerCase().slice(0, 20),
      status: String(f.status || 'open').toLowerCase().slice(0, 40),
      verificationStatus: String(f.verification_status || '').slice(0, 40),
      poeLevel: Number(f.poe_level) || 0,
      endpoint: f.endpoint || f.url ? (typeof artexUpstream.scrub === 'function' ? artexUpstream.scrub(String(f.endpoint || f.url), 300) : String(f.endpoint || f.url).slice(0, 300)) : null,
      summary: typeof artexUpstream.scrub === 'function' ? artexUpstream.scrub(String(f.summary || f.description || ''), 1200) : String(f.summary || f.description || '').slice(0, 1200),
    }));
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

    const taskObj = taskRes.ok
      ? ((taskRes.data && (taskRes.data.task || taskRes.data)) || null)
      : null;

    const usageRes = await artexUpstream.taskUsage(taskId, taskObj);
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
      sessions: (sessRes && sessRes.sessions) || [],
      messages: msgRes.messages || [],
      activity: actRes.activity || [],
      usage: effectiveUsage,
      sessionTokens: usageRes.sessionTokens || [],
      approvals: (appRes.approvals || []).filter((a) => a.status === 'pending' || a.status === 'waiting'),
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

  /* Quick-insert context snippets built directly from Nexus's own ledger.
     Works even when ARTEX_URL is unset so operators can compose & copy prompts. */
  app.get('/api/artex/context', asyncRoute(async (req, res) => {
    const kind = String(req.query.kind || 'gaps').toLowerCase();
    const scanId = String(req.query.scanId || '').trim();
    const taskId = String(req.query.taskId || '').trim();

    let bundle = null;
    if (scanId) {
      bundle = await buildBundleForScan(scanId, 'gaps');
      if (!bundle) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
    }

    let reconciliation = null;
    if (kind === 'conflicts' && taskId && artexUpstream.configured()) {
      const findingsRes = await artexUpstream.taskFindings(taskId);
      if (findingsRes.ok) {
        const artexFindings = Array.isArray(findingsRes.data)
          ? findingsRes.data
          : (findingsRes.data && findingsRes.data.findings) || [];
        const link = artexClient.readLinks().find((row) => String(row.taskId) === taskId);
        const effectiveScanId = scanId || (link && link.scanId) || '';
        const nexusFindings = effectiveScanId ? store.allFindingsForScan(effectiveScanId) : store.allFindings(500);
        reconciliation = artexClient.reconcileFindings(nexusFindings, artexFindings);
      }
    }

    const snippet = artexClient.buildChatContextSnippet(kind, {
      bundle,
      reconciliation,
      scanId,
      taskId,
    });
    return res.json({
      ok: true,
      kind,
      scanId: scanId || null,
      taskId: taskId || null,
      snippet,
      conflicts: reconciliation ? reconciliation.counts.conflicts : null,
    });
  }));

  /* Read task status, chat transcript, activity, sessions, token usage, and pending approvals. */
  app.get('/api/artex/tasks/:id/chat', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    const session = String(req.query.session || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({
        ok: false,
        error: 'ARTEX_URL_UNSET',
        detail: 'Set ARTEX_URL and ARTEX_TOKEN (or ARTEX_USER/ARTEX_PASSWORD) to connect the ARTEX terminal.',
      });
    }

    const snap = await fetchTaskSnapshot(taskId, { session });

    if (snap.hardAuthError && !snap.msgRes.ok && !snap.taskRes.ok) {
      return res.status(snap.hardAuthError.status).json({
        ok: false,
        error: snap.hardAuthError.error,
        detail: snap.hardAuthError.detail,
        openUrl: snap.openUrl,
      });
    }

    return res.json({
      ok: true,
      taskId,
      task: snap.taskObj,
      outcome: snap.outcome,
      sessions: snap.sessions,
      messages: snap.messages,
      activity: snap.activity,
      usage: snap.usage,
      sessionTokens: snap.sessionTokens,
      chatRoute: snap.msgRes.route || null,
      chatUnsupported: Boolean(snap.msgRes.unsupported),
      usageRoute: snap.usageRes.route || null,
      usageUnsupported: Boolean(snap.usageRes.unsupported),
      activityRoute: snap.actRes.route || null,
      activityUnsupported: Boolean(snap.actRes.unsupported),
      approvals: snap.approvals,
      approvalsUnsupported: Boolean(snap.appRes.unsupported),
      openUrl: snap.openUrl,
      errors: snap.errors,
    });
  }));

  /* Full ARTEX task results workspace: overview/outcome, sessions, findings, coverage,
     approvals, LLM profiles & role assignments (sanitized — zero keys). */
  app.get('/api/artex/tasks/:id/workspace', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    const session = String(req.query.session || 'plan').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({
        ok: false,
        error: 'ARTEX_URL_UNSET',
        detail: 'Set ARTEX_URL and ARTEX_TOKEN (or ARTEX_USER/ARTEX_PASSWORD) to open the ARTEX workspace.',
      });
    }

    const [snap, findingsRes, covRes, profRes, agentsRes] = await Promise.all([
      fetchTaskSnapshot(taskId, { session, limit: 200 }),
      artexUpstream.taskFindings(taskId),
      artexUpstream.taskCoverage(taskId),
      artexUpstream.listLlmProfiles(),
      artexUpstream.listAgents(),
    ]);

    if (snap.hardAuthError && !snap.taskRes.ok) {
      return res.status(snap.hardAuthError.status).json({
        ok: false,
        error: snap.hardAuthError.error,
        detail: snap.hardAuthError.detail,
        openUrl: snap.openUrl,
      });
    }

    return res.json({
      ok: true,
      taskId,
      session,
      task: snap.taskObj,
      outcome: snap.outcome,
      sessions: snap.sessions,
      usage: snap.usage,
      activity: snap.activity,
      messages: snap.messages,
      findings: findingsRes.ok ? sanitizeFindingList(findingsRes.data) : [],
      coverage: covRes.ok ? covRes.data : null,
      approvals: snap.approvals,
      profiles: profRes.ok ? sanitizeProfileList(profRes.data) : [],
      agents: agentsRes.ok ? sanitizeAgentList(agentsRes.data) : [],
      openUrl: snap.openUrl,
      errors: snap.errors,
    });
  }));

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
    return res.json({
      ok: true,
      taskId,
      session,
      route: actRes.route || null,
      activity: actRes.activity || [],
    });
  }));

  /* Read redacted Markdown report for an ARTEX task. */
  app.get('/api/artex/tasks/:id/report', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const rep = await artexUpstream.taskReport(taskId);
    if (!rep.ok) {
      return res.status(rep.status >= 400 ? rep.status : 502).json({
        ok: false,
        error: rep.error,
        detail: rep.detail,
      });
    }
    return res.json({ ok: true, taskId, markdown: rep.markdown || '' });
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

    const snap = await fetchTaskSnapshot(taskId, { session: session || 'plan', limit: 200 });
    if (closed) return;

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
    let lastTaskStatus = snap.taskObj ? String(snap.taskObj.status || '') : '';
    let lastUsageEventAt = 0;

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
      messages: snap.messages,
      activity: snap.activity,
      usage: snap.usage,
      approvals: snap.approvals,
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
              sendEvent('activity', a);
            }
          }
          const usageJson = JSON.stringify(next.usage || null);
          if (usageJson !== lastUsageJson) {
            lastUsageJson = usageJson;
            if (next.usage) sendEvent('usage', next.usage);
          }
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

    /* Periodic telemetry & session roster sync while SSE is active */
    let usageInFlight = false;
    usageTimer = setInterval(async () => {
      if (closed || usageInFlight) return;
      if (Date.now() - lastUsageEventAt < usageIntervalMs * 0.6) return;
      usageInFlight = true;
      try {
        const [taskRes, appRes, sessRes, outRes] = await Promise.all([
          artexUpstream.taskDetail(taskId),
          artexUpstream.taskApprovals(taskId),
          artexUpstream.taskSessions(taskId),
          artexUpstream.taskOutcome(taskId),
        ]);
        const tObj = taskRes.ok ? ((taskRes.data && (taskRes.data.task || taskRes.data)) || null) : null;
        const uRes = await artexUpstream.taskUsage(taskId, tObj);
        if (closed) return;
        const effUsage = uRes.usage || (sessRes && sessRes.total) || null;
        const uJson = JSON.stringify(effUsage);
        if (effUsage && uJson !== lastUsageJson) {
          lastUsageJson = uJson;
          sendEvent('usage', effUsage);
        }
        const sJson = JSON.stringify((sessRes && sessRes.sessions) || []);
        if (sJson !== lastSessionsJson) {
          lastSessionsJson = sJson;
          sendEvent('sessions', { sessions: (sessRes && sessRes.sessions) || [], total: effUsage, outcome: outRes.ok ? outRes.data : null });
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
            } else if (item.event === 'message' && item.data && item.data.id) {
              seenMsgIds.add(item.data.id);
            } else if (item.event === 'activity' && item.data && item.data.id) {
              seenActIds.add(item.data.id);
            }
            sendEvent(item.event, item.data);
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

  /* Send one operator prompt to an ARTEX task session. */
  app.post('/api/artex/tasks/:id/chat', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    const message = String((req.body && (req.body.message || req.body.content)) || '').trim();
    const agent = String((req.body && req.body.agent) || '').trim().slice(0, 60);
    if (!message) {
      return res.status(400).json({ ok: false, error: 'EMPTY_MESSAGE', detail: 'message is required' });
    }
    if (message.length > 8000) {
      return res.status(400).json({ ok: false, error: 'MESSAGE_TOO_LONG', detail: 'message exceeds 8,000 characters' });
    }
    if (!artexUpstream.configured()) {
      return res.status(409).json({
        ok: false,
        error: 'ARTEX_URL_UNSET',
        detail: 'Set ARTEX_URL and ARTEX_TOKEN (or ARTEX_USER/ARTEX_PASSWORD) to send messages to ARTEX.',
      });
    }

    const sent = await artexUpstream.sendTaskMessage(taskId, message, { agent });
    try {
      store.audit('artex.chat', {
        taskId,
        length: message.length,
        ok: Boolean(sent.ok),
        status: sent.status || 0,
        route: sent.route || null,
      });
    } catch (_) { /* audit is best effort */ }

    if (!sent.ok) {
      const code = sent.status >= 400 ? sent.status : 502;
      return res.status(code).json({
        ok: false,
        error: sent.error,
        detail: sent.detail,
        unsupported: Boolean(sent.unsupported),
        route: sent.route || null,
      });
    }

    return res.json({
      ok: true,
      taskId,
      route: sent.route || null,
      messages: sent.messages || [],
      ms: sent.ms || 0,
    });
  }));

  /* Approve or deny a pending ARTEX tool approval gate. */
  app.post('/api/artex/approvals/:id/decision', asyncRoute(async (req, res) => {
    const approvalId = String(req.params.id || '').trim();
    if (!approvalId) return res.status(400).json({ ok: false, error: 'INVALID_APPROVAL_ID' });
    const decision = String((req.body && req.body.decision) || '').toLowerCase();
    const reason = String((req.body && req.body.reason) || '').trim().slice(0, 500);
    if (decision !== 'approve' && decision !== 'deny') {
      return res.status(400).json({ ok: false, error: 'INVALID_DECISION', detail: 'decision must be approve or deny' });
    }
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }

    const decided = await artexUpstream.decideApproval(approvalId, decision, { reason });
    try {
      store.audit('artex.approval', { approvalId, decision, ok: Boolean(decided.ok), status: decided.status || 0 });
    } catch (_) { /* best effort */ }

    if (!decided.ok) {
      return res.status(decided.status >= 400 ? decided.status : 502).json({
        ok: false,
        error: decided.error,
        detail: decided.detail,
        unsupported: Boolean(decided.unsupported),
      });
    }
    return res.json({ ok: true, approvalId, decision, data: decided.data || null });
  }));

  /* -------------------------------------------- Automated ARTEX egress proxy */
  const ALLOWED_NOISE = new Set(['off', 'quiet', 'balanced', 'aggressive']);
  const proxySyncState = {
    autoRotate: false,
    intervalMin: 15,
    timer: null,
    lastSyncedAt: null,
    lastMode: 'off',
    lastProxy: '',
    lastIp: '',
    lastMs: null,
    lastError: null,
    cursor: 0,
  };

  function stopAutoRotate() {
    if (proxySyncState.timer) {
      clearInterval(proxySyncState.timer);
      proxySyncState.timer = null;
    }
    proxySyncState.autoRotate = false;
  }

  function proxyStateSummary() {
    return {
      autoRotate: proxySyncState.autoRotate,
      intervalMin: proxySyncState.intervalMin,
      lastSyncedAt: proxySyncState.lastSyncedAt,
      lastMode: proxySyncState.lastMode,
      lastProxy: proxySyncState.lastProxy || null,
      lastIp: proxySyncState.lastIp || null,
      lastMs: proxySyncState.lastMs,
      lastError: proxySyncState.lastError,
    };
  }

  async function syncArtexProxy({
    mode = 'auto',
    proxy = '',
    ip = '',
    ms = null,
    refresh = false,
    rotate = false,
    skipCheck = false,
    want = 6,
    timeoutMs = 6000,
    noiseProfile = null,
    autoRotate = undefined,
    intervalMin = undefined,
  } = {}) {
    if (!artexUpstream.configured()) {
      return { ok: false, status: 409, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' };
    }
    const normMode = String(mode || 'auto').toLowerCase();
    const noise = noiseProfile !== null && noiseProfile !== undefined && ALLOWED_NOISE.has(String(noiseProfile).toLowerCase())
      ? String(noiseProfile).toLowerCase()
      : null;

    if (normMode === 'off') {
      stopAutoRotate();
      const patch = { global_proxy: '' };
      if (noise) patch.noise_profile = noise;
      const upd = await artexUpstream.updateSettings(patch);
      if (!upd.ok) {
        proxySyncState.lastError = upd.detail || upd.error;
        return { ok: false, status: upd.status >= 400 ? upd.status : 502, error: upd.error, detail: upd.detail };
      }
      proxySyncState.lastMode = 'off';
      proxySyncState.lastProxy = '';
      proxySyncState.lastIp = '';
      proxySyncState.lastMs = null;
      proxySyncState.lastError = null;
      proxySyncState.lastSyncedAt = new Date().toISOString();
      try { store.audit('artex.proxy.clear', { ok: true }); } catch (_) {}
      return { ok: true, mode: 'off', proxy: '', ip: '', ms: null, state: proxyStateSummary() };
    }

    let chosenProxy = '';
    let chosenIp = String(ip || '');
    let chosenMs = ms !== null && ms !== undefined ? Number(ms) : null;
    let poolLive = 0;

    if (normMode === 'manual') {
      const trimmed = String(proxy || '').trim();
      if (!trimmed) {
        return { ok: false, status: 400, error: 'NO_PROXY', detail: 'proxy is required in manual mode' };
      }
      if (!/^(?:https?|socks5h?):\/\/[^/\s]+:\d{2,5}$/i.test(trimmed)) {
        return { ok: false, status: 400, error: 'BAD_PROXY', detail: 'proxy must be http(s):// or socks5://host:port' };
      }
      if (!skipCheck && proxyPool) {
        const chk = await proxyPool.check(trimmed, { timeoutMs: Math.min(Number(timeoutMs) || 6000, 15000) });
        if (!chk.ok) {
          proxySyncState.lastError = chk.error || 'proxy check failed';
          return { ok: false, status: 502, error: 'PROXY_CHECK_FAILED', detail: chk.error || 'proxy did not pass control check' };
        }
        chosenIp = chk.ip || chosenIp;
        chosenMs = chk.ms ?? chosenMs;
      }
      chosenProxy = trimmed;
      poolLive = proxyPool ? proxyPool.summary().live : 1;
    } else if (normMode === 'auto') {
      if (!proxyPool) {
        return { ok: false, status: 500, error: 'PROXY_POOL_UNAVAILABLE', detail: 'proxy pool is not attached' };
      }
      const sum = proxyPool.summary();
      if (refresh || sum.live === 0 || !sum.fresh) {
        await proxyPool.fetchAll({ force: Boolean(refresh) });
        await proxyPool.verify({
          want: Math.max(1, Math.min(Number(want) || 6, 25)),
          timeoutMs: Math.max(2000, Math.min(Number(timeoutMs) || 6000, 15000)),
        });
      }
      const liveList = proxyPool.createPool().all();
      poolLive = liveList.length;
      if (!liveList.length) {
        proxySyncState.lastError = 'no verified live proxy in pool';
        return {
          ok: false,
          status: 502,
          error: 'POOL_EMPTY',
          detail: 'No verified proxy passed the control check; ARTEX was NOT switched to direct.',
        };
      }

      /* Pick fastest (or next on rotate), re-checking cached candidates so ARTEX never gets a dead exit */
      const startIdx = rotate ? ((proxySyncState.cursor + 1) % liveList.length) : 0;
      let picked = null;
      for (let step = 0; step < Math.min(liveList.length, 5); step += 1) {
        const idx = (startIdx + step) % liveList.length;
        const cand = liveList[idx];
        if (!refresh && !skipCheck) {
          const chk = await proxyPool.check(cand.proxy, { timeoutMs: Math.min(Number(timeoutMs) || 6000, 10000) });
          if (!chk.ok) continue;
          picked = { proxy: cand.proxy, ip: chk.ip || cand.ip, ms: chk.ms ?? cand.ms, idx };
          break;
        }
        picked = { proxy: cand.proxy, ip: cand.ip, ms: cand.ms, idx };
        break;
      }
      if (!picked) {
        /* Pool went stale — do one fresh re-scrape + verify before failing closed */
        await proxyPool.fetchAll({ force: true });
        const fresh = await proxyPool.verify({
          want: Math.max(1, Math.min(Number(want) || 6, 25)),
          timeoutMs: Math.max(2000, Math.min(Number(timeoutMs) || 6000, 15000)),
        });
        if (!fresh.ok || !fresh.live || !fresh.live.length) {
          proxySyncState.lastError = 'cached proxies died and re-scrape found no live exit';
          return {
            ok: false,
            status: 502,
            error: 'POOL_EMPTY',
            detail: 'Cached proxies died and re-scrape found no working exit; ARTEX was NOT switched to direct.',
          };
        }
        picked = { proxy: fresh.live[0].proxy, ip: fresh.live[0].ip, ms: fresh.live[0].ms, idx: 0 };
        poolLive = fresh.live.length;
      }

      proxySyncState.cursor = picked.idx;
      chosenProxy = picked.proxy;
      chosenIp = picked.ip || '';
      chosenMs = picked.ms ?? null;
    } else {
      return { ok: false, status: 400, error: 'BAD_MODE', detail: 'mode must be auto, manual, or off' };
    }

    const patch = { global_proxy: chosenProxy };
    if (noise) patch.noise_profile = noise;
    const upd = await artexUpstream.updateSettings(patch);
    if (!upd.ok) {
      proxySyncState.lastError = upd.detail || upd.error;
      return { ok: false, status: upd.status >= 400 ? upd.status : 502, error: upd.error, detail: upd.detail };
    }

    proxySyncState.lastMode = normMode;
    proxySyncState.lastProxy = chosenProxy;
    proxySyncState.lastIp = chosenIp;
    proxySyncState.lastMs = chosenMs;
    proxySyncState.lastError = null;
    proxySyncState.lastSyncedAt = new Date().toISOString();

    if (autoRotate !== undefined) {
      if (autoRotate) {
        const mins = Math.max(5, Math.min(60, Number(intervalMin) || proxySyncState.intervalMin || 15));
        stopAutoRotate();
        proxySyncState.autoRotate = true;
        proxySyncState.intervalMin = mins;
        proxySyncState.timer = setInterval(() => {
          syncArtexProxy({ mode: 'auto', rotate: true }).catch((err) => {
            proxySyncState.lastError = String(err && err.message ? err.message : err).slice(0, 200);
          });
        }, mins * 60 * 1000);
        if (proxySyncState.timer.unref) proxySyncState.timer.unref();
      } else {
        stopAutoRotate();
      }
    }

    try {
      store.audit('artex.proxy.sync', {
        mode: normMode,
        proxy: chosenProxy,
        ip: chosenIp,
        ms: chosenMs,
        autoRotate: proxySyncState.autoRotate,
      });
    } catch (_) {}

    return {
      ok: true,
      mode: normMode,
      proxy: chosenProxy,
      ip: chosenIp,
      ms: chosenMs,
      poolLive,
      warning: 'a public proxy sees every request and response through it — keep off for sensitive authenticated sessions',
      state: proxyStateSummary(),
    };
  }

  app.locals.syncArtexProxy = syncArtexProxy;

  app.get('/api/artex/proxy', asyncRoute(async (req, res) => {
    const pool = proxyPool ? proxyPool.summary() : { candidates: 0, live: 0, fresh: false };
    let artex = null;
    if (artexUpstream.configured()) {
      const s = await artexUpstream.getSettings();
      if (s.ok && s.data) {
        artex = {
          globalProxySet: Boolean(s.data.global_proxy_set),
          noiseProfile: s.data.noise_profile || 'off',
        };
      }
    }
    return res.json({
      ok: true,
      configured: artexUpstream.configured(),
      pool,
      artex,
      state: proxyStateSummary(),
    });
  }));

  app.post('/api/artex/proxy/sync', asyncRoute(async (req, res) => {
    const body = req.body || {};
    const result = await syncArtexProxy({
      mode: body.mode || 'auto',
      proxy: body.proxy || '',
      ip: body.ip || '',
      ms: body.ms,
      refresh: body.refresh === true,
      rotate: body.rotate === true,
      skipCheck: body.skipCheck === true,
      want: body.want,
      timeoutMs: body.timeoutMs,
      noiseProfile: body.noiseProfile,
      autoRotate: body.autoRotate,
      intervalMin: body.intervalMin,
    });
    if (!result.ok) {
      return res.status(result.status || 502).json(result);
    }
    return res.json(result);
  }));
}

module.exports = { registerArtexChatRoutes };
