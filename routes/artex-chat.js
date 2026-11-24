'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX chat terminal, live SSE relay & approval proxy routes
 * ---------------------------------------------------------------------------
 * Kept in its own route module rather than appending to server.js.
 *
 * Security & contract rules:
 *   - Mounted behind server.js's rate limiter and X-Nexus-Token auth middleware.
 *   - ARTEX_TOKEN and login credentials remain in server memory only.
 *   - Every upstream ARTEX route is treated as unstable: a 404/405/501 disables
 *     only that sub-panel (chat, activity, usage, SSE or approvals) with its
 *     exact HTTP status, never crashing the page.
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
  store,
  asyncRoute,
  buildBundleForScan,
}) {
  async function fetchTaskSnapshot(taskId) {
    const [taskRes, msgRes, appRes, actRes] = await Promise.all([
      artexUpstream.taskDetail(taskId),
      artexUpstream.taskMessages(taskId),
      artexUpstream.taskApprovals(taskId),
      artexUpstream.taskActivity(taskId),
    ]);

    const taskObj = taskRes.ok
      ? ((taskRes.data && (taskRes.data.task || taskRes.data)) || null)
      : null;

    const usageRes = await artexUpstream.taskUsage(taskId, taskObj);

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
      messages: msgRes.messages || [],
      activity: actRes.activity || [],
      usage: usageRes.usage || null,
      approvals: (appRes.approvals || []).filter((a) => a.status === 'pending' || a.status === 'waiting'),
      openUrl: artexUpstream.openTaskUrl(taskId),
      errors: Object.keys(errors).length ? errors : null,
      hardAuthError: hardAuthError || null,
    };
  }

  function scrubPayload(obj) {
    const raw = JSON.stringify(obj);
    return typeof artexUpstream.scrub === 'function' ? artexUpstream.scrub(raw, 64_000) : raw;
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

  /* Read task status, chat transcript, activity, token usage, and pending approvals in one call.
     Per-card degradation: missing approvals/usage/activity route never hides chat history. */
  app.get('/api/artex/tasks/:id/chat', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({
        ok: false,
        error: 'ARTEX_URL_UNSET',
        detail: 'Set ARTEX_URL and ARTEX_TOKEN (or ARTEX_USER/ARTEX_PASSWORD) to connect the ARTEX chat terminal.',
      });
    }

    const snap = await fetchTaskSnapshot(taskId);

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
      messages: snap.messages,
      activity: snap.activity,
      usage: snap.usage,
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

  /* Live SSE stream for an ARTEX task: proxies upstream ARTEX SSE frames in real time
     (messages, streaming deltas, tool activity, approvals, live token usage) and falls
     back seamlessly to bounded server-side polling when the ARTEX build has no SSE route. */
  app.get('/api/artex/tasks/:id/stream', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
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

    const snap = await fetchTaskSnapshot(taskId);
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
      mode,
      sseRoute: upstreamStream.ok ? upstreamStream.route : null,
      task: snap.taskObj,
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
          const next = await fetchTaskSnapshot(taskId);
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

    /* Periodic telemetry sync while SSE is active so live token usage and pending
       approvals stay fresh even if ARTEX's SSE channel only emits chat/activity frames. */
    let usageInFlight = false;
    usageTimer = setInterval(async () => {
      if (closed || usageInFlight) return;
      if (Date.now() - lastUsageEventAt < usageIntervalMs * 0.8) return;
      usageInFlight = true;
      try {
        const [taskRes, appRes] = await Promise.all([
          artexUpstream.taskDetail(taskId),
          artexUpstream.taskApprovals(taskId),
        ]);
        const tObj = taskRes.ok ? ((taskRes.data && (taskRes.data.task || taskRes.data)) || null) : null;
        const uRes = await artexUpstream.taskUsage(taskId, tObj);
        if (closed) return;
        const uJson = JSON.stringify(uRes.usage || null);
        if (uRes.usage && uJson !== lastUsageJson) {
          lastUsageJson = uJson;
          sendEvent('usage', uRes.usage);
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
}

module.exports = { registerArtexChatRoutes };
