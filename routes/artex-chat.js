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

const artexFeedback = require('../lib/artex-feedback');
const artexPromote = require('../lib/artex-promote');

function clampMs(raw, fallback, min, max) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function registerArtexChatRoutes(app, {
  artexUpstream,
  artexClient,
  proxyPool = null,
  egressProfiles = null,
  scriptProposals = null,
  store,
  asyncRoute,
  buildBundleForScan,
  makeScopeGateForTarget = null,
  scopeTargets = null,
  assertPublicHost = null,
  isOutOfScope = null,
}) {
  function sanitizeProfileList(data) {
    const arr = Array.isArray(data) ? data : (data && data.profiles) || [];
    return arr.map((p) => ({
      id: p.id !== undefined ? String(p.id) : null,
      name: String(p.name || p.model || 'LLM').slice(0, 80),
      model: String(p.model || '').slice(0, 120),
      format: String(p.format || '').slice(0, 40),
      isDefault: Boolean(p.is_default || p.isDefault || p.active || p.is_active),
      priority: Number(p.priority) || 0,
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
      evidence: f.evidence ? (typeof artexUpstream.scrub === 'function' ? artexUpstream.scrub(typeof f.evidence === 'string' ? f.evidence : JSON.stringify(f.evidence), 4000) : String(f.evidence).slice(0, 4000)) : null,
      ts: f.ts || f.created_at || null,
    }));
  }

  async function hydrateActivityDetails(taskId, activity = [], { maxItems = 24 } = {}) {
    if (!Array.isArray(activity) || !activity.length || typeof artexUpstream.taskActivityDetail !== 'function') {
      return activity;
    }
    /* Always hydrate result/text rows first (so multi-line work summaries are never cut off),
       then hydrate recent untrusted tool_result rows whose summary was only the boundary tag. */
    const priority = [];
    const secondary = [];
    for (let i = activity.length - 1; i >= 0; i -= 1) {
      const item = activity[i];
      if (!item || !item.seq || item.hasDetail) continue;
      if (item.kind === 'result' || item.kind === 'text') {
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

    const [snap, findingsRes, covRes, profRes, agentsRes, modelUsageRes] = await Promise.all([
      fetchTaskSnapshot(taskId, { session, limit: 200 }),
      artexUpstream.taskFindings(taskId),
      artexUpstream.taskCoverage(taskId),
      artexUpstream.listLlmProfiles(),
      artexUpstream.listAgents(),
      typeof artexUpstream.taskModelUsage === 'function' ? artexUpstream.taskModelUsage(taskId) : Promise.resolve({ ok: false }),
    ]);

    if (snap.hardAuthError && !snap.taskRes.ok) {
      return res.status(snap.hardAuthError.status).json({
        ok: false,
        error: snap.hardAuthError.error,
        detail: snap.hardAuthError.detail,
        openUrl: snap.openUrl,
      });
    }

    const modelBreakdown = (modelUsageRes && modelUsageRes.ok && modelUsageRes.data && Array.isArray(modelUsageRes.data.models))
      ? modelUsageRes.data.models.map((m) => ({
        model: String(m.model || 'unknown').slice(0, 100),
        calls: Number(m.calls) || 0,
        inputTokens: Number(m.input_tokens) || 0,
        outputTokens: Number(m.output_tokens) || 0,
        cacheReadTokens: Number(m.cache_read_tokens) || 0,
        cacheWriteTokens: Number(m.cache_write_tokens) || 0,
      }))
      : [];

    return res.json({
      ok: true,
      taskId,
      session,
      task: snap.taskObj,
      outcome: snap.outcome,
      sessions: snap.sessions,
      usage: snap.usage,
      modelBreakdown,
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

  /* Parse ARTEX confirmed facts, discovered in-scope assets, and coverage verdicts
     back into Nexus's `assets` and `target_traits` memory (strictly scope-guarded;
     never writes findings or alters Nexus human reviews). */
  app.post('/api/artex/tasks/:id/learn', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }

    const [taskRes, nodesRes, covRes] = await Promise.all([
      artexUpstream.taskDetail(taskId),
      typeof artexUpstream.taskNodes === 'function' ? artexUpstream.taskNodes(taskId, { kind: 'fact' }) : Promise.resolve({ ok: false }),
      artexUpstream.taskCoverage(taskId),
    ]);
    if (!taskRes.ok && !nodesRes.ok && !covRes.ok) {
      return res.status(502).json({
        ok: false,
        error: taskRes.error || 'ARTEX_UNREACHABLE',
        detail: taskRes.detail || 'Could not read task intelligence from ARTEX',
      });
    }

    const taskObj = taskRes.ok ? ((taskRes.data && (taskRes.data.task || taskRes.data)) || null) : null;
    const link = artexClient.readLinks().find((row) => String(row.taskId) === taskId);
    const bodyTarget = String((req.body && req.body.target) || '').trim().toLowerCase();

    let targetHost = bodyTarget || (link && link.target) || '';
    if (!targetHost && taskObj && taskObj.name) {
      const m = /^Nexus:\s*([a-z0-9.-]+)/i.exec(String(taskObj.name));
      if (m) targetHost = m[1].toLowerCase();
    }
    if (!targetHost && taskObj && taskObj.goal) {
      const m = /authorized target\s+([a-z0-9.-]+)/i.exec(String(taskObj.goal));
      if (m) targetHost = m[1].toLowerCase();
    }
    if (!targetHost) {
      return res.status(400).json({
        ok: false,
        error: 'TARGET_UNKNOWN',
        detail: 'Could not infer target domain from ARTEX task; pass {"target":"example.com"} in request body.',
      });
    }

    const targetRecord = (store && typeof store.getTargetByDomain === 'function')
      ? store.getTargetByDomain(targetHost)
      : null;
    const apex = (targetRecord && targetRecord.apex_domain) || targetHost;
    const allowUrl = typeof makeScopeGateForTarget === 'function'
      ? makeScopeGateForTarget(apex)
      : (rawUrl) => {
        try {
          const h = new URL(String(rawUrl)).hostname.toLowerCase();
          return h === apex || h.endsWith(`.${apex}`);
        } catch (_) {
          return false;
        }
      };

    const feedback = artexFeedback.extractFeedback({
      taskId,
      targetHost: apex,
      nodesData: nodesRes.ok ? nodesRes.data : null,
      coverageData: covRes.ok ? covRes.data : null,
      allowUrl,
    });
    const persisted = artexFeedback.persistFeedback(store, feedback, {
      targetId: targetRecord ? targetRecord.id : null,
    });

    return res.json({
      ok: true,
      taskId,
      target: apex,
      targetId: targetRecord ? targetRecord.id : null,
      learned: {
        factsParsed: feedback.factsParsed,
        coverageParsed: feedback.coverageParsed,
        assetsAdded: persisted.assetsAdded,
        outOfScopeSkipped: feedback.outOfScopeSkipped,
        traitsWritten: persisted.traitsWritten,
        techStack: feedback.techStack,
        architecture: feedback.architecture,
        externalOrigins: feedback.externalOrigins,
        notApplicable: feedback.notApplicable,
        covered: feedback.covered,
      },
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
      profiles: initProfiles,
      agents: initAgents,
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
        const tObj = taskRes.ok ? ((taskRes.data && (taskRes.data.task || taskRes.data)) || null) : null;
        const uRes = await artexUpstream.taskUsage(taskId, tObj);
        if (closed) return;
        const effUsage = uRes.usage || (sessRes && sessRes.total) || null;
        const uJson = JSON.stringify(effUsage);
        if (effUsage && uJson !== lastUsageJson) {
          lastUsageJson = uJson;
          sendEvent('usage', effUsage);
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
              if (item.data.seq && !item.data.hasDetail && (
                item.data.kind === 'result'
                || item.data.kind === 'text'
                || (item.data.kind === 'tool_result' && (item.data.untrusted || !item.data.content))
              )) {
                await hydrateActivityDetails(taskId, [item.data], { maxItems: 1 });
              }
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
  function displayProxySafe(raw) {
    const s = String(raw || '').trim();
    if (!s) return '';
    try {
      const u = new URL(s);
      return `${u.protocol}//${u.hostname}${u.port ? `:${u.port}` : ''}`;
    } catch (_) {
      return s.replace(/\/\/[^/@\s]+@/, '//');
    }
  }
  const proxySyncState = {
    autoRotate: false,
    nonInterrupting: true,
    intervalMin: 15,
    timer: null,
    deferTimer: null,
    nextRotateAt: null,
    deferredReason: null,
    lastSyncedAt: null,
    lastMode: 'off',
    egressClass: 'direct',
    profileId: null,
    profileName: null,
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
    if (proxySyncState.deferTimer) {
      clearTimeout(proxySyncState.deferTimer);
      proxySyncState.deferTimer = null;
    }
    proxySyncState.autoRotate = false;
    proxySyncState.nextRotateAt = null;
    proxySyncState.deferredReason = null;
  }

  async function detectActiveArtexWorkers() {
    if (!artexUpstream || !artexUpstream.configured() || typeof artexUpstream.listTasks !== 'function') {
      return { busy: false, activeWorkers: 0, taskId: null };
    }
    try {
      const tRes = await artexUpstream.listTasks();
      const tasks = (tRes.ok && Array.isArray(tRes.data?.tasks || tRes.data))
        ? (tRes.data.tasks || tRes.data)
        : [];
      const running = tasks.filter((t) => {
        const st = String(t && t.status || '').toLowerCase();
        return st === 'running' || st === 'active' || st === 'in_progress' || st === 'settling';
      });
      if (!running.length) return { busy: false, activeWorkers: 0, taskId: null };
      let activeWorkers = 0;
      let busyTaskId = null;
      for (const t of running.slice(0, 4)) {
        const tid = t.id || t.task_id;
        if (!tid || typeof artexUpstream.taskIntents !== 'function') continue;
        const iRes = await artexUpstream.taskIntents(tid);
        const list = (iRes.ok && Array.isArray(iRes.data?.intents || iRes.data))
          ? (iRes.data.intents || iRes.data)
          : [];
        const liveIntents = list.filter((it) => {
          const st = String(it && it.state || '').toLowerCase();
          return st === 'running' || st === 'in_progress' || st === 'claimed';
        });
        if (liveIntents.length) {
          activeWorkers += liveIntents.length;
          if (!busyTaskId) busyTaskId = String(tid);
        }
      }
      return { busy: activeWorkers > 0, activeWorkers, taskId: busyTaskId };
    } catch (_) {
      return { busy: false, activeWorkers: 0, taskId: null };
    }
  }

  async function runScheduledSafeRotate() {
    if (!proxySyncState.autoRotate) return;
    if (proxySyncState.nonInterrupting) {
      const check = await detectActiveArtexWorkers();
      if (check.busy) {
        proxySyncState.deferredReason = `Waiting for ${check.activeWorkers} active worker(s) on task #${check.taskId} to finish turn (non-interrupting)`;
        proxySyncState.nextRotateAt = new Date(Date.now() + 30_000).toISOString();
        if (proxySyncState.deferTimer) clearTimeout(proxySyncState.deferTimer);
        proxySyncState.deferTimer = setTimeout(() => {
          proxySyncState.deferTimer = null;
          runScheduledSafeRotate().catch(() => {});
        }, 30_000);
        if (proxySyncState.deferTimer.unref) proxySyncState.deferTimer.unref();
        return;
      }
    }
    proxySyncState.deferredReason = null;
    try {
      await syncArtexProxy({ mode: 'auto', rotate: true });
    } catch (err) {
      proxySyncState.lastError = String(err && err.message ? err.message : err).slice(0, 200);
    }
    if (proxySyncState.autoRotate) {
      proxySyncState.nextRotateAt = new Date(Date.now() + proxySyncState.intervalMin * 60 * 1000).toISOString();
    }
  }

  function startAutoRotateTimer(mins, nonInterrupting = true) {
    const clamped = Math.max(5, Math.min(120, Number(mins) || proxySyncState.intervalMin || 15));
    stopAutoRotate();
    proxySyncState.autoRotate = true;
    proxySyncState.nonInterrupting = nonInterrupting !== false;
    proxySyncState.intervalMin = clamped;
    proxySyncState.deferredReason = null;
    proxySyncState.nextRotateAt = new Date(Date.now() + clamped * 60 * 1000).toISOString();
    proxySyncState.timer = setInterval(() => {
      runScheduledSafeRotate().catch((err) => {
        proxySyncState.lastError = String(err && err.message ? err.message : err).slice(0, 200);
      });
    }, clamped * 60 * 1000);
    if (proxySyncState.timer.unref) proxySyncState.timer.unref();
  }

  function proxyStateSummary() {
    return {
      autoRotate: proxySyncState.autoRotate,
      nonInterrupting: proxySyncState.nonInterrupting,
      intervalMin: proxySyncState.intervalMin,
      nextRotateAt: proxySyncState.nextRotateAt,
      deferredReason: proxySyncState.deferredReason,
      lastSyncedAt: proxySyncState.lastSyncedAt,
      lastMode: proxySyncState.lastMode,
      egressClass: proxySyncState.egressClass || 'direct',
      profileId: proxySyncState.profileId || null,
      profileName: proxySyncState.profileName || null,
      lastProxy: proxySyncState.lastProxy || null,
      lastIp: proxySyncState.lastIp || null,
      lastMs: proxySyncState.lastMs,
      lastError: proxySyncState.lastError,
    };
  }

  async function syncArtexProxy({
    mode = 'auto',
    proxy = '',
    profileId = '',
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
    nonInterrupting = undefined,
    timerOnly = false,
  } = {}) {
    if (!artexUpstream.configured()) {
      return { ok: false, status: 409, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' };
    }
    const normMode = String(mode || 'auto').toLowerCase();
    const noise = noiseProfile !== null && noiseProfile !== undefined && ALLOWED_NOISE.has(String(noiseProfile).toLowerCase())
      ? String(noiseProfile).toLowerCase()
      : null;

    /* Allow adjusting the auto-rotate timer without disturbing an active proxy or running workers */
    if (timerOnly) {
      if (autoRotate === false) {
        stopAutoRotate();
      } else if (autoRotate === true || intervalMin !== undefined) {
        startAutoRotateTimer(intervalMin || proxySyncState.intervalMin, nonInterrupting !== undefined ? nonInterrupting : proxySyncState.nonInterrupting);
      }
      return {
        ok: true,
        mode: proxySyncState.lastMode,
        egressClass: proxySyncState.egressClass,
        proxy: proxySyncState.lastProxy,
        ip: proxySyncState.lastIp,
        ms: proxySyncState.lastMs,
        state: proxyStateSummary(),
      };
    }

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
      proxySyncState.egressClass = 'direct';
      proxySyncState.profileId = null;
      proxySyncState.profileName = null;
      proxySyncState.lastProxy = '';
      proxySyncState.lastIp = '';
      proxySyncState.lastMs = null;
      proxySyncState.lastError = null;
      proxySyncState.lastSyncedAt = new Date().toISOString();
      try { store.audit('artex.proxy.clear', { ok: true }); } catch (_) {}
      return { ok: true, mode: 'off', egressClass: 'direct', proxy: '', ip: '', ms: null, state: proxyStateSummary() };
    }

    let chosenProxy = '';
    let chosenDisplay = '';
    let chosenIp = String(ip || '');
    let chosenMs = ms !== null && ms !== undefined ? Number(ms) : null;
    let poolLive = 0;
    let egressClass = 'public';
    let chosenProfileId = null;
    let chosenProfileName = null;

    if (normMode === 'profile') {
      if (!egressProfiles) {
        return { ok: false, status: 500, error: 'EGRESS_PROFILES_UNAVAILABLE', detail: 'egressProfiles module is not attached' };
      }
      const pid = String(profileId || '').trim();
      if (!pid) {
        return { ok: false, status: 400, error: 'PROFILE_ID_REQUIRED', detail: 'profileId is required when mode=profile' };
      }
      const resolved = egressProfiles.resolveProxyUrl(pid);
      if (!resolved.ok) {
        const code = resolved.error === 'PROFILE_NOT_FOUND' ? 404 : 400;
        proxySyncState.lastError = resolved.detail || resolved.error;
        return { ok: false, status: code, error: resolved.error, detail: resolved.detail };
      }
      if (!skipCheck && proxyPool) {
        const chk = await proxyPool.check(resolved.proxyUrl, { timeoutMs: Math.min(Number(timeoutMs) || 8000, 15000) });
        try { egressProfiles.recordCheck(resolved.profile.id, chk); } catch (_) {}
        if (!chk.ok) {
          proxySyncState.lastError = chk.error || 'private profile check failed';
          return {
            ok: false,
            status: 502,
            error: 'PROXY_CHECK_FAILED',
            detail: chk.error || 'Private egress profile did not pass connectivity check; ARTEX was NOT switched to direct.',
          };
        }
        chosenIp = chk.ip || chosenIp;
        chosenMs = chk.ms ?? chosenMs;
      } else if (!chosenIp && resolved.profile.lastCheck && resolved.profile.lastCheck.ok) {
        chosenIp = resolved.profile.lastCheck.ip || '';
        chosenMs = resolved.profile.lastCheck.ms ?? chosenMs;
      }
      chosenProxy = resolved.proxyUrl;
      chosenDisplay = resolved.displayUrl || displayProxySafe(resolved.proxyUrl);
      egressClass = 'private';
      chosenProfileId = resolved.profile.id;
      chosenProfileName = resolved.profile.name;
      /* Private tunnels never run public pool auto-rotation */
      stopAutoRotate();
    } else if (normMode === 'manual') {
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
      chosenDisplay = displayProxySafe(trimmed);
      egressClass = 'manual';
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
      chosenDisplay = displayProxySafe(picked.proxy);
      chosenIp = picked.ip || '';
      chosenMs = picked.ms ?? null;
      egressClass = 'public';
    } else {
      return { ok: false, status: 400, error: 'BAD_MODE', detail: 'mode must be auto, profile, manual, or off' };
    }

    const patch = { global_proxy: chosenProxy };
    if (noise) patch.noise_profile = noise;
    const upd = await artexUpstream.updateSettings(patch);
    if (!upd.ok) {
      proxySyncState.lastError = upd.detail || upd.error;
      return { ok: false, status: upd.status >= 400 ? upd.status : 502, error: upd.error, detail: upd.detail };
    }

    proxySyncState.lastMode = normMode;
    proxySyncState.egressClass = egressClass;
    proxySyncState.profileId = chosenProfileId;
    proxySyncState.profileName = chosenProfileName;
    proxySyncState.lastProxy = chosenDisplay || displayProxySafe(chosenProxy);
    proxySyncState.lastIp = chosenIp;
    proxySyncState.lastMs = chosenMs;
    proxySyncState.lastError = null;
    proxySyncState.lastSyncedAt = new Date().toISOString();

    if (normMode === 'profile') {
      stopAutoRotate();
    } else if (autoRotate !== undefined) {
      if (autoRotate) {
        startAutoRotateTimer(intervalMin, nonInterrupting !== undefined ? nonInterrupting : proxySyncState.nonInterrupting);
      } else {
        stopAutoRotate();
      }
    } else if (proxySyncState.autoRotate) {
      proxySyncState.nextRotateAt = new Date(Date.now() + proxySyncState.intervalMin * 60 * 1000).toISOString();
      proxySyncState.deferredReason = null;
    }

    try {
      store.audit('artex.proxy.sync', {
        mode: normMode,
        egressClass,
        profileId: chosenProfileId,
        profileName: chosenProfileName,
        proxy: proxySyncState.lastProxy,
        ip: chosenIp,
        ms: chosenMs,
        autoRotate: proxySyncState.autoRotate,
      });
    } catch (_) {}

    return {
      ok: true,
      mode: normMode,
      egressClass,
      profileId: chosenProfileId,
      profileName: chosenProfileName,
      proxy: proxySyncState.lastProxy,
      ip: chosenIp,
      ms: chosenMs,
      poolLive,
      warning: egressClass === 'private'
        ? null
        : 'a public proxy sees every request and response through it — keep off for sensitive authenticated sessions',
      state: proxyStateSummary(),
    };
  }

  app.locals.syncArtexProxy = syncArtexProxy;

  app.get('/api/artex/proxy', asyncRoute(async (req, res) => {
    const pool = proxyPool ? proxyPool.summary() : { candidates: 0, live: 0, fresh: false };
    const profiles = egressProfiles ? egressProfiles.list() : [];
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
      egressClass: proxySyncState.egressClass || 'direct',
      pool,
      profiles,
      artex,
      state: proxyStateSummary(),
    });
  }));

  app.post('/api/artex/proxy/sync', asyncRoute(async (req, res) => {
    const body = req.body || {};
    const result = await syncArtexProxy({
      mode: body.mode || 'auto',
      proxy: body.proxy || '',
      profileId: body.profileId || '',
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
      nonInterrupting: body.nonInterrupting,
      timerOnly: body.timerOnly === true,
    });
    if (!result.ok) {
      return res.status(result.status || 502).json(result);
    }
    return res.json(result);
  }));

  /* ---------------- Exploration graph, Broadcast & Continue directly ---------------- */

  function parseGraphNode(n) {
    if (!n || typeof n !== 'object') return null;
    let parsed = null;
    if (typeof n.payload === 'string' && n.payload.trim().startsWith('{')) {
      try { parsed = JSON.parse(n.payload); } catch (_) { parsed = null; }
    } else if (n.payload && typeof n.payload === 'object') {
      parsed = n.payload;
    }
    const rawSummary = (parsed && (parsed.summary || parsed.text || parsed.title || parsed.goal || parsed.description))
      || n.summary
      || n.title
      || (typeof n.payload === 'string' ? n.payload : '')
      || '';
    const summary = artexUpstream.scrub(String(rawSummary || ''), 1200);
    const label = summary.split(/\r?\n/)[0].slice(0, 120) || `${n.type || n.kind || 'node'} #${n.id}`;
    return {
      id: String(n.id),
      type: String(n.type || n.kind || 'fact').toLowerCase(),
      state: String(n.state || '').toLowerCase(),
      origin: String(n.origin || '').slice(0, 80),
      priority: Number(n.priority) || 0,
      ts: n.ts || n.created_at || null,
      vulnclass: parsed && parsed.vulnclass ? String(parsed.vulnclass).slice(0, 100) : null,
      severity: parsed && parsed.severity ? String(parsed.severity).slice(0, 32) : null,
      label,
      summary,
      blockedReason: n.blocked_reason ? artexUpstream.scrub(String(n.blocked_reason), 300) : null,
    };
  }

  app.get('/api/artex/tasks/:id/graph', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const gRes = await artexUpstream.taskGraph(taskId);
    if (!gRes.ok) {
      return res.status(gRes.status >= 400 ? gRes.status : 502).json({
        ok: false,
        error: gRes.error || 'GRAPH_FAILED',
        detail: gRes.detail || 'Could not load ARTEX exploration graph',
      });
    }
    const rawNodes = Array.isArray(gRes.data?.nodes) ? gRes.data.nodes : [];
    const rawEdges = Array.isArray(gRes.data?.edges) ? gRes.data.edges : [];
    const nodes = rawNodes.map(parseGraphNode).filter(Boolean);
    const edges = rawEdges.map((e) => ({
      src: String(e.src ?? e.from ?? ''),
      dst: String(e.dst ?? e.to ?? ''),
      rel: String(e.rel || e.kind || 'links'),
    })).filter((e) => e.src && e.dst);
    return res.json({ ok: true, taskId, nodes, edges });
  }));

  app.get('/api/artex/tasks/:id/broadcast', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const bRes = await artexUpstream.taskBroadcast(taskId, {
      page: req.query.page,
      size: req.query.size || 30,
      kind: req.query.kind || '',
      state: req.query.state || '',
      q: req.query.q || '',
      order: req.query.order || 'desc',
    });
    if (!bRes.ok) {
      return res.status(bRes.status >= 400 ? bRes.status : 502).json({
        ok: false,
        error: bRes.error || 'BROADCAST_FAILED',
        detail: bRes.detail || 'Could not load ARTEX broadcast board',
      });
    }
    const data = bRes.data || {};
    const items = (Array.isArray(data.items) ? data.items : []).map(parseGraphNode).filter(Boolean);
    const refs = {};
    if (data.refs && typeof data.refs === 'object') {
      for (const [k, v] of Object.entries(data.refs)) {
        const parsed = parseGraphNode(v);
        if (parsed) refs[String(k)] = parsed;
      }
    }
    const edges = (Array.isArray(data.edges) ? data.edges : []).map((e) => ({
      src: String(e.src ?? e.from ?? ''),
      dst: String(e.dst ?? e.to ?? ''),
      rel: String(e.rel || e.kind || 'links'),
    })).filter((e) => e.src && e.dst);
    const assets = (data.assets && typeof data.assets === 'object') ? data.assets : {};
    return res.json({
      ok: true,
      taskId,
      items,
      total: Number(data.total) || items.length,
      page: Number(data.page) || 1,
      size: Number(data.size) || 30,
      edges,
      refs,
      assets,
    });
  }));

  app.post('/api/artex/tasks/:id/intents/:iid/rerun', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    const intentId = String(req.params.iid || '').trim();
    if (!taskId || !intentId) return res.status(400).json({ ok: false, error: 'INVALID_ID' });
    if (!artexUpstream.configured()) return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET' });
    const r = await artexUpstream.rerunIntent(taskId, intentId);
    if (!r.ok) {
      return res.status(r.status >= 400 ? r.status : 502).json({ ok: false, error: r.error, detail: r.detail });
    }
    try { store.audit('artex.intent.rerun', { taskId, intentId }); } catch (_) {}
    return res.json({ ok: true, taskId, intentId, result: r.data || {} });
  }));

  /* Smart 1-click "Continue directly" when a task is interrupted, paused,
     timed out, or has blocked/exhausted intents. Revives the task IN PLACE
     whenever possible (preserving the full knowledge graph), or spawns a
     linked continuation task inheriting source_task_ids=[taskId] with fresh budget. */
  app.post('/api/artex/tasks/:id/continue', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const body = req.body || {};
    const preferFollowUp = body.asFollowUp === true;
    const timeoutSeconds = Math.max(1800, Math.min(86400, Number(body.timeoutSeconds) || Number(process.env.ARTEX_TASK_TIMEOUT_SECONDS) || 14400));

    const [tRes, iRes] = await Promise.all([
      artexUpstream.taskDetail(taskId),
      artexUpstream.taskIntents(taskId),
    ]);
    if (!tRes.ok) {
      return res.status(tRes.status >= 400 ? tRes.status : 502).json({
        ok: false,
        error: tRes.error || 'TASK_NOT_FOUND',
        detail: tRes.detail || `Could not inspect ARTEX task #${taskId}`,
      });
    }
    const taskObj = (tRes.data && (tRes.data.task || tRes.data)) || {};
    const status = String(taskObj.status || '').toLowerCase();
    const intents = (iRes.ok && Array.isArray(iRes.data?.intents || iRes.data))
      ? (iRes.data.intents || iRes.data)
      : [];

    /* 1. If paused, resume directly */
    if (!preferFollowUp && status === 'paused') {
      if (typeof artexUpstream.ensureTaskRotation === 'function') {
        try { await artexUpstream.ensureTaskRotation(taskId); } catch (_) {}
      }
      const resumed = await artexUpstream.controlTask(taskId, 'resume');
      if (resumed.ok) {
        try { store.audit('artex.task.continue', { taskId, mode: 'resumed' }); } catch (_) {}
        return res.json({
          ok: true,
          taskId,
          continuedTaskId: taskId,
          mode: 'resumed',
          reopenedCount: 0,
          detail: `Resumed paused ARTEX task #${taskId}.`,
        });
      }
    }

    /* 2. If blocked intents exist, batch-rerun them (revives task in place) */
    const blocked = intents.filter((it) => String(it.state || '').toLowerCase() === 'blocked');
    if (!preferFollowUp && blocked.length) {
      if (typeof artexUpstream.ensureTaskRotation === 'function') {
        try { await artexUpstream.ensureTaskRotation(taskId); } catch (_) {}
      }
      const rr = await artexUpstream.rerunBlockedIntents(taskId);
      if (rr.ok && (rr.data?.reopened || 0) > 0) {
        try { store.audit('artex.task.continue', { taskId, mode: 'rerun-blocked', reopened: rr.data.reopened }); } catch (_) {}
        return res.json({
          ok: true,
          taskId,
          continuedTaskId: taskId,
          mode: 'rerun-blocked',
          reopenedCount: rr.data.reopened,
          detail: `Reopened ${rr.data.reopened} blocked intent(s) and revived task #${taskId} in place.`,
        });
      }
    }

    /* 3. If paused, exhausted, stopped, or blocked intents exist (e.g. a worker
          called ask_operator or hit a timeout), reopen up to the latest 3 IN PLACE
          so the active task never disappears or spawns a colliding duplicate. */
    const rerunnable = intents
      .filter((it) => ['paused', 'exhausted', 'stopped', 'blocked'].includes(String(it.state || '').toLowerCase()))
      .sort((a, b) => Number(b.id || 0) - Number(a.id || 0))
      .slice(0, 3);
    if (!preferFollowUp && rerunnable.length) {
      if (typeof artexUpstream.ensureTaskRotation === 'function') {
        try { await artexUpstream.ensureTaskRotation(taskId); } catch (_) {}
      }
      let reopenedCount = 0;
      let lastErr = null;
      for (const it of rerunnable) {
        const rr = await artexUpstream.rerunIntent(taskId, it.id);
        if (rr.ok) reopenedCount += 1;
        else lastErr = rr.detail || rr.error;
      }
      if (reopenedCount > 0) {
        try { store.audit('artex.task.continue', { taskId, mode: 'rerun-in-place', reopened: reopenedCount }); } catch (_) {}
        return res.json({
          ok: true,
          taskId,
          continuedTaskId: taskId,
          mode: 'rerun-in-place',
          reopenedCount,
          detail: `Reopened ${reopenedCount} paused/interrupted intent(s) on task #${taskId} in place (same task & terminal kept).`,
        });
      }
      if (lastErr && (status === 'running' || status === 'created')) {
        return res.json({
          ok: true,
          taskId,
          continuedTaskId: taskId,
          mode: 'already-running',
          reopenedCount: 0,
          detail: `Task #${taskId} is already active — keeping live stream attached.`,
        });
      }
    }

    /* 3b. Never spawn a colliding duplicate task when the current task is still
           actively running (ARTEX uses status='created' or 'running' for live tasks)
           unless the operator explicitly clicked "Fresh 4h continuation" (asFollowUp). */
    const hasActiveIntents = intents.some((it) => ['open', 'running', 'in_progress', 'claimed'].includes(String(it.state || '').toLowerCase()));
    if (!preferFollowUp && (status === 'running' || status === 'created' || hasActiveIntents)) {
      return res.json({
        ok: true,
        taskId,
        continuedTaskId: taskId,
        mode: 'already-running',
        reopenedCount: 0,
        detail: `Task #${taskId} is already active (${status || 'running'}) — keeping the live terminal attached without spawning a duplicate task.`,
      });
    }

    /* 4. Linked continuation task (only for terminal/stopped tasks or explicit asFollowUp).
          Pause the previous running task first so two tasks do not collide on the target. */
    if (status === 'running' || status === 'created') {
      try { await artexUpstream.controlTask(taskId, 'pause'); } catch (_) {}
    }
    const baseName = String(taskObj.name || `Task #${taskId}`).replace(/\s*\(cont(?:\.\s*\d+)?\)\s*$/i, '').trim();
    const created = await artexUpstream.createTask({
      name: `${baseName} (cont.)`,
      description: String(taskObj.description || `Continuation of ARTEX task #${taskId}`),
      goal: String(taskObj.goal || `Continue the investigation from task #${taskId}, building on all inherited facts, assets, and coverage without repeating finished dead-ends.`),
      timeoutSeconds,
      sourceTaskIds: [taskId],
    });
    if (!created.ok) {
      return res.status(created.status >= 400 ? created.status : 502).json({
        ok: false,
        error: created.error || 'CONTINUE_FAILED',
        detail: created.detail || 'Could not continue ARTEX task',
      });
    }
    const newTaskObj = (created.data && (created.data.task || created.data)) || {};
    const newTaskId = String(newTaskObj.id || newTaskObj.task_id || '');
    if (newTaskId && typeof artexUpstream.ensureTaskRotation === 'function') {
      try { await artexUpstream.ensureTaskRotation(newTaskId, { parentTaskId: taskId }); } catch (_) {}
    }
    try { store.audit('artex.task.continue', { taskId, continuedTaskId: newTaskId, mode: 'linked-continuation' }); } catch (_) {}
    return res.status(201).json({
      ok: true,
      taskId,
      continuedTaskId: newTaskId,
      mode: 'linked-continuation',
      reopenedCount: 0,
      task: newTaskObj,
      detail: `Created linked continuation task #${newTaskId} inheriting the full graph from #${taskId} (${Math.round(timeoutSeconds / 3600)}h budget).`,
    });
  }));

  /* Staged ARTEX script improvement proposals (operator review queue). */
  app.get('/api/artex/script-proposals', (req, res) => {
    if (!scriptProposals) return res.json({ ok: true, count: 0, proposals: [] });
    const rows = scriptProposals.list({
      status: req.query.status || '',
      scriptId: req.query.scriptId || '',
      limit: req.query.limit || 50,
    });
    return res.json({ ok: true, count: rows.length, proposals: rows });
  });

  app.patch('/api/artex/script-proposals/:id', (req, res) => {
    if (!scriptProposals) return res.status(503).json({ ok: false, error: 'PROPOSALS_UNAVAILABLE' });
    const body = req.body || {};
    const updated = scriptProposals.review(req.params.id, {
      status: body.status,
      note: body.note || '',
    });
    if (!updated.ok) {
      const code = updated.error === 'PROPOSAL_NOT_FOUND' ? 404 : 400;
      return res.status(code).json({ ok: false, error: updated.error, detail: updated.detail });
    }
    try {
      store.audit('artex.script_proposal.review', {
        proposalId: updated.proposal.id,
        scriptId: updated.proposal.scriptId,
        status: updated.proposal.status,
      });
    } catch (_) {}
    return res.json({ ok: true, proposal: updated.proposal });
  });

  /* Update a task's ordered LLM profile chain and multi-LLM worker rotation flag. */
  app.put('/api/artex/tasks/:id/llm', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const body = req.body || {};
    const rawIds = Array.isArray(body.llmProfileIds)
      ? body.llmProfileIds
      : (Array.isArray(body.llm_profile_ids) ? body.llm_profile_ids : []);
    const ids = [...new Set(rawIds.map((n) => Number(n)).filter((n) => Number.isInteger(n) && n > 0))].slice(0, 8);
    if (!ids.length) {
      return res.status(400).json({ ok: false, error: 'INVALID_PROFILES', detail: 'llmProfileIds must contain at least one positive profile id' });
    }
    const rotate = Boolean(body.llmRotate ?? body.llm_rotate) && ids.length >= 2;
    const upd = await artexUpstream.setTaskLlm(taskId, { llmProfileIds: ids, llmRotate: rotate });
    try {
      store.audit('artex.task.llm', { taskId, llmProfileIds: ids, llmRotate: rotate, ok: Boolean(upd.ok), status: upd.status || 0 });
    } catch (_) {}
    if (!upd.ok) {
      return res.status(upd.status >= 400 ? upd.status : 502).json({
        ok: false,
        error: upd.error,
        detail: upd.detail,
      });
    }
    return res.json({ ok: true, taskId, llmProfileIds: ids, llmRotate: rotate, data: upd.data || null });
  }));

  /* --------------- Phase 2: Findings refresh, traffic & Proof Lab promotion */

  async function resolveArtexFinding(taskId, findingId) {
    if (typeof artexUpstream.findingDetail === 'function') {
      const det = await artexUpstream.findingDetail(findingId);
      if (det.ok && det.data) {
        const obj = det.data.finding || det.data;
        if (obj && typeof obj === 'object' && (obj.id !== undefined || obj.name || obj.title)) {
          return { ok: true, finding: obj };
        }
      }
    }
    const listRes = await artexUpstream.taskFindings(taskId);
    if (!listRes.ok) {
      return {
        ok: false,
        status: listRes.status >= 400 ? listRes.status : 502,
        error: listRes.error || 'FINDINGS_UNAVAILABLE',
        detail: listRes.detail || 'Could not load ARTEX findings for task',
      };
    }
    const arr = Array.isArray(listRes.data) ? listRes.data : (listRes.data && listRes.data.findings) || [];
    const hit = arr.find((f) => String(f.id || f.finding_id || '') === String(findingId));
    if (!hit) {
      return { ok: false, status: 404, error: 'ARTEX_FINDING_NOT_FOUND', detail: `ARTEX finding #${findingId} not found on task #${taskId}` };
    }
    return { ok: true, finding: hit };
  }

  app.get('/api/artex/tasks/:id/findings', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const fRes = await artexUpstream.taskFindings(taskId);
    if (!fRes.ok) {
      return res.status(fRes.status >= 400 ? fRes.status : 502).json({
        ok: false,
        error: fRes.error || 'FINDINGS_FAILED',
        detail: fRes.detail || 'Could not load ARTEX findings',
      });
    }
    const findings = sanitizeFindingList(fRes.data);
    return res.json({ ok: true, taskId, count: findings.length, findings });
  }));

  app.get('/api/artex/tasks/:id/findings/:findingId/traffic', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    const findingId = String(req.params.findingId || '').trim();
    if (!taskId || !findingId) return res.status(400).json({ ok: false, error: 'INVALID_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const trafficRes = typeof artexUpstream.findingTraffic === 'function'
      ? await artexUpstream.findingTraffic(findingId)
      : { ok: false, status: 404, data: null };
    const trafficData = trafficRes.ok ? trafficRes.data : null;
    const exchanges = artexPromote.scrubTrafficPreview(trafficData);
    const replayDraft = artexPromote.extractReplayDraft(trafficData, {});
    return res.json({
      ok: true,
      taskId,
      findingId,
      available: Boolean(trafficRes.ok && exchanges.length),
      exchanges,
      replayDraft,
    });
  }));

  app.post('/api/artex/tasks/:id/findings/:findingId/promote', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    const findingId = String(req.params.findingId || '').trim();
    if (!taskId || !findingId) return res.status(400).json({ ok: false, error: 'INVALID_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }

    const body = req.body || {};
    const forceConflict = body.forceConflict === true;

    const [findingRes, trafficRes] = await Promise.all([
      resolveArtexFinding(taskId, findingId),
      typeof artexUpstream.findingTraffic === 'function'
        ? artexUpstream.findingTraffic(findingId).catch(() => ({ ok: false, data: null }))
        : Promise.resolve({ ok: false, data: null }),
    ]);

    if (!findingRes.ok) {
      return res.status(findingRes.status || 502).json({
        ok: false,
        error: findingRes.error,
        detail: findingRes.detail,
      });
    }

    const artexFinding = findingRes.finding;
    const trafficData = trafficRes && trafficRes.ok ? trafficRes.data : null;
    const endpoint = artexPromote.extractEndpointFromFinding(artexFinding, trafficData);

    /* Fail-closed scope & SSRF firewall: never import out-of-scope or private-CIDR URLs */
    let parsedUrl = null;
    try {
      parsedUrl = new URL(endpoint);
    } catch (_) {
      parsedUrl = null;
    }
    if (!parsedUrl || !['http:', 'https:'].includes(parsedUrl.protocol)) {
      return res.status(403).json({
        ok: false,
        error: 'OUT_OF_SCOPE',
        detail: `ARTEX finding endpoint "${endpoint || '(missing)'}" is not a valid http(s) URL`,
      });
    }
    const host = parsedUrl.hostname.toLowerCase();
    if (typeof isOutOfScope === 'function' && isOutOfScope(host)) {
      try { store.audit('artex.finding.promote.rejected', { taskId, findingId, host, code: 'OUT_OF_SCOPE' }); } catch (_) {}
      return res.status(403).json({
        ok: false,
        error: 'OUT_OF_SCOPE',
        detail: `Host ${host} is in Nexus's out-of-scope exclusion list`,
      });
    }
    if (scopeTargets && typeof scopeTargets.allows === 'function') {
      const sc = scopeTargets.allows(parsedUrl.toString());
      if (!sc.ok) {
        try { store.audit('artex.finding.promote.rejected', { taskId, findingId, host, code: 'OUT_OF_SCOPE', reason: sc.reason }); } catch (_) {}
        return res.status(403).json({
          ok: false,
          error: 'OUT_OF_SCOPE',
          detail: sc.reason || `${parsedUrl.toString()} is outside the imported program scope`,
        });
      }
    }
    if (typeof assertPublicHost === 'function') {
      const pub = await assertPublicHost(host);
      if (!pub.ok) {
        try { store.audit('artex.finding.promote.rejected', { taskId, findingId, host, code: 'OUT_OF_SCOPE', reason: pub.reason }); } catch (_) {}
        return res.status(403).json({
          ok: false,
          error: 'OUT_OF_SCOPE',
          detail: pub.reason || `Host ${host} resolves to a blocked private/internal address`,
        });
      }
    }

    /* Resolve linked scan & target */
    const links = artexClient.readLinks();
    const link = links.find((row) => String(row.taskId) === taskId) || null;
    const scanId = String(body.scanId || (link && link.scanId) || '').trim() || null;
    let targetRecord = null;
    if (scanId) {
      const scan = store.getScan(scanId);
      if (scan && scan.target_id) targetRecord = store.getTarget(scan.target_id);
    }
    if (!targetRecord) {
      targetRecord = store.getTargetByDomain(host);
      if (!targetRecord) {
        const parts = host.split('.');
        if (parts.length > 2) {
          targetRecord = store.getTargetByDomain(parts.slice(-2).join('.'));
        }
      }
    }
    if (!targetRecord) {
      try {
        targetRecord = store.createTarget({ apexDomain: host });
      } catch (_) {
        targetRecord = store.getTargetByDomain(host);
      }
    }
    if (!targetRecord) {
      return res.status(404).json({ ok: false, error: 'TARGET_NOT_FOUND', detail: `Could not resolve Nexus target for ${host}` });
    }

    const nexusFindings = scanId
      ? [...store.allFindingsForScan(scanId), ...store.allFindings(500).filter((f) => Number(f.target_id) === Number(targetRecord.id))]
      : store.allFindings(500).filter((f) => Number(f.target_id) === Number(targetRecord.id));
    /* De-duplicate combined array by finding id */
    const seenIds = new Set();
    const uniqueNexus = nexusFindings.filter((f) => {
      if (!f || seenIds.has(f.id)) return false;
      seenIds.add(f.id);
      return true;
    });

    const plan = artexPromote.planPromotion({
      nexusFindings: uniqueNexus,
      artexFinding: { ...artexFinding, endpoint: parsedUrl.toString() },
      taskId,
      forceConflict,
    });

    const normalized = artexPromote.normalizeArtexFindingForNexus(
      { ...artexFinding, endpoint: parsedUrl.toString() },
      {
        taskId,
        scanId,
        traffic: trafficData,
        conflictOverride: plan.conflictOverride === true,
        conflictingFindingId: plan.conflictingFinding ? plan.conflictingFinding.id : null,
      },
    );

    if (plan.action === 'conflict') {
      const cf = plan.conflictingFinding;
      try {
        store.audit('artex.finding.promote.conflict', {
          taskId,
          findingId,
          conflictingFindingId: cf.id,
          key: plan.key,
        });
      } catch (_) {}
      return res.status(409).json({
        ok: false,
        error: 'CONFLICT_REFUTED',
        detail: plan.detail,
        conflictingFinding: {
          id: cf.id,
          title: cf.title,
          endpoint: cf.endpoint,
          technical_assessment: cf.technical_assessment || 'refuted',
          reporting_disposition: cf.reporting_disposition || 'not_assessed',
          review_reason: cf.review_reason || null,
          triage: cf.triage || null,
        },
        replayDraft: normalized.replayDraft,
      });
    }

    if (plan.action === 'existing') {
      try {
        store.audit('artex.finding.promote.existing', {
          taskId,
          findingId,
          nexusFindingId: plan.existingFinding.id,
          key: plan.key,
        });
      } catch (_) {}
      return res.status(200).json({
        ok: true,
        created: false,
        finding: plan.existingFinding,
        replayDraft: normalized.replayDraft,
      });
    }

    /* Insert strictly as an UNVERIFIED, UNREVIEWED candidate (never reportable until proven in Proof Lab!) */
    const inserted = store.addFinding({
      targetId: targetRecord.id,
      scanId,
      severity: normalized.severity,
      title: normalized.title,
      endpoint: normalized.endpoint,
      verified: false,
      rawProof: normalized.rawProof,
      templateId: normalized.templateId,
      tags: normalized.tags,
      confidence: null,
      triage: null,
    });
    let fullRow = (inserted && inserted.id && store.getFinding(inserted.id)) || inserted;
    if (fullRow && fullRow.id && inserted && inserted.created !== false && typeof store.setReview === 'function') {
      try {
        fullRow = store.setReview(fullRow.id, {
          technical_assessment: 'unreviewed',
          reporting_disposition: 'not_assessed',
          reason: plan.conflictOverride && plan.conflictingFinding
            ? `Promoted from ARTEX task #${taskId} finding #${findingId} (explicit override of refuted #${plan.conflictingFinding.id})`
            : `Promoted from ARTEX task #${taskId} finding #${findingId}`,
          reviewer: 'artex-promote',
        });
      } catch (_) { /* keep row even if review history write fails */ }
    }
    try {
      store.audit('artex.finding.promote', {
        taskId,
        artexFindingId: findingId,
        nexusFindingId: fullRow && fullRow.id,
        targetId: targetRecord.id,
        scanId,
        conflictOverride: plan.conflictOverride === true,
      });
    } catch (_) {}

    return res.status(inserted && inserted.created === false ? 200 : 201).json({
      ok: true,
      created: inserted ? inserted.created !== false : true,
      finding: fullRow,
      replayDraft: normalized.replayDraft,
    });
  }));
}

module.exports = { registerArtexChatRoutes };
