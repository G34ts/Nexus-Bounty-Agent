'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX live workspace, chat, approvals & sub-route coordinator
 * ---------------------------------------------------------------------------
 * Delegates SSE streaming (routes/artex-stream.js), egress proxy sync
 * (routes/artex-proxy.js), and Proof Lab promotion (routes/artex-promote.js)
 * while keeping server.js wiring to a single registerArtexChatRoutes() call.
 */

const artexFeedback = require('../lib/artex-feedback');
const { buildConcludePrompt, DEFAULT_CONCLUDE_GRACE_MS } = require('../lib/artex-watchdog');
const { generatePlaybooks } = require('../lib/attack-playbooks');
const { importSurface } = require('../lib/surface-import');
const { createStreamHelpers, registerArtexStreamRoutes } = require('./artex-stream');
const { registerArtexProxyRoutes } = require('./artex-proxy');
const { registerArtexPromoteRoutes } = require('./artex-promote');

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

  const streamHelpers = createStreamHelpers({ artexUpstream, artexClient });
  const { fetchTaskSnapshot } = streamHelpers;

  registerArtexStreamRoutes(app, {
    artexUpstream,
    artexClient,
    asyncRoute,
    sanitizeProfileList,
    sanitizeAgentList,
    sanitizeFindingList,
    helpers: streamHelpers,
  });

  registerArtexProxyRoutes(app, {
    artexUpstream,
    proxyPool,
    egressProfiles,
    store,
    asyncRoute,
  });

  registerArtexPromoteRoutes(app, {
    artexUpstream,
    artexClient,
    store,
    asyncRoute,
    scopeTargets,
    assertPublicHost,
    isOutOfScope,
    sanitizeFindingList,
  });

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

  /* Zero-token deterministic Attack Playbooks & A->B Chain Hypotheses derived
     from a scan's mined surface & active program exclusions, ready to inject
     into ARTEX as one-click live Hints so low-cost models stay laser-focused. */
  app.get('/api/artex/playbooks', asyncRoute(async (req, res) => {
    let scanId = String(req.query.scanId || '').trim();
    const taskId = String(req.query.taskId || '').trim();
    if (!scanId && taskId) {
      const link = artexClient.readLinks().find((row) => String(row.taskId) === taskId);
      if (link && link.scanId) scanId = String(link.scanId);
    }
    if (!scanId && store && typeof store.listScans === 'function') {
      const recent = store.listScans(1);
      if (recent && recent[0] && recent[0].id) scanId = String(recent[0].id);
    }
    if (!scanId) {
      return res.status(400).json({ ok: false, error: 'SCAN_ID_REQUIRED', detail: 'Select a completed scan first.' });
    }
    const bundle = await buildBundleForScan(scanId, 'auth-bola');
    if (!bundle) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
    const generated = generatePlaybooks(bundle);
    return res.json({ ok: true, taskId: taskId || null, ...generated });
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
      operatorRequests: snap.operatorRequests || [],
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
      operatorRequests: snap.operatorRequests || [],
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

  /* Send one operator prompt to an ARTEX task (Main Agent) OR directly to a specific
     worker intent (`session: "intent:<id>"` or `intentId`), waking paused `ask_operator` workers. */
  app.post('/api/artex/tasks/:id/chat', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    const message = String((req.body && (req.body.message || req.body.content)) || '').trim();
    const agent = String((req.body && req.body.agent) || '').trim().slice(0, 60);
    const session = String((req.body && req.body.session) || '').trim().slice(0, 80);
    const rawIntentId = String((req.body && req.body.intentId) || '').trim();
    const intentMatch = /^intent:(\d+)$/i.exec(session);
    const targetIntentId = rawIntentId.replace(/^intent:/i, '') || (intentMatch ? intentMatch[1] : '');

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

    let sent;
    let deliveredTo = 'main:0';
    if (targetIntentId && /^\d+$/.test(targetIntentId) && typeof artexUpstream.sendIntentMessage === 'function') {
      sent = await artexUpstream.sendIntentMessage(taskId, targetIntentId, message);
      deliveredTo = `intent:${targetIntentId}`;
    } else {
      sent = await artexUpstream.sendTaskMessage(taskId, message, { agent });
    }
    try {
      store.audit('artex.chat', {
        taskId,
        deliveredTo,
        length: message.length,
        ok: Boolean(sent.ok),
        status: sent.status || 0,
        route: sent.route || (deliveredTo.startsWith('intent:') ? `/api/tasks/${taskId}/intents/${targetIntentId}/messages` : null),
      });
    } catch (_) { /* audit is best effort */ }

    if (!sent.ok) {
      const code = sent.status >= 400 ? sent.status : 502;
      return res.status(code).json({
        ok: false,
        error: sent.error,
        detail: sent.detail,
        deliveredTo,
        unsupported: Boolean(sent.unsupported),
        route: sent.route || null,
      });
    }

    return res.json({
      ok: true,
      taskId,
      deliveredTo,
      route: sent.route || (deliveredTo.startsWith('intent:') ? `/api/tasks/${taskId}/intents/${targetIntentId}/messages` : null),
      messages: sent.messages || [],
      ms: sent.ms || 0,
    });
  }));

  /* Approve, always-allow, or deny a pending ARTEX tool approval gate. */
  app.post('/api/artex/approvals/:id/decision', asyncRoute(async (req, res) => {
    const approvalId = String(req.params.id || '').trim();
    if (!approvalId) return res.status(400).json({ ok: false, error: 'INVALID_APPROVAL_ID' });
    const rawDecision = String((req.body && req.body.decision) || '').toLowerCase().trim();
    const reason = String((req.body && req.body.reason) || '').trim().slice(0, 500);
    const valid = new Set(['approve', 'allow', 'allowed', 'always-allow', 'always_allow', 'deny', 'denied']);
    if (!valid.has(rawDecision)) {
      return res.status(400).json({
        ok: false,
        error: 'INVALID_DECISION',
        detail: 'decision must be approve, always-allow, or deny',
      });
    }
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }

    const decided = await artexUpstream.decideApproval(approvalId, rawDecision, { reason });
    try {
      store.audit('artex.approval', { approvalId, decision: rawDecision, ok: Boolean(decided.ok), status: decided.status || 0 });
    } catch (_) { /* best effort */ }

    if (!decided.ok) {
      return res.status(decided.status >= 400 ? decided.status : 502).json({
        ok: false,
        error: decided.error,
        detail: decided.detail,
        unsupported: Boolean(decided.unsupported),
      });
    }
    return res.json({ ok: true, approvalId, decision: rawDecision, route: decided.route || null, data: decided.data || null });
  }));

  /* Batch approve or deny multiple pending ARTEX tool approval gates. */
  app.post('/api/artex/approvals/batch-decision', asyncRoute(async (req, res) => {
    const ids = Array.isArray(req.body && req.body.ids)
      ? req.body.ids.map((v) => String(v || '').trim()).filter(Boolean).slice(0, 50)
      : [];
    const rawDecision = String((req.body && req.body.decision) || '').toLowerCase().trim();
    if (!ids.length) return res.status(400).json({ ok: false, error: 'EMPTY_APPROVAL_IDS', detail: 'ids must be non-empty' });
    if (!['approve', 'allow', 'allowed', 'deny', 'denied'].includes(rawDecision)) {
      return res.status(400).json({ ok: false, error: 'INVALID_DECISION', detail: 'decision must be approve or deny' });
    }
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }

    let result = typeof artexUpstream.batchDecideApprovals === 'function'
      ? await artexUpstream.batchDecideApprovals(ids, rawDecision)
      : { ok: false, unsupported: true };
    if (!result.ok && result.unsupported) {
      let okCount = 0;
      for (const id of ids) {
        const one = await artexUpstream.decideApproval(id, rawDecision);
        if (one && one.ok) okCount += 1;
      }
      result = { ok: okCount > 0, status: okCount > 0 ? 200 : 502, data: { decided: okCount, total: ids.length } };
    }
    try {
      store.audit('artex.approval.batch', { ids, decision: rawDecision, ok: Boolean(result.ok), status: result.status || 0 });
    } catch (_) { /* best effort */ }

    if (!result.ok) {
      return res.status(result.status >= 400 ? result.status : 502).json({
        ok: false,
        error: result.error || 'BATCH_APPROVAL_FAILED',
        detail: result.detail || 'Batch decision failed upstream',
      });
    }
    return res.json({ ok: true, ids, decision: rawDecision, data: result.data || null });
  }));

  /* Read bound proxy traffic records for an ARTEX finding. */
  app.get('/api/artex/findings/:id/traffic', asyncRoute(async (req, res) => {
    const findingId = String(req.params.id || '').trim();
    if (!findingId) return res.status(400).json({ ok: false, error: 'INVALID_FINDING_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const tr = typeof artexUpstream.findingTraffic === 'function'
      ? await artexUpstream.findingTraffic(findingId)
      : { ok: false, status: 501, error: 'UNSUPPORTED' };
    if (!tr.ok) {
      return res.status(tr.status >= 400 ? tr.status : 502).json({
        ok: false,
        error: tr.error || 'FINDING_TRAFFIC_ERROR',
        detail: tr.detail || 'Could not load bound traffic',
      });
    }
    return res.json({ ok: true, findingId, count: (tr.bindings || []).length, bindings: tr.bindings || [] });
  }));

  /* Trigger ARTEX native Retester to independently re-verify a finding & bind proxy traffic.
     Reliability guard (A1): flaky free public proxies chained behind 127.0.0.1:8788 caused
     HTTP 502 Bad Gateway failures during Retests; default to clearing any non-private upstream
     global_proxy (keeping local 127.0.0.1:8788 recording active) unless clearPublicProxy=false. */
  app.post('/api/artex/findings/:id/retest', asyncRoute(async (req, res) => {
    const findingId = String(req.params.id || '').trim();
    if (!findingId) return res.status(400).json({ ok: false, error: 'INVALID_FINDING_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    let clearedPublicProxy = false;
    const clearPublicProxy = !(req.body && req.body.clearPublicProxy === false);
    if (clearPublicProxy && typeof artexUpstream.getProxyStatus === 'function' && typeof artexUpstream.setGlobalProxy === 'function') {
      try {
        const px = await artexUpstream.getProxyStatus();
        const rawProxy = String((px.ok && px.data && (px.data.global_proxy || px.data.proxy || px.data.url)) || '').trim();
        let isPrivateProfile = false;
        if (rawProxy && egressProfiles && typeof egressProfiles.list === 'function') {
          const profs = egressProfiles.list({ includeSecrets: false }) || [];
          isPrivateProfile = profs.some((p) => p && p.host && rawProxy.includes(p.host));
        }
        if (rawProxy && !isPrivateProfile) {
          const cleared = await artexUpstream.setGlobalProxy('');
          if (cleared && cleared.ok) clearedPublicProxy = true;
        }
      } catch (_) { /* best effort; never block retest */ }
    }
    const rt = typeof artexUpstream.retestFinding === 'function'
      ? await artexUpstream.retestFinding(findingId)
      : { ok: false, status: 501, error: 'UNSUPPORTED' };
    try {
      store.audit('artex.finding.retest', { findingId, ok: Boolean(rt.ok), status: rt.status || 0, clearedPublicProxy });
    } catch (_) { /* best effort */ }
    if (!rt.ok) {
      return res.status(rt.status >= 400 ? rt.status : 502).json({
        ok: false,
        error: rt.error || 'RETEST_FAILED',
        detail: rt.detail || 'ARTEX retest launch failed',
      });
    }
    return res.status(201).json({ ok: true, findingId, clearedPublicProxy, data: rt.data || null });
  }));

  /* Generate a platform-ready submission draft (.md) from an ARTEX finding + bound traffic. */
  app.get('/api/artex/findings/:id/submission', asyncRoute(async (req, res) => {
    const findingId = String(req.params.id || '').trim();
    const platform = String(req.query.platform || 'hackerone').toLowerCase().trim();
    if (!findingId) return res.status(400).json({ ok: false, error: 'INVALID_FINDING_ID' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const [detRes, trRes] = await Promise.all([
      typeof artexUpstream.findingDetail === 'function' ? artexUpstream.findingDetail(findingId) : { ok: false },
      typeof artexUpstream.findingTraffic === 'function' ? artexUpstream.findingTraffic(findingId) : { ok: false, bindings: [] },
    ]);
    if (!detRes.ok) {
      return res.status(detRes.status >= 400 ? detRes.status : 502).json({
        ok: false,
        error: detRes.error || 'FINDING_NOT_FOUND',
        detail: detRes.detail || 'Could not load ARTEX finding detail',
      });
    }
    const f = (detRes.data && (detRes.data.finding || detRes.data)) || {};
    const scrub = (s, n = 4000) => (typeof artexUpstream.scrub === 'function'
      ? artexUpstream.scrub(String(s || ''), n)
      : String(s || '').slice(0, n));
    const title = scrub(f.name || f.title || `ARTEX Finding #${findingId}`, 220);
    const severity = String(f.severity || 'medium').toUpperCase();
    const vulnclass = String(f.vulnclass || f.category || 'Authorization / Business Logic').slice(0, 100);
    const endpoint = scrub(f.endpoint || f.url || f.target || '(see PoC)', 300);
    const summary = scrub(f.summary || f.description || '', 2500);
    let poc = '';
    if (f.evidence) {
      const rawEv = typeof f.evidence === 'string' ? f.evidence : JSON.stringify(f.evidence, null, 2);
      try {
        const parsedEv = JSON.parse(rawEv);
        poc = scrub(parsedEv && parsedEv.poc ? parsedEv.poc : rawEv, 4000);
      } catch (_) {
        poc = scrub(rawEv, 4000);
      }
    }
    const bindings = (trRes && trRes.ok && Array.isArray(trRes.bindings)) ? trRes.bindings : [];
    const warnings = [];
    if (bindings.length === 0) {
      warnings.push('No proxy traffic is bound yet (POE < L3) — click "Retest & bind traffic" before submitting.');
    }
    if (endpoint && /^https?:\/\//i.test(endpoint)) {
      try {
        const host = new URL(endpoint).hostname.toLowerCase();
        if (typeof isOutOfScope === 'function' && isOutOfScope(host)) {
          warnings.push(`WARNING: Host "${host}" matches local out-of-scope rules! Verify program scope before submitting.`);
        }
        if (scopeTargets && typeof scopeTargets.allows === 'function') {
          const check = scopeTargets.allows(endpoint);
          if (check && check.ok === false) {
            warnings.push(`WARNING: Endpoint failed active Scope Target gate (${check.reason || 'not listed'}).`);
          }
        }
      } catch (_) { /* ignore malformed endpoint */ }
    }
    if (/\b(?:clickjacking|missing[\s_-]*header|version[\s_-]*disclosure|rate[\s_-]*limit|self[\s_-]*xss|open[\s_-]*redirect)\b/i.test(`${title} ${vulnclass}`)) {
      warnings.push('Check program exclusions: this vulnerability class is commonly excluded unless chained to higher impact.');
    }

    const platformTitle = platform === 'bugcrowd'
      ? 'Bugcrowd'
      : platform === 'intigriti'
        ? 'Intigriti'
        : platform === 'yeswehack'
          ? 'YesWeHack'
          : 'HackerOne';

    const trafficBlock = bindings.length
      ? bindings.slice(0, 3).map((b, i) => {
        const id = b.traffic_id || b.id || i + 1;
        const method = b.method || '';
        const url = scrub(b.url || b.path || '', 260);
        const status = b.status_code || b.status || '';
        const role = b.role || b.kind || 'proof';
        return `- **Traffic #${id}** (${role}): \`${method} ${url}\` -> HTTP \`${status}\``;
      }).join('\n')
      : '_None bound yet — attach redacted raw HTTP request/response captured via proxy before submission._';

    const markdown = [
      `# ${title}`,
      '',
      `**Platform preset:** ${platformTitle}  `,
      `**Suggested Severity:** ${severity}  `,
      `**Vulnerability Class / CWE:** ${vulnclass}  `,
      `**Affected Asset / Endpoint:** \`${endpoint}\`  `,
      `**Verification State:** ${f.verification_status || f.status || 'pending'} (Bound proxy traffic: ${bindings.length})`,
      '',
      ...(warnings.length ? ['> **Pre-Submission Checks**', ...warnings.map((w) => `> - ${w}`), ''] : []),
      '## Summary',
      summary || '_Provide a 2-3 sentence summary of the vulnerability and root cause._',
      '',
      '## Steps to Reproduce & Proof of Concept',
      '```text',
      poc || '1. Authenticate with test account A / B.\n2. Issue the request below and observe unauthorized state/data access.',
      '```',
      '',
      '## Bound HTTP Evidence',
      trafficBlock,
      '',
      '## Security Impact',
      `An attacker can exploit this ${vulnclass} flaw on \`${endpoint}\` to bypass intended authorization/business-logic controls without elevated privileges.`,
      '',
      '## Recommended Remediation',
      '- Enforce server-side authorization and tenant/ownership checks on every request path rather than trusting client-supplied parameters.',
      '- Add automated regression tests covering cross-account and unprivileged access paths.',
      '',
    ].join('\n');

    return res.json({
      ok: true,
      findingId,
      platform: platformTitle,
      boundTrafficCount: bindings.length,
      warnings,
      markdown,
    });
  }));

  /* Refresh an expired session token / cookie mid-sprint and optionally notify workers. */
  app.post('/api/artex/tasks/:id/refresh-token', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    const body = req.body || {};
    const domain = String(body.domain || '').trim().slice(0, 200);
    const username = String(body.username || 'operator_session').trim().slice(0, 120);
    const secret = String(body.secret || body.token || body.cookie || '').trim().slice(0, 4000);
    const notifyWorkers = body.notifyWorkers !== false;
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    if (!secret) return res.status(400).json({ ok: false, error: 'EMPTY_SECRET', detail: 'Paste a fresh Bearer token or Cookie value.' });
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const targetDomain = domain || 'target';
    const credRes = typeof artexUpstream.addTaskCredential === 'function'
      ? await artexUpstream.addTaskCredential(taskId, {
        domain: targetDomain,
        username,
        password: secret,
        source: 'user',
        note: `Refreshed session token at ${new Date().toISOString()}`,
      })
      : { ok: false, status: 501, error: 'UNSUPPORTED' };

    let hinted = false;
    if (credRes.ok && notifyWorkers && typeof artexUpstream.dropTaskHint === 'function') {
      try {
        const hr = await artexUpstream.dropTaskHint(taskId, {
          text: `Refreshed session credential for "${username}" on ${targetDomain}. Call list_task_credentials to load the updated token/cookie and retry endpoints that previously returned HTTP 401.`,
        });
        hinted = Boolean(hr && hr.ok);
      } catch (_) { /* best effort */ }
    }
    try {
      store.audit('artex.task.refresh_token', { taskId, domain: targetDomain, username, ok: Boolean(credRes.ok), hinted });
    } catch (_) { /* never audit raw secret */ }
    if (!credRes.ok) {
      return res.status(credRes.status >= 400 ? credRes.status : 502).json({
        ok: false,
        error: credRes.error || 'CREDENTIAL_UPDATE_FAILED',
        detail: credRes.detail || 'Could not update ARTEX task credential',
      });
    }
    return res.json({ ok: true, taskId, domain: targetDomain, username, hinted });
  }));

  /* Import authenticated .har or OpenAPI/Swagger JSON surface under strict scope gate.
     Optional taskId pushes extracted in-scope URLs directly into an active ARTEX task. */
  app.post('/api/artex/surface-import', asyncRoute(async (req, res) => {
    const body = req.body || {};
    const rawDoc = body.document !== undefined ? body.document : body.content;
    if (!rawDoc) {
      return res.status(400).json({ ok: false, error: 'EMPTY_SURFACE_DOCUMENT', detail: 'Provide a .har or OpenAPI JSON document.' });
    }
    const baseUrl = String(body.baseUrl || '').trim().slice(0, 300);
    const includeAuth = Boolean(body.includeAuth);
    const taskId = String(body.taskId || '').trim();
    const allowUrl = scopeTargets && typeof scopeTargets.allows === 'function'
      ? (u) => scopeTargets.allows(u)
      : null;

    const parsed = importSurface(rawDoc, {
      baseUrl,
      includeAuth,
      isOutOfScope: typeof isOutOfScope === 'function' ? isOutOfScope : null,
      allowUrl,
      maxEndpoints: 250,
    });
    if (!parsed.ok) {
      return res.status(400).json(parsed);
    }

    let assetsPushed = 0;
    let pushError = null;
    if (taskId && parsed.endpoints.length) {
      if (!artexUpstream.configured()) {
        pushError = 'ARTEX_URL is not configured';
      } else {
        const assets = [];
        const seen = new Set();
        for (const h of parsed.hosts.slice(0, 20)) {
          if (!seen.has(`host:${h}`)) {
            seen.add(`host:${h}`);
            assets.push({ type: 'subdomain', value: h, source: `nexus-import:${parsed.format}` });
          }
        }
        for (const ep of parsed.endpoints.slice(0, 120)) {
          if (!seen.has(`url:${ep.url}`)) {
            seen.add(`url:${ep.url}`);
            assets.push({ type: 'url', value: ep.url, source: `nexus-import:${parsed.format}` });
          }
        }
        const pushed = await artexUpstream.pushAssets(taskId, assets);
        if (pushed && pushed.ok) assetsPushed = assets.length;
        else pushError = (pushed && (pushed.detail || pushed.error)) || 'Failed to push imported assets to ARTEX';
      }
    }

    try {
      store.audit('artex.surface_import', {
        format: parsed.format,
        totalParsed: parsed.totalParsed,
        inScopeCount: parsed.inScopeCount,
        droppedStatic: parsed.droppedStatic,
        droppedOutOfScope: parsed.droppedOutOfScope,
        taskId: taskId || null,
        assetsPushed,
      });
    } catch (_) { /* best effort — never audit raw authCandidates */ }

    return res.json({
      ...parsed,
      taskId: taskId || null,
      assetsPushed,
      pushError,
    });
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
    const preferFollowUp = body.asFollowUp === true || Boolean(String(body.subsystemPin || '').trim());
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
    const isTerminalTask = ['timeout', 'timed_out', 'completed', 'done', 'failed', 'error', 'cancelled', 'stopped'].includes(status);
    const intents = (iRes.ok && Array.isArray(iRes.data?.intents || iRes.data))
      ? (iRes.data.intents || iRes.data)
      : [];

    /* 1. If paused (non-terminal), resume directly */
    if (!preferFollowUp && !isTerminalTask && status === 'paused') {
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

    /* 2. If task is still live (NOT terminal/timeout) and blocked intents exist, batch-rerun them */
    const blocked = intents.filter((it) => String(it.state || '').toLowerCase() === 'blocked');
    if (!preferFollowUp && !isTerminalTask && blocked.length) {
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

    /* 3. If task is still live (NOT terminal/timeout) and paused/exhausted/stopped/blocked
          intents exist, reopen up to the latest 3 IN PLACE. Terminal tasks (timeout/failed/done)
          cannot accept work in place in ARTEX 0.7.0 and must spawn a linked continuation below. */
    const rerunnable = intents
      .filter((it) => ['paused', 'exhausted', 'stopped', 'blocked'].includes(String(it.state || '').toLowerCase()))
      .sort((a, b) => Number(b.id || 0) - Number(a.id || 0))
      .slice(0, 3);
    if (!preferFollowUp && !isTerminalTask && rerunnable.length) {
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
    const hasActiveIntents = !isTerminalTask && intents.some((it) => ['open', 'running', 'in_progress', 'claimed'].includes(String(it.state || '').toLowerCase()));
    if (!preferFollowUp && !isTerminalTask && (status === 'running' || status === 'created' || hasActiveIntents)) {
      return res.json({
        ok: true,
        taskId,
        continuedTaskId: taskId,
        mode: 'already-running',
        reopenedCount: 0,
        detail: `Task #${taskId} is already active (${status || 'running'}) — keeping the live terminal attached without spawning a duplicate task.`,
      });
    }

    /* 4. Linked continuation task (terminal/timeout tasks or explicit asFollowUp).
          Pause the previous running task first so two tasks do not collide on the target. */
    if (status === 'running' || status === 'created') {
      try { await artexUpstream.controlTask(taskId, 'pause'); } catch (_) {}
    }
    const subsystemPin = String((req.body && req.body.subsystemPin) || '').trim().slice(0, 320);
    const sniperRiskArea = String((req.body && req.body.riskArea) || '').trim().slice(0, 64);
    const isSniper = Boolean(subsystemPin);
    const effectiveTimeout = isSniper
      ? Math.max(900, Math.min(7200, Number(req.body && req.body.timeoutSeconds) || 3600))
      : timeoutSeconds;
    const baseName = String(taskObj.name || `Task #${taskId}`).replace(/\s*\((?:cont(?:\.\s*\d+)?|sniper)\)\s*$/i, '').trim();
    const sniperGoal = isSniper
      ? [
          `[SNIPER FOLLOW-UP — 1 SINGLE GOAL ONLY — DO NOT WIDEN SCOPE]`,
          `Parent task: #${taskId}. Target lead: ${subsystemPin}${sniperRiskArea ? ` (risk area: ${sniperRiskArea})` : ''}.`,
          `1. Focus 100% of worker turns exclusively on confirming or decisively falsifying this single surface/lead.`,
          `2. Do NOT re-scan other hosts, marketing pages, or already ruled-out endpoints from task #${taskId}.`,
          `3. Route final verification exchanges through local recording proxy http://127.0.0.1:8788 (with curl --no-keepalive -sk) and bind traffic_refs (baseline + proof + verification) before reporting.`,
          `4. If confirmed via 3-pass gate, report immediately; if clearly blocked/non-exploitable, record a crisp fact and stop cleanly.`,
        ].join('\n')
      : String(taskObj.goal || `Continue the investigation from task #${taskId}, building on all inherited facts, assets, and coverage without repeating finished dead-ends.`);
    const created = await artexUpstream.createTask({
      name: isSniper ? `${baseName} (sniper)` : `${baseName} (cont.)`,
      description: String(taskObj.description || `Continuation of ARTEX task #${taskId}`),
      goal: sniperGoal,
      timeoutSeconds: effectiveTimeout,
      sourceTaskIds: [taskId],
      seedFirstIntent: true,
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
    let copiedScope = 0;
    let copiedConstraints = 0;
    if (newTaskId) {
      if (typeof artexUpstream.ensureTaskRotation === 'function') {
        try { await artexUpstream.ensureTaskRotation(newTaskId, { parentTaskId: taskId }); } catch (_) {}
      }
      /* Carry parent task scope & out-of-scope constraints onto the continuation task */
      if (typeof artexUpstream.listTaskScope === 'function' && typeof artexUpstream.addTaskScope === 'function') {
        try {
          const scRes = await artexUpstream.listTaskScope(taskId);
          const rows = scRes.ok ? (Array.isArray(scRes.data) ? scRes.data : (scRes.data && (scRes.data.scope || scRes.data.items)) || []) : [];
          for (const row of rows.slice(0, 60)) {
            if (!row || !row.value) continue;
            const add = await artexUpstream.addTaskScope(newTaskId, { kind: row.kind || 'subdomain', value: row.value, reason: row.reason || '' });
            if (add.ok) copiedScope += 1;
          }
        } catch (_) { /* best effort */ }
      }
      if (typeof artexUpstream.listTaskConstraints === 'function' && typeof artexUpstream.addTaskConstraint === 'function') {
        try {
          const cRes = await artexUpstream.listTaskConstraints(taskId);
          const rows = cRes.ok ? (Array.isArray(cRes.data) ? cRes.data : (cRes.data && (cRes.data.constraints || cRes.data.items)) || []) : [];
          for (const row of rows.slice(0, 40)) {
            if (!row || !row.text) continue;
            const add = await artexUpstream.addTaskConstraint(newTaskId, { kind: row.kind || 'deny', text: row.text });
            if (add.ok) copiedConstraints += 1;
          }
        } catch (_) { /* best effort */ }
      }
      /* Persist link timeoutSeconds for the new continuation task so live timer shows its budget */
      try {
        const prevLink = (artexClient.readLinks() || []).find((l) => String(l.taskId) === String(taskId));
        artexClient.saveLink({
          scanId: prevLink ? prevLink.scanId : '',
          taskId: newTaskId,
          taskName: newTaskObj.name || (prevLink ? prevLink.taskName : `Continuation of #${taskId}`),
          target: prevLink ? prevLink.target : '',
          focus: prevLink ? prevLink.focus : 'gaps',
          timeoutSeconds,
        });
      } catch (_) { /* best effort */ }
      /* Kick the new continuation task so Main Agent & Planner start executing immediately */
      if (typeof artexUpstream.sendTaskMessage === 'function') {
        try {
          await artexUpstream.sendTaskMessage(
            newTaskId,
            `Continue the investigation inherited from task #${taskId}. Prioritize unfinished/exhausted leads and needs_follow_up surfaces without repeating already ruled-out endpoints. Work independently wherever possible.`,
          );
        } catch (_) { /* best effort */ }
      }
    }
    try {
      store.audit('artex.task.continue', {
        taskId,
        continuedTaskId: newTaskId,
        mode: 'linked-continuation',
        copiedScope,
        copiedConstraints,
      });
    } catch (_) {}
    return res.status(201).json({
      ok: true,
      taskId,
      continuedTaskId: newTaskId,
      mode: 'linked-continuation',
      reopenedCount: 0,
      copiedScope,
      copiedConstraints,
      task: newTaskObj,
      detail: `Created & started linked continuation task #${newTaskId} inheriting the full graph from #${taskId} (${Math.round(timeoutSeconds / 3600)}h budget${copiedScope ? ` · ${copiedScope} scope` : ''}${copiedConstraints ? ` · ${copiedConstraints} constraints` : ''}).`,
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

  const concludeTimers = new Map();

  function cancelConcludeTimer(taskId) {
    const t = concludeTimers.get(String(taskId));
    if (t) {
      clearTimeout(t);
      concludeTimers.delete(String(taskId));
    }
  }

  /* Phase 4.2 + Cairn conclude-flush: Pause / Resume / Stop / Conclude task control (protected by X-Nexus-Token). */
  app.post('/api/artex/tasks/:id/control', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    const body = req.body || {};
    const action = String(body.action || '').trim().toLowerCase();
    if (!['pause', 'resume', 'stop', 'conclude'].includes(action)) {
      return res.status(400).json({ ok: false, error: 'INVALID_ACTION', detail: 'action must be pause, resume, stop, or conclude' });
    }
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }

    if (action === 'conclude') {
      const graceSeconds = Math.max(5, Math.min(300, Math.round(Number(body.graceSeconds) || (DEFAULT_CONCLUDE_GRACE_MS / 1000))));
      const autoPause = body.autoPause !== false;
      const reason = String(body.reason || 'operator_conclude').slice(0, 120);
      const stalledWorkers = Array.isArray(body.stalledWorkers) ? body.stalledWorkers.slice(0, 10) : [];
      const prompt = buildConcludePrompt({ stalledWorkers, reason, graceSeconds });

      const flushedSessions = [];
      let delivered = false;
      let lastErr = null;

      /* Send directly to any running worker intents first so active sessions flush before pausing */
      try {
        const intentsRes = typeof artexUpstream.taskIntents === 'function' ? await artexUpstream.taskIntents(taskId) : { ok: false };
        const intents = intentsRes.ok
          ? (Array.isArray(intentsRes.data) ? intentsRes.data : (intentsRes.data && (intentsRes.data.intents || intentsRes.data.items)) || [])
          : [];
        const runningIntents = intents.filter((it) => ['running', 'in_progress', 'claimed'].includes(String(it.state || '').toLowerCase())).slice(0, 4);
        for (const it of runningIntents) {
          if (typeof artexUpstream.sendIntentMessage === 'function' && it.id !== undefined) {
            const r = await artexUpstream.sendIntentMessage(taskId, it.id, prompt);
            if (r.ok) {
              delivered = true;
              flushedSessions.push(`intent:${it.id}`);
            } else {
              lastErr = r;
            }
          }
        }
      } catch (_) { /* best effort */ }

      if (!delivered && typeof artexUpstream.sendTaskMessage === 'function') {
        const msgRes = await artexUpstream.sendTaskMessage(taskId, prompt);
        if (msgRes.ok) {
          delivered = true;
          flushedSessions.push('board');
        } else {
          lastErr = msgRes;
        }
      }

      if (!delivered) {
        return res.status(lastErr && lastErr.status >= 400 ? lastErr.status : 502).json({
          ok: false,
          error: (lastErr && lastErr.error) || 'CONCLUDE_FAILED',
          detail: (lastErr && lastErr.detail) || `Could not send conclude flush prompt to task #${taskId}`,
        });
      }

      cancelConcludeTimer(taskId);
      if (autoPause) {
        const timer = setTimeout(async () => {
          concludeTimers.delete(taskId);
          try {
            await artexUpstream.controlTask(taskId, 'pause');
            try { store.audit('artex.conclude.paused', { taskId, graceSeconds }); } catch (_) {}
          } catch (_) { /* best effort */ }
        }, graceSeconds * 1000);
        if (timer.unref) timer.unref();
        concludeTimers.set(taskId, timer);
      }

      try {
        store.audit('artex.conclude', { taskId, graceSeconds, autoPause, flushedSessions });
      } catch (_) {}

      return res.json({
        ok: true,
        taskId,
        action: 'conclude',
        graceSeconds,
        autoPause,
        flushedSessions,
        detail: `Sent ${graceSeconds}s conclude/flush wrap-up to ${flushedSessions.join(', ')}${autoPause ? ` — task will auto-pause in ${graceSeconds}s` : ''}.`,
      });
    }

    cancelConcludeTimer(taskId);
    const ctrl = await artexUpstream.controlTask(taskId, action);
    try {
      store.audit('artex.control', { taskId, action, ok: Boolean(ctrl.ok), status: ctrl.status || 0 });
    } catch (_) {}
    if (!ctrl.ok) {
      return res.status(ctrl.status >= 400 ? ctrl.status : 502).json({
        ok: false,
        error: ctrl.error || 'CONTROL_FAILED',
        detail: ctrl.detail || `Could not ${action} ARTEX task #${taskId}`,
      });
    }
    return res.json({ ok: true, taskId, action, data: ctrl.data || null });
  }));

  /* Live operator Hint injection onto the ARTEX exploration board (or active worker intent). */
  app.post('/api/artex/tasks/:id/hints', asyncRoute(async (req, res) => {
    const taskId = String(req.params.id || '').trim();
    if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
    const body = req.body || {};
    const rawText = String(body.text || body.hint || '').trim();
    if (!rawText) {
      return res.status(400).json({ ok: false, error: 'EMPTY_HINT', detail: 'Hint text is required' });
    }
    if (rawText.length > 1500) {
      return res.status(400).json({ ok: false, error: 'HINT_TOO_LONG', detail: 'Hint must be 1500 characters or fewer' });
    }
    if (!artexUpstream.configured()) {
      return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
    }
    const session = String(body.session || '').trim().slice(0, 80);
    const asConstraint = Boolean(body.asConstraint);
    const scrubbed = typeof artexUpstream.scrub === 'function' ? artexUpstream.scrub(rawText, 1500) : rawText;
    const dropped = await artexUpstream.dropTaskHint(taskId, { text: scrubbed, session, asConstraint });
    try {
      store.audit('artex.hint', {
        taskId,
        session: session || 'board',
        length: scrubbed.length,
        deliveredVia: dropped.deliveredVia || null,
        ok: Boolean(dropped.ok),
      });
    } catch (_) {}
    if (!dropped.ok) {
      return res.status(dropped.status >= 400 ? dropped.status : 502).json({
        ok: false,
        error: dropped.error || 'HINT_FAILED',
        detail: dropped.detail || `Could not drop hint on task #${taskId}`,
      });
    }
    return res.json({
      ok: true,
      taskId,
      session: session || 'board',
      deliveredVia: dropped.deliveredVia || 'board-chat',
      hint: scrubbed,
      detail: `Hint delivered via ${dropped.deliveredVia || 'board-chat'}.`,
    });
  }));
}

module.exports = { registerArtexChatRoutes };
