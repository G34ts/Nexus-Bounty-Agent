'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX chat terminal & approval proxy routes
 * ---------------------------------------------------------------------------
 * Kept in its own route module rather than appending to server.js.
 *
 * Security & contract rules:
 *   - Mounted behind server.js's rate limiter and X-Nexus-Token auth middleware.
 *   - ARTEX_TOKEN and login credentials remain in server memory only.
 *   - Every upstream ARTEX route is treated as unstable: a 404/405/501 disables
 *     only that sub-panel (chat or approvals) with its exact HTTP status, never
 *     crashing the page.
 *   - Chat and approval actions never alter Nexus finding verdicts or bypass
 *     proofGate.isReportable().
 */

function registerArtexChatRoutes(app, {
  artexUpstream,
  artexClient,
  store,
  asyncRoute,
  buildBundleForScan,
}) {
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

  /* Read task status, chat transcript, and pending approvals in one call.
     Per-card degradation: missing approvals route never hides chat history. */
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

    const [taskRes, msgRes, appRes] = await Promise.all([
      artexUpstream.taskDetail(taskId),
      artexUpstream.taskMessages(taskId),
      artexUpstream.taskApprovals(taskId),
    ]);

    const taskObj = taskRes.ok
      ? ((taskRes.data && (taskRes.data.task || taskRes.data)) || null)
      : null;

    const errors = {};
    if (!taskRes.ok) errors.task = { status: taskRes.status, error: taskRes.error, detail: taskRes.detail };
    if (!msgRes.ok) errors.chat = { status: msgRes.status, error: msgRes.error, detail: msgRes.detail, route: msgRes.route };
    if (!appRes.ok) errors.approvals = { status: appRes.status, error: appRes.error, detail: appRes.detail };

    const hardAuthError = [taskRes, msgRes, appRes].find((r) => !r.ok && (r.status === 401 || r.status === 403));
    if (hardAuthError && !msgRes.ok && !taskRes.ok) {
      return res.status(hardAuthError.status).json({
        ok: false,
        error: hardAuthError.error,
        detail: hardAuthError.detail,
        openUrl: artexUpstream.openTaskUrl(taskId),
      });
    }

    return res.json({
      ok: true,
      taskId,
      task: taskObj,
      messages: msgRes.messages || [],
      chatRoute: msgRes.route || null,
      chatUnsupported: Boolean(msgRes.unsupported),
      approvals: (appRes.approvals || []).filter((a) => a.status === 'pending' || a.status === 'waiting'),
      approvalsUnsupported: Boolean(appRes.unsupported),
      openUrl: artexUpstream.openTaskUrl(taskId),
      errors: Object.keys(errors).length ? errors : null,
    });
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
