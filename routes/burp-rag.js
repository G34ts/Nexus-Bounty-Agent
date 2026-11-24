'use strict';

/**
 * NEXUS-BOUNTY :: local RAG & Burp Suite MCP passthrough routes
 */

function registerBurpRagRoutes(app, { rag, burpBridge, store, asyncRoute, clean }) {
  app.get('/api/rag/stats', asyncRoute(async (req, res) => {
    res.json({ ok: true, ...rag.stats() });
  }));

  app.post('/api/rag/index', asyncRoute(async (req, res) => {
    const result = rag.index({ includeEngagement: req.body?.includeEngagement !== false });
    store.audit('rag.index', { chunks: result.chunks, files: result.files });
    res.json({ ok: true, ...result });
  }));

  app.get('/api/rag/query', asyncRoute(async (req, res) => {
    const q = String(req.query.q || '').slice(0, 300);
    if (!q.trim()) return res.status(400).json({ ok: false, error: 'MISSING_QUERY' });
    const limit = Math.min(Math.max(Number(req.query.limit) || 8, 1), 25);
    res.json(rag.query(q, { limit, kind: req.query.kind || null }));
  }));

  app.get('/api/rag/commit', asyncRoute(async (req, res) => {
    const draft = rag.commitMessage();
    res.status(draft.ok ? 200 : 409).json(draft);
  }));

  app.post('/api/rag/export', asyncRoute(async (req, res) => {
    res.json({ ok: true, ...rag.exportTo() });
  }));

  app.get('/api/burp/config', asyncRoute(async (req, res) => {
    const config = burpBridge.loadConfig();
    res.json({
      ok: true,
      configured: config.configured,
      endpoint: config.url || config.cmd || null,
      source: config.source,
      features: config.features || null,
    });
  }));

  app.get('/api/burp/status', asyncRoute(async (req, res) => {
    const bridge = burpBridge.bridge();
    const status = bridge.status();
    if (!status.configured) return res.json({ ok: true, ...status });
    try {
      await bridge.connect();
    } catch (err) {
      return res.json({ ok: true, ...bridge.status(), error: err.message });
    }
    res.json({ ok: true, ...bridge.status() });
  }));

  app.get('/api/burp/tools', asyncRoute(async (req, res) => {
    try {
      const tools = await burpBridge.bridge().listTools({ refresh: req.query.refresh === '1' });
      res.json({ ok: true, count: tools.length, tools, capabilities: burpBridge.capabilities(tools) });
    } catch (err) {
      const code = err.code === 'NOT_CONFIGURED' ? 409 : 502;
      res.status(code).json({ ok: false, error: err.code || 'BURP_ERROR', detail: clean(err.message) });
    }
  }));

  app.get('/api/burp/proxy/history', asyncRoute(async (req, res) => {
    const count = Math.min(Math.max(Number(req.query.count) || 50, 1), 200);
    const offset = Math.max(Number(req.query.offset) || 0, 0);
    const regex = typeof req.query.regex === 'string' ? req.query.regex.slice(0, 200) : '';
    const tool = regex ? burpBridge.TOOLS.proxy.historyRegex : burpBridge.TOOLS.proxy.history;
    try {
      const args = regex ? { regex, count, offset } : { count, offset };
      const result = await burpBridge.bridge().callTool(tool, args);
      res.json({ ok: true, tool, count, offset, regex: regex || null, entries: burpBridge.parseHistory(result), raw: result });
    } catch (err) {
      res.status(err.code === 'NOT_CONFIGURED' ? 409 : 502)
        .json({ ok: false, error: err.code || 'BURP_ERROR', detail: clean(err.message) });
    }
  }));

  app.post('/api/burp/proxy/intercept', asyncRoute(async (req, res) => {
    const intercepting = req.body?.intercepting;
    if (typeof intercepting !== 'boolean') {
      return res.status(400).json({ ok: false, error: 'BAD_REQUEST', detail: 'body needs { intercepting: true|false }' });
    }
    try {
      const result = await burpBridge.bridge().callTool(burpBridge.TOOLS.proxy.intercept, { intercepting });
      store.audit('burp.intercept', { intercepting });
      res.json({ ok: true, intercepting, result });
    } catch (err) {
      res.status(err.code === 'NOT_CONFIGURED' ? 409 : 502)
        .json({ ok: false, error: err.code || 'BURP_ERROR', detail: clean(err.message) });
    }
  }));

  app.post('/api/burp/repeater', asyncRoute(async (req, res) => {
    const { content, targetHostname, targetPort, usesHttps, tabName, http2 } = req.body || {};
    if (typeof content !== 'string' || !content.trim()) {
      return res.status(400).json({ ok: false, error: 'BAD_REQUEST', detail: 'body needs { content: "<raw HTTP request>" }' });
    }
    if (!targetHostname || !targetPort) {
      return res.status(400).json({ ok: false, error: 'BAD_REQUEST', detail: 'targetHostname and targetPort are required' });
    }
    const tool = http2 ? burpBridge.TOOLS.repeater.http2 : burpBridge.TOOLS.repeater.http1;
    try {
      const args = { content, targetHostname, targetPort: Number(targetPort), usesHttps: Boolean(usesHttps), tabName: tabName || null };
      const result = await burpBridge.bridge().callTool(tool, args);
      store.audit('burp.repeater', { host: targetHostname, port: Number(targetPort), tab: tabName || null });
      res.json({ ok: true, tool, tab: tabName || null, result });
    } catch (err) {
      res.status(err.code === 'NOT_CONFIGURED' ? 409 : 502)
        .json({ ok: false, error: err.code || 'BURP_ERROR', detail: clean(err.message) });
    }
  }));

  app.post('/api/burp/intruder', asyncRoute(async (req, res) => {
    const { content, targetHostname, targetPort, usesHttps, tabName } = req.body || {};
    if (typeof content !== 'string' || !content.trim()) {
      return res.status(400).json({ ok: false, error: 'BAD_REQUEST', detail: 'body needs { content: "<raw HTTP request>" }' });
    }
    if (!targetHostname || !targetPort) {
      return res.status(400).json({ ok: false, error: 'BAD_REQUEST', detail: 'targetHostname and targetPort are required' });
    }
    try {
      const args = { content, targetHostname, targetPort: Number(targetPort), usesHttps: Boolean(usesHttps), tabName: tabName || null };
      const result = await burpBridge.bridge().callTool(burpBridge.TOOLS.intruder.send, args);
      store.audit('burp.intruder', { host: targetHostname, port: Number(targetPort) });
      res.json({ ok: true, tool: burpBridge.TOOLS.intruder.send, result });
    } catch (err) {
      res.status(err.code === 'NOT_CONFIGURED' ? 409 : 502)
        .json({ ok: false, error: err.code || 'BURP_ERROR', detail: clean(err.message) });
    }
  }));

  app.post('/api/burp/call', asyncRoute(async (req, res) => {
    const { tool, args } = req.body || {};
    if (!tool || typeof tool !== 'string') {
      return res.status(400).json({ ok: false, error: 'MISSING_TOOL', detail: 'body needs { tool, args }' });
    }
    try {
      const result = await burpBridge.bridge().callTool(tool, args && typeof args === 'object' ? args : {});
      res.json({ ok: true, tool, result });
    } catch (err) {
      const code = err.code === 'NOT_CONFIGURED' ? 409 : 502;
      res.status(code).json({ ok: false, error: err.code || 'BURP_ERROR', detail: clean(err.message) });
    }
  }));
}

module.exports = { registerBurpRagRoutes };
