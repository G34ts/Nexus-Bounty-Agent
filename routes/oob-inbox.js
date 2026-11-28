'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.6 Correlated OOB Callback Inbox Routes
 * ---------------------------------------------------------------------------
 *   GET  /api/oob/events   -> list redacted callbacks + issued tokens + summary
 *   POST /api/oob/tokens   -> issue a correlated OOB nonce (X-Nexus-Token)
 *   POST /api/oob/webhook  -> ingest an incoming OOB callback (X-Nexus-Token or X-OOB-Secret)
 */

const crypto = require('node:crypto');
const oobInbox = require('../lib/oob-inbox');

function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (!ba.length || ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function registerOobInboxRoutes(app, { store, interactshPoller = null }) {
  app.get('/api/oob/events', (req, res) => {
    const scanId = typeof req.query.scanId === 'string' ? req.query.scanId.trim() : '';
    const correlatedOnly = req.query.correlatedOnly === 'true' || req.query.correlatedOnly === '1';
    const limit = Number(req.query.limit) || 100;
    return res.json({
      ok: true,
      summary: oobInbox.summary(),
      poller: interactshPoller ? interactshPoller.status() : null,
      events: oobInbox.listEvents({ scanId, correlatedOnly, limit }),
      tokens: oobInbox.listTokens({ scanId, limit }),
    });
  });

  app.get('/api/oob/poller/status', (req, res) => {
    if (!interactshPoller) {
      return res.json({ ok: true, running: false, binaryAvailable: false, binaryDetail: 'poller not configured' });
    }
    return res.json({ ok: true, ...interactshPoller.status() });
  });

  app.post('/api/oob/poller/start', (req, res) => {
    if (!interactshPoller) {
      return res.status(501).json({ ok: false, error: 'POLLER_UNAVAILABLE', detail: 'Interactsh poller is not wired' });
    }
    const body = req.body || {};
    const out = interactshPoller.start({
      server: body.server || '',
      token: body.token || '',
      pollIntervalSec: body.pollIntervalSec || 5,
    });
    try { store.audit('oob.poller.start', { ok: out.ok, server: body.server ? '[custom]' : 'default' }); } catch (_) {}
    return res.status(out.ok ? 200 : 409).json(out);
  });

  app.post('/api/oob/poller/stop', (req, res) => {
    if (!interactshPoller) {
      return res.json({ ok: true, stopped: true });
    }
    const out = interactshPoller.stop();
    try { store.audit('oob.poller.stop', { ok: true }); } catch (_) {}
    return res.json(out);
  });

  app.post('/api/oob/tokens', (req, res) => {
    const body = req.body || {};
    const activeDomain = interactshPoller && typeof interactshPoller.getActiveDomain === 'function'
      ? interactshPoller.getActiveDomain()
      : null;
    const issued = oobInbox.issueToken({
      scanId: body.scanId || null,
      target: body.target || null,
      endpoint: body.endpoint || null,
      param: body.param || null,
      artexTaskId: body.artexTaskId ?? null,
      artexIntentId: body.artexIntentId ?? null,
      note: body.note || null,
      oobDomain: body.oobDomain || activeDomain || null,
    });
    try {
      store.audit('oob.token.issue', {
        token: issued.token,
        scanId: issued.scanId,
        target: issued.target,
      });
    } catch (_) {}
    return res.status(201).json(issued);
  });

  app.post('/api/oob/webhook', (req, res) => {
    const webhookSecret = process.env.NEXUS_OOB_WEBHOOK_SECRET || '';
    if (webhookSecret) {
      const provided = req.get('x-oob-secret') || '';
      const hasApiToken = Boolean(process.env.NEXUS_API_TOKEN && safeEqual(req.get('x-nexus-token') || '', process.env.NEXUS_API_TOKEN));
      if (!hasApiToken && !safeEqual(provided, webhookSecret)) {
        return res.status(401).json({ ok: false, error: 'INVALID_OOB_SECRET', detail: 'Valid X-OOB-Secret or X-Nexus-Token required' });
      }
    }
    const body = req.body || {};
    const recorded = oobInbox.recordCallback({
      token: body.token,
      protocol: body.protocol,
      method: body.method,
      host: body.host || body.fullId || body.qname,
      path: body.path || body.url,
      sourceIp: body.sourceIp || body.remoteAddress || req.ip,
      headers: body.headers,
      body: body.body,
      receivedAt: body.receivedAt,
    });
    try {
      store.audit('oob.callback.received', {
        id: recorded.event.id,
        correlated: recorded.event.correlated,
        protocol: recorded.event.protocol,
      });
    } catch (_) {}
    return res.status(201).json(recorded);
  });
}

module.exports = { registerOobInboxRoutes };
