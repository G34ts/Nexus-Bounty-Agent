'use strict';

/**
 * NEXUS-BOUNTY :: Private Egress Profile routes
 * ---------------------------------------------------------------------------
 * Mounted behind server.js's rate limiter and X-Nexus-Token gate.
 *
 *   GET    /api/egress/profiles          -> list saved private profiles (redacted)
 *   POST   /api/egress/profiles          -> create / update a private profile
 *   DELETE /api/egress/profiles/:id      -> remove a private profile
 *   POST   /api/egress/profiles/:id/test -> test connectivity via proxyPool.check & optionally sync ARTEX
 */

function registerEgressProfileRoutes(app, {
  egressProfiles,
  proxyPool,
  store,
  asyncRoute,
}) {
  const wrap = typeof asyncRoute === 'function'
    ? asyncRoute
    : (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

  app.get('/api/egress/profiles', (req, res) => {
    return res.json({ ok: true, profiles: egressProfiles.list() });
  });

  app.post('/api/egress/profiles', (req, res) => {
    const saved = egressProfiles.save(req.body || {});
    if (!saved.ok) {
      return res.status(400).json({ ok: false, error: saved.error, detail: saved.detail });
    }
    try {
      store.audit('egress.profile.save', {
        id: saved.profile.id,
        scheme: saved.profile.scheme,
        displayUrl: saved.profile.displayUrl,
        hasAuth: saved.profile.hasAuth,
      });
    } catch (_) {}
    return res.status(201).json({ ok: true, profile: saved.profile });
  });

  app.delete('/api/egress/profiles/:id', (req, res) => {
    const removed = egressProfiles.remove(req.params.id);
    if (!removed.ok) {
      return res.status(removed.error === 'NOT_FOUND' ? 404 : 400).json(removed);
    }
    try { store.audit('egress.profile.delete', { id: removed.id }); } catch (_) {}
    return res.json({ ok: true, id: removed.id });
  });

  app.post('/api/egress/profiles/:id/test', wrap(async (req, res) => {
    const resolved = egressProfiles.resolveProxyUrl(req.params.id);
    if (!resolved.ok) {
      const code = resolved.error === 'PROFILE_NOT_FOUND' ? 404 : 400;
      return res.status(code).json({ ok: false, error: resolved.error, detail: resolved.detail });
    }

    const body = req.body || {};
    const timeoutMs = Math.max(2000, Math.min(20_000, Number(body.timeoutMs) || 8000));
    const check = await proxyPool.check(resolved.proxyUrl, { timeoutMs });
    const updated = egressProfiles.recordCheck(resolved.profile.id, check) || resolved.profile;

    let artexSync = null;
    if (check.ok && body.syncArtex === true && typeof app.locals.syncArtexProxy === 'function') {
      try {
        artexSync = await app.locals.syncArtexProxy({
          mode: 'profile',
          profileId: resolved.profile.id,
          ip: check.ip || '',
          ms: check.ms ?? null,
          skipCheck: true,
        });
      } catch (err) {
        artexSync = { ok: false, error: 'ARTEX_SYNC_FAILED', detail: String(err.message || err).slice(0, 200) };
      }
    }

    return res.status(check.ok ? 200 : 502).json({
      ok: check.ok,
      profile: updated,
      ip: check.ip || '',
      ms: check.ms ?? null,
      error: check.ok ? undefined : (check.error || 'CHECK_FAILED'),
      artexSync,
    });
  }));
}

module.exports = { registerEgressProfileRoutes };
