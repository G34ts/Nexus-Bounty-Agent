'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.5 Role Access Matrix Route
 * ---------------------------------------------------------------------------
 *   POST /api/auth-matrix/run  (X-Nexus-Token protected, scope & SSRF guarded)
 */

const authMatrix = require('../lib/auth-matrix');

function registerAuthMatrixRoutes(app, {
  scopeTargets,
  assertPublicHost,
  isOutOfScope,
  store,
  asyncRoute,
}) {
  const wrap = typeof asyncRoute === 'function'
    ? asyncRoute
    : (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

  app.post('/api/auth-matrix/run', wrap(async (req, res) => {
    const body = req.body || {};
    const result = await authMatrix.runAuthMatrix({
      endpoints: body.endpoints,
      roles: body.roles,
      includeAnon: body.includeAnon !== false,
      method: body.method || 'GET',
      proxyMode: body.proxyMode || 'off',
      timeoutMs: body.timeoutMs,
      maxEndpoints: body.maxEndpoints,
      maxRequests: body.maxRequests,
      assertPublicHost,
      scopeCheck: (u) => {
        try {
          const h = new URL(u).hostname.toLowerCase();
          if (typeof isOutOfScope === 'function' && isOutOfScope(h)) {
            return { ok: false, reason: `${h} is out of scope` };
          }
          if (scopeTargets && typeof scopeTargets.allows === 'function') {
            return scopeTargets.allows(u);
          }
          return { ok: true };
        } catch (_) {
          return { ok: false, reason: 'invalid URL' };
        }
      },
    });

    if (!result.ok) {
      return res.status(result.status || 400).json(result);
    }

    try {
      store.audit('auth_matrix.run', {
        roles: result.roles,
        tested: result.counts.tested,
        flagged: result.counts.flagged,
        totalRequests: result.totalRequests,
      });
    } catch (_) {}

    return res.json(result);
  }));
}

module.exports = { registerAuthMatrixRoutes };
