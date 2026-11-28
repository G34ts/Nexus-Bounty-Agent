'use strict';

/**
 * NEXUS-BOUNTY :: Phase 3 Target Radar Routes (`arkadiyt/bounty-targets-data`)
 * ---------------------------------------------------------------------------
 *   POST /api/radar/sync          -> pull hourly public feeds & diff vs previous
 *   GET  /api/radar/opportunities -> list filtered programs (platform, wildcard, paid, new)
 *   GET  /api/radar/draft         -> generate a Program Intake draft for one program key
 */

const bountyRadar = require('../lib/bounty-radar');

function registerBountyRadarRoutes(app, { store, asyncRoute }) {
  const wrap = asyncRoute || ((fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next));

  app.post('/api/radar/sync', wrap(async (req, res) => {
    const body = req.body || {};
    const platforms = Array.isArray(body.platforms) && body.platforms.length
      ? body.platforms
      : ['yeswehack', 'intigriti', 'hackerone', 'bugcrowd'];
    const result = await bountyRadar.syncFeeds({ platforms });
    try {
      store.audit('radar.sync', {
        ok: result.ok,
        totalPrograms: result.totalPrograms || 0,
        newPrograms: result.diff ? result.diff.newProgramsCount : 0,
        newWildcards: result.diff ? result.diff.newWildcardsCount : 0,
      });
    } catch (_) {}
    if (!result.ok) {
      return res.status(502).json(result);
    }
    return res.json(result);
  }));

  app.get('/api/radar/opportunities', (req, res) => {
    const platRaw = typeof req.query.platform === 'string' ? req.query.platform.trim() : '';
    const platforms = platRaw ? platRaw.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean) : null;
    const wildcardOnly = req.query.wildcardOnly === 'true' || req.query.wildcardOnly === '1';
    const paysBounty = req.query.paysBounty !== 'false' && req.query.paysBounty !== '0';
    const onlyNew = req.query.onlyNew === 'true' || req.query.onlyNew === '1';
    const minLowReward = Number(req.query.minLowReward) || 0;
    const q = typeof req.query.q === 'string' ? req.query.q : '';
    const limit = Number(req.query.limit) || 60;

    return res.json(bountyRadar.queryOpportunities({
      platforms,
      wildcardOnly,
      paysBounty,
      onlyNew,
      minLowReward,
      q,
      limit,
    }));
  });

  app.get('/api/radar/draft', (req, res) => {
    const key = typeof req.query.key === 'string' ? req.query.key.trim() : '';
    if (!key) return res.status(400).json({ ok: false, error: 'KEY_REQUIRED', detail: 'Program key is required' });
    const draft = bountyRadar.buildIntakeDraft(key);
    if (!draft) return res.status(404).json({ ok: false, error: 'PROGRAM_NOT_FOUND', detail: 'Sync the radar feed first or check program key' });
    return res.json({ ok: true, draft });
  });
}

module.exports = { registerBountyRadarRoutes };
