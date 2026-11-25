'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX LLM Program Intake routes
 * ---------------------------------------------------------------------------
 * Mounted behind the rate limiter and X-Nexus-Token gate in server.js.
 *
 *   GET  /api/program-intake/models  -> available ARTEX LLM profiles (sanitized)
 *   POST /api/program-intake/chat    -> fetch YesWeHack/program URL + chat with ARTEX LLM
 *   POST /api/program-intake/apply   -> enforce in-scope, exclude out-of-scope, save profile
 */

const path = require('node:path');
const programIntake = require('../lib/program-intake-llm');

function sanitizeProfile(p) {
  if (!p || typeof p !== 'object') return null;
  const id = Number(p.id);
  if (!Number.isFinite(id) || id <= 0) return null;
  return {
    id,
    name: String(p.name || p.model || `Profile #${id}`).slice(0, 120),
    model: String(p.model || p.name || '').slice(0, 120),
    provider: String(p.provider || p.format || '').slice(0, 60),
    isDefault: Boolean(p.is_default || p.is_active || p.isDefault),
  };
}

function registerProgramIntakeRoutes(app, {
  artexUpstream,
  scopeTargets,
  programPolicy,
  store,
  assertPublicHost,
  asyncRoute,
  scopeFilePath = path.join(__dirname, '..', 'config', 'scope.json'),
  fetchImpl = global.fetch,
}) {
  const wrap = typeof asyncRoute === 'function'
    ? asyncRoute
    : (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

  app.get('/api/program-intake/models', wrap(async (req, res) => {
    if (!artexUpstream || !artexUpstream.configured()) {
      return res.json({
        ok: true,
        artexConnected: false,
        profiles: [],
        detail: 'ARTEX is not configured — deterministic parser fallback is active.',
      });
    }
    const [profRes, healthRes] = await Promise.all([
      typeof artexUpstream.listLlmProfiles === 'function' ? artexUpstream.listLlmProfiles() : Promise.resolve({ ok: false }),
      typeof artexUpstream.health === 'function' ? artexUpstream.health() : Promise.resolve({ ok: true }),
    ]);
    const raw = (profRes.ok && Array.isArray(profRes.data?.profiles || profRes.data))
      ? (profRes.data.profiles || profRes.data)
      : [];
    const profiles = raw.map(sanitizeProfile).filter(Boolean);
    return res.json({
      ok: true,
      artexConnected: Boolean(healthRes.ok && profRes.ok),
      profiles,
      detail: profRes.ok ? null : (profRes.detail || 'Could not list ARTEX LLM profiles'),
    });
  }));

  app.post('/api/program-intake/chat', wrap(async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const url = typeof body.url === 'string' ? body.url.trim().slice(0, 1000) : '';
    const text = typeof body.text === 'string' ? body.text.slice(0, 120_000) : '';
    const message = typeof body.message === 'string' ? body.message.slice(0, 16_000) : '';
    const conversationId = body.conversationId !== undefined && body.conversationId !== null && String(body.conversationId).trim()
      ? String(body.conversationId).trim().slice(0, 80)
      : null;
    const llmProfileId = body.llmProfileId !== undefined && body.llmProfileId !== null && Number.isFinite(Number(body.llmProfileId))
      ? Number(body.llmProfileId)
      : null;
    const previousRecommendation = body.previousRecommendation && typeof body.previousRecommendation === 'object'
      ? body.previousRecommendation
      : null;

    const result = await programIntake.chatWithArtexIntake({
      artexUpstream,
      url,
      text,
      message,
      conversationId,
      llmProfileId,
      previousRecommendation,
      assertPublicHost,
      fetchImpl,
    });

    if (!result.ok) {
      return res.status(result.status || 400).json({
        ok: false,
        error: result.error || 'INTAKE_FAILED',
        detail: result.detail || 'Could not process program intake',
      });
    }

    try {
      if (store && typeof store.audit === 'function') {
        store.audit('program.intake.chat', {
          mode: result.mode,
          model: result.model,
          platform: result.recommendation?.platform || null,
          program: result.recommendation?.programName || null,
          outOfScopeHosts: result.recommendation?.outOfScope?.hosts?.length || 0,
        });
      }
    } catch (_) { /* best effort */ }

    return res.json(result);
  }));

  app.post('/api/program-intake/apply', wrap(async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const result = programIntake.applyProgramRecommendation({
      recommendation: body.recommendation,
      profile: body.profile || null,
      scopeTargets,
      programPolicyModule: programPolicy,
      scopeFilePath,
      store,
      enforceImportedScope: body.enforceImportedScope !== false,
      persistOutOfScope: body.persistOutOfScope !== false,
      saveProgram: body.saveProgram !== false,
    });

    if (!result.ok) {
      return res.status(result.status || 400).json(result);
    }
    return res.json(result);
  }));
}

module.exports = { registerProgramIntakeRoutes };
