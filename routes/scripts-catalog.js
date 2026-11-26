'use strict';

/**
 * NEXUS-BOUNTY :: scripts, hunt, writeups, program intake, payloads & rules routes
 */

function registerScriptsCatalogRoutes(app, {
  scriptRegistry,
  scriptEngine,
  scriptRoles,
  activeScriptRuns,
  startScriptRun,
  vetTarget,
  store,
  queryLimit,
  asyncRoute,
  hunt,
  writeups,
  programPolicy,
  LIBRARY_TEMPLATES,
  packHits,
  version,
}) {
  app.get('/api/scripts', (req, res) => {
    res.json({
      ok: true,
      scripts: scriptRegistry.list(),
      categories: scriptRegistry.categories(),
      active: [...activeScriptRuns.values()],
    });
  });

  app.get('/api/scripts/runs', (req, res) => {
    const limit = queryLimit(req.query.limit, 50, 200);
    res.json({ ok: true, runs: store.listScriptRuns(limit) });
  });

  app.get('/api/scripts/runs/:id', (req, res) => {
    const run = store.getScriptRun(req.params.id);
    if (!run) return res.status(404).json({ ok: false, error: 'NOT_FOUND' });
    res.json({ ok: true, run });
  });

  app.get('/api/scripts/:id', (req, res) => {
    const template = scriptRegistry.get(req.params.id);
    if (!template) return res.status(404).json({ ok: false, error: 'UNKNOWN_SCRIPT' });
    const { run, ...meta } = template;
    res.json({ ok: true, script: meta });
  });

  app.post('/api/scripts/run', asyncRoute(async (req, res) => {
    const body = req.body || {};
    const template = scriptRegistry.get(body.id);
    if (!template) return res.status(404).json({ ok: false, error: 'UNKNOWN_SCRIPT' });

    if (template.intrusive && body.confirm !== true) {
      return res.status(400).json({
        ok: false,
        error: 'CONFIRM_REQUIRED',
        detail: `${template.name} is intrusive. Send confirm:true after reading the template description.`,
      });
    }

    let rolesInput;
    if (body.roles !== undefined && body.roles !== null && body.roles !== '') {
      const bytes = Buffer.byteLength(typeof body.roles === 'string' ? body.roles : JSON.stringify(body.roles));
      if (bytes > 16 * 1024) {
        return res.status(413).json({ ok: false, error: 'ROLES_TOO_LARGE', detail: 'roles payload above 16 KB' });
      }
      try {
        const parsed = scriptRoles.parseRoles(body.roles);
        if (!parsed.size) throw new Error('roles: no identity found');
        rolesInput = body.roles;
      } catch (err) {
        return res.status(400).json({ ok: false, error: 'INVALID_ROLES', detail: String(err.message || err).slice(0, 200) });
      }
    }

    let targetUrl;
    try {
      targetUrl = scriptEngine.normalizeTarget(body.target);
    } catch (err) {
      return res.status(400).json({ ok: false, error: 'INVALID_TARGET', detail: err.message });
    }

    const vet = await vetTarget(targetUrl.hostname);
    if (!vet.ok) {
      return res.status(403).json({ ok: false, error: vet.code, detail: vet.reason });
    }

    let targetRecord = vet.target;
    if (!targetRecord) {
      try {
        targetRecord = store.createTarget({ apexDomain: vet.domain });
      } catch (_) {
        targetRecord = store.getTargetByDomain(vet.domain);
      }
    }

    const params = body.params && typeof body.params === 'object' ? body.params : {};
    const options = {
      maxRequests: Math.min(1000, Math.max(1, Number(body.maxRequests) || 120)),
      timeoutMs: Math.min(60_000, Math.max(1000, Number(body.timeoutMs) || 12_000)),
      runTimeoutMs: Math.min(300_000, Math.max(5000, Number(body.runTimeoutMs) || 120_000)),
      cookie: typeof body.cookie === 'string' ? body.cookie.slice(0, 4096) : '',
      headers: body.headers && typeof body.headers === 'object' ? body.headers : {},
      roles: rolesInput,
      userAgent: typeof body.userAgent === 'string' ? body.userAgent.slice(0, 300) : '',
      delayMs: Math.min(5000, Math.max(0, Number(body.delayMs) || 0)),
      persist: body.persist !== false,
    };

    const reqProxyMode = String(body.proxyMode || '').toLowerCase();
    if (reqProxyMode === 'auto' && require('../lib/egress-profiles').hasAuthenticatedTraffic(options)) {
      return res.status(422).json({
        ok: false,
        error: 'PUBLIC_PROXY_AUTH_BLOCKED',
        detail: 'Refusing to send authenticated cookies, Authorization headers, or roles through a public proxy pool. Use a Private egress profile or Direct egress.',
      });
    }

    const started = await startScriptRun({
      template,
      target: targetUrl.toString(),
      params,
      options,
      targetRecord,
    });

    if (body.wait === true) {
      const deadline = Date.now() + options.runTimeoutMs + 5000;
      while (Date.now() < deadline) {
        const run = store.getScriptRun(started.runId);
        if (run && run.status !== 'running') return res.json({ ok: true, run });
        await new Promise((resolve) => setTimeout(resolve, 250));
      }
      return res.status(202).json({ ok: true, ...started, detail: 'still running' });
    }

    res.status(202).json({ ok: true, ...started });
  }));

  app.get('/api/hunt', (req, res) => {
    res.json({
      ok: true,
      version,
      counts: hunt.counts(),
      families: hunt.families(),
      packs: hunt.packs().map((p) => ({
        id: p.id,
        label: p.label,
        intent: p.intent,
        severity: p.severity,
        tags: p.tags,
        excludeTags: p.excludeTags,
        scan: p.scan,
        skip: p.skip,
        manualCount: p.manualCount,
      })),
    });
  });

  app.get('/api/writeups', (req, res) => {
    const rows = writeups.search({
      q: req.query.q,
      class: req.query.class,
      severity: req.query.severity,
    }, req.query.limit);
    res.json({ ok: true, count: rows.length, counts: writeups.counts(), cases: rows });
  });

  app.get('/api/writeups/fp', (req, res) => {
    const rows = writeups.falsePositive({
      q: req.query.q,
      closes: req.query.closes,
    }, req.query.limit);
    res.json({ ok: true, count: rows.length, counts: writeups.counts(), falsePositives: rows });
  });

  app.get('/api/writeups/fp/:id', (req, res) => {
    const entry = writeups.FALSE_POSITIVES.find((row) => row.id === String(req.params.id).toLowerCase());
    if (!entry) return res.status(404).json({ ok: false, error: 'FP_NOT_FOUND' });
    res.json({ ok: true, falsePositive: entry, gate: writeups.fpCheck(entry.id) });
  });

  app.get('/api/writeups/:id', (req, res) => {
    const entry = writeups.get(req.params.id);
    if (!entry) return res.status(404).json({ ok: false, error: 'CASE_NOT_FOUND' });
    const observed = typeof req.query.observed === 'string' ? req.query.observed : '';
    res.json({
      ok: true,
      case: entry,
      bypass: writeups.bypassesFor(entry.id, observed),
      brief: writeups.brief(entry.id),
    });
  });

  function withProgramAllowlist(parsed) {
    if (!parsed.ok) return parsed;
    const blocked = new Set(parsed.profile.config?.blockedTemplates || []);
    const allowed = LIBRARY_TEMPLATES.filter((id) => !blocked.has(id));
    parsed.profile.config.libraryScripts = allowed.length ? allowed : ['exposed-files'];
    parsed.profile.config.libraryCount = allowed.length;
    return parsed;
  }

  function programBody(req) {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const text = typeof body.text === 'string' ? body.text : '';
    if (!text.trim()) return { error: 'MISSING_POLICY_TEXT' };
    if (text.length > 120_000) return { error: 'POLICY_TOO_LARGE' };
    return {
      text,
      name: typeof body.name === 'string' ? body.name.slice(0, 80) : undefined,
      slug: typeof body.slug === 'string' ? body.slug.slice(0, 80) : undefined,
    };
  }

  app.post('/api/program/intake', (req, res) => {
    const body = programBody(req);
    if (body.error) return res.status(400).json({ ok: false, error: body.error, detail: body.error === 'MISSING_POLICY_TEXT' ? 'paste the policy text first' : 'policy text is larger than 120 KB' });
    const parsed = withProgramAllowlist(programPolicy.parse(body.text, { name: body.name, slug: body.slug }));
    if (!parsed.ok) return res.status(400).json(parsed);
    res.json(parsed);
  });

  app.get('/api/program/classes', (req, res) => {
    const classes = (programPolicy.EXCLUSION_RULES || []).map((row) => ({ id: row.id, label: row.label }));
    res.json({ ok: true, classes, count: classes.length });
  });

  app.get('/api/program/profiles', (req, res) => {
    res.json({ ok: true, profiles: programPolicy.list(), dir: 'config/programs' });
  });

  app.post('/api/program/profiles', (req, res) => {
    const body = programBody(req);
    if (body.error) return res.status(400).json({ ok: false, error: body.error });
    const parsed = withProgramAllowlist(programPolicy.parse(body.text, { name: body.name, slug: body.slug }));
    if (!parsed.ok) return res.status(400).json(parsed);
    const stored = programPolicy.saveProfile(parsed.profile);
    store.audit('program.save', { slug: parsed.profile.slug, asset: parsed.profile.assets?.primaryAsset || '' });
    res.status(201).json({ ok: true, ...stored, profile: parsed.profile });
  });

  app.get('/api/program/profiles/:slug', (req, res) => {
    const loaded = programPolicy.load(req.params.slug);
    if (!loaded.ok) return res.status(404).json(loaded);
    res.json(loaded);
  });

  app.delete('/api/program/profiles/:slug', (req, res) => {
    const removed = programPolicy.remove(req.params.slug);
    if (!removed.ok) return res.status(404).json(removed);
    store.audit('program.remove', { slug: removed.removed });
    res.json(removed);
  });

  app.get('/api/payloads', (req, res) => {
    const rows = hunt.search({
      family: req.query.family,
      context: req.query.context,
      q: req.query.q,
      tag: req.query.tag,
      limit: req.query.limit,
    });
    res.json({ ok: true, count: rows.length, families: hunt.families(), payloads: rows });
  });

  app.post('/api/payloads/synthesize', (req, res) => {
    const { family, context, payload, encodings, limit } = req.body || {};
    if (!family && !payload) {
      return res.status(400).json({ ok: false, error: 'MISSING_FAMILY', detail: 'send family or payload' });
    }
    if (payload !== undefined && (typeof payload !== 'string' || payload.length > 2000)) {
      return res.status(400).json({ ok: false, error: 'INVALID_PAYLOAD' });
    }
    if (encodings !== undefined && (!Array.isArray(encodings) || encodings.length > 12)) {
      return res.status(400).json({ ok: false, error: 'INVALID_ENCODINGS' });
    }
    try {
      const result = hunt.synthesize({ family, context, payload, encodings, limit });
      res.json({ ok: true, ...result });
    } catch (err) {
      if (err.code === 'UNKNOWN_FAMILY') {
        return res.status(400).json({ ok: false, error: err.code, detail: err.message });
      }
      throw err;
    }
  });

  app.get('/api/rules', (req, res) => {
    const scanId = typeof req.query.scan === 'string' && req.query.scan ? req.query.scan : null;
    const findings = scanId ? store.findingsForScan(scanId) : [];
    const packs = hunt.packs().map((pack) => ({
      ...pack,
      hits: scanId ? packHits(pack, findings) : null,
    }));
    res.json({ ok: true, packs, scanId, counts: hunt.counts() });
  });

  app.get('/api/rules/:id', (req, res) => {
    const pack = hunt.packById(req.params.id);
    if (!pack) return res.status(404).json({ ok: false, error: 'PACK_NOT_FOUND' });
    res.json({ ok: true, pack, scanOptions: hunt.packToScanOptions(pack.id) });
  });

  app.post('/api/rules/:id/apply', (req, res) => {
    try {
      res.json({ ok: true, options: hunt.packToScanOptions(req.params.id) });
    } catch (err) {
      if (err.code === 'UNKNOWN_PACK') {
        return res.status(404).json({ ok: false, error: err.code, detail: err.message });
      }
      throw err;
    }
  });

  app.post('/api/rules/merge', (req, res) => {
    const { ids } = req.body || {};
    if (!Array.isArray(ids) || ids.length > 20) {
      return res.status(400).json({ ok: false, error: 'INVALID_SELECTION', detail: 'ids must be an array (max 20)' });
    }
    try {
      res.json({ ok: true, ...hunt.mergePacks(ids) });
    } catch (err) {
      if (err.code === 'EMPTY_SELECTION') return res.status(400).json({ ok: false, error: err.code });
      if (err.code === 'UNKNOWN_PACK') return res.status(400).json({ ok: false, error: err.code, detail: err.message });
      throw err;
    }
  });
}

module.exports = { registerScriptsCatalogRoutes };
