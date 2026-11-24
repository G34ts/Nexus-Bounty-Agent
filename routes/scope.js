'use strict';

/**
 * NEXUS-BOUNTY :: imported scope & preset routes
 * ---------------------------------------------------------------------------
 * Uses its own 2 MB JSON parser so large program CSV uploads bypass the 128 KB
 * cap applied to the rest of the API. Mounted behind the rate limiter and
 * X-Nexus-Token gate in server.js.
 */

function registerScopeRoutes(app, { express, scopeTargets, scopePresets, store }) {
  const scopeBody = express.json({ limit: '2mb' });

  app.get('/api/scope', (req, res) => {
    const doc = scopeTargets.readDoc();
    const byType = doc.entries.reduce((acc, entry) => {
      acc[entry.type] = (acc[entry.type] || 0) + 1;
      return acc;
    }, {});
    res.json({
      ok: true,
      enforced: doc.enforced,
      source: doc.source,
      importedAt: doc.importedAt,
      counts: {
        entries: doc.entries.length,
        scannable: doc.entries.filter((entry) => entry.scannable).length,
        unscannable: doc.entries.filter((entry) => !entry.scannable).length,
        byType,
      },
      entries: doc.entries,
    });
  });

  app.post('/api/scope/import', scopeBody, (req, res) => {
    const csv = typeof req.body?.csv === 'string' ? req.body.csv : '';
    if (!csv.trim()) return res.status(400).json({ ok: false, error: 'EMPTY_CSV', detail: 'paste or upload a CSV first' });
    const result = scopeTargets.importCsv(csv, {
      source: typeof req.body?.source === 'string' ? req.body.source.slice(0, 200) : null,
      enforced: req.body?.enforced !== false,
      replace: req.body?.replace !== false,
    });
    if (!result.ok) return res.status(400).json(result);
    try {
      store.audit('scope.imported', {
        source: result.doc.source,
        entries: result.summary.entries,
        scannable: result.summary.scannable,
        rejected: result.summary.rejected,
        enforced: result.doc.enforced,
      });
    } catch (_) { /* audit is best effort */ }
    res.json({ ok: true, enforced: result.doc.enforced, source: result.doc.source, summary: result.summary, rejected: result.rejected, entries: result.doc.entries });
  });

  app.post('/api/scope/enforce', scopeBody, (req, res) => {
    const doc = scopeTargets.readDoc();
    if (!doc.entries.length) return res.status(409).json({ ok: false, error: 'NO_SCOPE_IMPORTED', detail: 'import a CSV before enforcing it' });
    doc.enforced = req.body?.enforced !== false;
    const saved = scopeTargets.writeDoc(doc);
    try { store.audit('scope.enforced', { enforced: saved.enforced, entries: saved.entries.length }); } catch (_) { /* best effort */ }
    res.json({ ok: true, enforced: saved.enforced });
  });

  app.delete('/api/scope', (req, res) => {
    const saved = scopeTargets.clear();
    try { store.audit('scope.cleared', { entries: 0 }); } catch (_) { /* best effort */ }
    res.json({ ok: true, enforced: saved.enforced, entries: saved.entries.length });
  });

  app.get('/api/scope/presets', (req, res) => {
    res.json({ ok: true, presets: scopePresets.list() });
  });

  app.post('/api/scope/presets', scopeBody, (req, res) => {
    const doc = scopeTargets.readDoc();
    const result = scopePresets.save(req.body?.name, doc, { enforced: req.body?.enforced });
    if (!result.ok) return res.status(400).json(result);
    try { store.audit('scope.preset.saved', { name: result.preset.name, entries: result.preset.entries }); } catch (_) { /* best effort */ }
    res.json({ ok: true, preset: result.preset });
  });

  app.post('/api/scope/presets/:slug/apply', (req, res) => {
    const result = scopePresets.apply(req.params.slug);
    if (!result.ok) return res.status(404).json(result);
    const saved = scopeTargets.writeDoc(result.doc);
    try { store.audit('scope.preset.applied', { slug: result.preset.slug, entries: saved.entries.length, enforced: saved.enforced }); } catch (_) { /* best effort */ }
    res.json({ ok: true, preset: result.preset.name, enforced: saved.enforced, source: saved.source, importedAt: saved.importedAt, entries: saved.entries });
  });

  app.delete('/api/scope/presets/:slug', (req, res) => {
    const result = scopePresets.remove(req.params.slug);
    if (!result.ok) return res.status(404).json(result);
    try { store.audit('scope.preset.deleted', { slug: result.slug }); } catch (_) { /* best effort */ }
    res.json({ ok: true, slug: result.slug });
  });
}

module.exports = { registerScopeRoutes };
