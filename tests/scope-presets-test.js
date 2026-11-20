'use strict';

/**
 * Scope presets regression.
 *
 * Pins:
 *   - a preset snapshots the active scope list + enforce flag under a name;
 *   - apply returns a scope document (never writes the active file itself);
 *   - the API saves, lists, applies and deletes a preset, and applying restores
 *     the active imported scope.
 *
 * Isolated with NEXUS_SCOPE_PRESET_DIR / NEXUS_SCOPE_TARGETS so the real config
 * is never touched.
 *
 * Run: node tests/scope-presets-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-preset-'));
process.env.NEXUS_SCOPE_PRESET_DIR = path.join(TMP, 'presets');
process.env.NEXUS_SCOPE_TARGETS = path.join(TMP, 'scope-targets.json');
process.env.NEXUS_DB_PATH = path.join(TMP, 'preset.db');
process.env.NEXUS_LOG_DIR = path.join(TMP, 'logs');
const PORT = 4640 + Math.floor(Math.random() * 120);
process.env.PORT = String(PORT);
process.env.NEXUS_PORT = String(PORT);
process.env.BIND = '127.0.0.1';
fs.mkdirSync(process.env.NEXUS_LOG_DIR, { recursive: true });

const { server } = require('../server');
const presets = require('../lib/scope-presets');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}
function request(port, method, pathname, body) {
  return new Promise((resolve) => {
    const payload = body === undefined ? null : JSON.stringify(body);
    const req = http.request({
      host: '127.0.0.1', port, path: pathname, method, timeout: 15000,
      headers: payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {},
    }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => { let parsed = null; try { parsed = JSON.parse(data); } catch (_) { parsed = { raw: data }; } resolve({ status: res.statusCode, body: parsed, text: data }); });
    });
    req.on('error', (e) => resolve({ status: 0, body: { error: e.message }, text: '' }));
    req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: { error: 'timeout' }, text: '' }); });
    if (payload) req.write(payload);
    req.end();
  });
}

(async () => {
  /* ---- unit ---- */
  const doc = { source: 'acme.csv', enforced: true, entries: [
    { type: 'DOMAIN', host: 'acme.test', scannable: true },
    { type: 'WILDCARD', host: '*.acme.test', scannable: true },
  ] };
  check('an empty name is rejected', presets.save('', doc).error === 'INVALID_NAME');
  check('an empty scope is rejected', presets.save('x', { entries: [] }).error === 'EMPTY_SCOPE');
  const saved = presets.save('Acme Program', doc);
  check('save returns a summary with a slug', saved.ok && saved.preset.slug === 'acme-program' && saved.preset.entries === 2, JSON.stringify(saved.preset));
  check('list shows the preset', presets.list().length === 1 && presets.list()[0].name === 'Acme Program');
  check('get returns its entries', (presets.get('acme-program') || {}).entries.length === 2);
  const applied = presets.apply('acme-program');
  check('apply returns a scope doc with the preset source', applied.ok && applied.doc.source === 'preset: Acme Program' && applied.doc.enforced === true && applied.doc.entries.length === 2);
  check('applying an unknown preset is NOT_FOUND', presets.apply('nope').error === 'NOT_FOUND');

  /* ---- API ---- */
  const csv = 'identifier,asset_type\nacme.test,DOMAIN\n*.acme.test,WILDCARD\n';
  const imported = await request(PORT, 'POST', '/api/scope/import', { csv, source: 'acme.csv', enforced: true });
  check('scope import sets the active list', imported.status === 200 && imported.body.summary.entries === 2, `HTTP ${imported.status}`);

  const savedApi = await request(PORT, 'POST', '/api/scope/presets', { name: 'Acme API' });
  check('save endpoint snapshots the active list', savedApi.status === 200 && savedApi.body.preset.entries === 2, `HTTP ${savedApi.status}`);

  const listApi = await request(PORT, 'GET', '/api/scope/presets');
  check('list endpoint returns the presets', listApi.status === 200 && listApi.body.presets.some((p) => p.slug === 'acme-api'));

  await request(PORT, 'DELETE', '/api/scope');
  const cleared = await request(PORT, 'GET', '/api/scope');
  check('the active scope can be cleared', cleared.body.counts.entries === 0);

  const applyApi = await request(PORT, 'POST', '/api/scope/presets/acme-api/apply');
  check('apply endpoint restores the scope', applyApi.status === 200 && applyApi.body.entries.length === 2 && applyApi.body.enforced === true, `HTTP ${applyApi.status}`);
  const after = await request(PORT, 'GET', '/api/scope');
  check('the restored scope is the active one', after.body.counts.entries === 2);

  const delApi = await request(PORT, 'DELETE', '/api/scope/presets/acme-api');
  check('delete endpoint removes the preset', delApi.status === 200);
  const delAgain = await request(PORT, 'DELETE', '/api/scope/presets/acme-api');
  check('deleting a missing preset 404s', delAgain.status === 404);

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  try { server.close(); } catch (_) { /* ignore */ }
  process.exit(failures.length ? 1 : 0);
})().catch((err) => { console.error(err.stack || err.message); try { server.close(); } catch (_) { /* ignore */ } process.exit(1); });