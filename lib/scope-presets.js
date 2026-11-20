'use strict';

/**
 * NEXUS-BOUNTY :: scope presets
 * ---------------------------------------------------------------------------
 * An imported scope list + its enforce flag, saved under a name so the same
 * program can be pinned for a scan without re-uploading the CSV and re-clicking
 * the controls. A preset is a snapshot of the active scope document; it never
 * changes the active scope by itself — `apply` returns the doc and the caller
 * persists it, so this module never writes config/scope-targets.json.
 *
 * One file per preset under config/scope-presets/<slug>.json, so a preset is
 * inspectable, diffable and removable without touching the others.
 */

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const DIR = process.env.NEXUS_SCOPE_PRESET_DIR
  ? path.resolve(process.env.NEXUS_SCOPE_PRESET_DIR)
  : path.join(ROOT, 'config', 'scope-presets');

/** lowercase, dash-separated, no path traversal, bounded length. */
function slugify(name) {
  return String(name || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
}

function fileFor(slug) {
  return path.join(DIR, `${slug}.json`);
}

function cleanEntries(entries) {
  return (Array.isArray(entries) ? entries : []).filter((entry) => entry && entry.type && entry.host);
}

function readPreset(slug) {
  try {
    const raw = JSON.parse(fs.readFileSync(fileFor(slug), 'utf8'));
    if (!raw || !Array.isArray(raw.entries)) return null;
    return {
      name: String(raw.name || slug),
      slug,
      source: raw.source || null,
      savedAt: raw.savedAt || null,
      enforced: Boolean(raw.enforced),
      entries: cleanEntries(raw.entries),
    };
  } catch (_) {
    return null;
  }
}

function summary(preset) {
  return {
    name: preset.name,
    slug: preset.slug,
    entries: preset.entries.length,
    scannable: preset.entries.filter((entry) => entry.scannable).length,
    enforced: preset.enforced,
    savedAt: preset.savedAt,
    source: preset.source,
  };
}

function list() {
  let files = [];
  try { files = fs.readdirSync(DIR).filter((name) => name.endsWith('.json')); } catch (_) { return []; }
  return files
    .map((name) => readPreset(name.replace(/\.json$/, '')))
    .filter(Boolean)
    .map(summary)
    .sort((a, b) => a.name.localeCompare(b.name));
}

function get(name) {
  return readPreset(slugify(name));
}

/** Snapshot the given scope document (or the active one) under `name`. */
function save(name, doc = {}, { enforced } = {}) {
  const slug = slugify(name);
  if (!slug) return { ok: false, error: 'INVALID_NAME', detail: 'a preset name needs at least one letter or digit' };
  const entries = cleanEntries(doc.entries);
  if (!entries.length) return { ok: false, error: 'EMPTY_SCOPE', detail: 'import a scope list before saving a preset' };
  const payload = {
    name: String(name).trim().slice(0, 80),
    savedAt: new Date().toISOString(),
    source: doc.source || null,
    enforced: enforced === undefined ? Boolean(doc.enforced) : Boolean(enforced),
    entries,
  };
  fs.mkdirSync(DIR, { recursive: true });
  const target = fileFor(slug);
  const tmp = `${target}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(payload, null, 1)}\n`, 'utf8');
  fs.renameSync(tmp, target);
  return { ok: true, preset: summary({ ...payload, slug }) };
}

function remove(name) {
  const slug = slugify(name);
  if (!slug) return { ok: false, error: 'INVALID_NAME', detail: 'no preset name supplied' };
  try {
    fs.unlinkSync(fileFor(slug));
    return { ok: true, slug };
  } catch (err) {
    return { ok: false, error: 'NOT_FOUND', detail: String(err.message || err) };
  }
}

/**
 * Resolve a preset to the scope document the caller should persist.
 * @returns {{ok:boolean, preset?:object, doc?:object, error?:string, detail?:string}}
 */
function apply(name) {
  const preset = readPreset(slugify(name));
  if (!preset) return { ok: false, error: 'NOT_FOUND', detail: 'no preset with that name' };
  return {
    ok: true,
    preset,
    doc: {
      source: `preset: ${preset.name}`,
      importedAt: new Date().toISOString(),
      enforced: preset.enforced,
      entries: preset.entries,
    },
  };
}

module.exports = { DIR, slugify, list, get, save, remove, apply };