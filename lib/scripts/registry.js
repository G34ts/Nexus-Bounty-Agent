'use strict';

/**
 * NEXUS-BOUNTY :: script template registry
 * ---------------------------------------------------------------------------
 * Templates are plain CommonJS modules in ./templates. Each one exports the
 * metadata the UI renders and a `run(ctx)` function the engine calls. The
 * registry validates the shape at load time so a typo in a template cannot
 * become a runtime surprise in the middle of an engagement.
 */

const fs = require('node:fs');
const path = require('node:path');

const TEMPLATE_DIR = path.join(__dirname, 'templates');
const SEVERITIES = new Set(['Critical', 'High', 'Med', 'Low']);
const ID_RE = /^[a-z0-9][a-z0-9-]{1,63}$/;

let cache = null;

function fail(file, message) {
  throw new Error(`script template ${file}: ${message}`);
}

function validate(file, mod) {
  if (!mod || typeof mod !== 'object') fail(file, 'module.exports must be an object');
  if (!ID_RE.test(String(mod.id || ''))) fail(file, 'id must be lowercase kebab-case');
  if (!mod.name || typeof mod.name !== 'string') fail(file, 'name is required');
  if (!mod.category || typeof mod.category !== 'string') fail(file, 'category is required');
  if (!SEVERITIES.has(mod.severity)) fail(file, `severity must be one of ${[...SEVERITIES].join(', ')}`);
  if (!mod.description || typeof mod.description !== 'string') fail(file, 'description is required');
  if (typeof mod.run !== 'function') fail(file, 'run(ctx) is required');
  if (mod.params !== undefined && !Array.isArray(mod.params)) fail(file, 'params must be an array');
  for (const param of mod.params || []) {
    if (!param || !/^[a-zA-Z][a-zA-Z0-9_]*$/.test(String(param.name || ''))) {
      fail(file, 'every param needs a JS-safe name');
    }
    if (!param.label) fail(file, `param ${param.name} needs a label`);
    if (param.type && !['string', 'number', 'boolean', 'select', 'textarea'].includes(param.type)) {
      fail(file, `param ${param.name} has an unknown type`);
    }
  }
  return {
    id: mod.id,
    name: mod.name,
    category: mod.category,
    severity: mod.severity,
    description: mod.description,
    tags: Array.isArray(mod.tags) ? mod.tags.map(String) : [],
    params: (mod.params || []).map((param) => ({
      name: param.name,
      label: param.label,
      type: param.type || 'string',
      default: param.default ?? '',
      required: Boolean(param.required),
      placeholder: param.placeholder || '',
      help: param.help || '',
      options: Array.isArray(param.options) ? param.options.map(String) : [],
    })),
    intrusive: Boolean(mod.intrusive),
    requires: Array.isArray(mod.requires) ? mod.requires.map(String) : [],
    /* Proof-logic revision. Bump only when the proof itself changes, so old
       experiments become identifiable as stale (see lib/proof-provenance.js). */
    proofVersion: Number.isInteger(mod.proofVersion) && mod.proofVersion > 0 ? mod.proofVersion : 1,
    run: mod.run,
  };
}

function load() {
  if (cache) return cache;
  if (!fs.existsSync(TEMPLATE_DIR)) {
    cache = [];
    return cache;
  }
  const files = fs.readdirSync(TEMPLATE_DIR).filter((name) => name.endsWith('.js')).sort();
  const seen = new Set();
  const templates = [];
  for (const file of files) {
    const full = path.join(TEMPLATE_DIR, file);
    let mod;
    try {
      mod = require(full);
    } catch (err) {
      throw new Error(`script template ${file} failed to load: ${err.message}`);
    }
    const template = validate(file, mod);
    if (seen.has(template.id)) fail(file, `duplicate id ${template.id}`);
    seen.add(template.id);
    templates.push(template);
  }

  /* Generated family probes: one template per payload family, adapted from
     lib/scripts/family-scripts.js. They are not files in templates/ because
     they share one adapter and must stay in lockstep with the forge definitions
     (a second copy would drift the moment a payload is added). */
  let familyTemplates = [];
  try {
    familyTemplates = require('./family-templates').list();
  } catch (err) {
    throw new Error(`family templates failed to load: ${err.message}`);
  }
  for (const mod of familyTemplates) {
      const template = validate('family-templates.js', mod);
      if (seen.has(template.id)) fail('family-templates.js', `duplicate id ${template.id}`);
      seen.add(template.id);
      templates.push(template);
    }

    /* CVE library: the 145k-row corpus as two templates (inventory, sweep). Same
       adapter pattern as the family probes: one catalog, no generated files. */
    let cveTemplates = [];
    try {
      cveTemplates = require('./cve-templates').list();
    } catch (err) {
      throw new Error(`cve templates failed to load: ${err.message}`);
    }
    for (const mod of cveTemplates) {
      const template = validate('cve-templates.js', mod);
      if (seen.has(template.id)) fail('cve-templates.js', `duplicate id ${template.id}`);
      seen.add(template.id);
      templates.push(template);
    }

  templates.sort((a, b) => a.category.localeCompare(b.category) || a.name.localeCompare(b.name));
  cache = templates;
  return cache;
}

function publicMeta(template) {
  const { run, ...meta } = template;
  return meta;
}

function list() {
  return load().map(publicMeta);
}

function get(id) {
  return load().find((template) => template.id === String(id)) || null;
}

function categories() {
  const counts = new Map();
  for (const template of load()) {
    counts.set(template.category, (counts.get(template.category) || 0) + 1);
  }
  return [...counts.entries()].map(([name, count]) => ({ name, count }));
}

function reload() {
  cache = null;
  return load();
}

module.exports = { list, get, categories, reload, TEMPLATE_DIR };
