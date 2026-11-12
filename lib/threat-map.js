'use strict';
/**
 * NEXUS-BOUNTY :: threat map
 * ---------------------------------------------------------------------------
 * A finding says "SQL injection on ?id=". An operator needs three more things
 * before it is actionable:
 *
 *   which adversary behaviour is this      -> MITRE ATT&CK technique
 *   what control removes it                -> MITRE D3FEND technique
 *   which Top-10 class does it belong to   -> OWASP Top 10 category
 *
 * All three corpora and all three join tables already exist. This module is the
 * join: family / primitive / CWE in, verified ids out.
 *
 * Honesty rules, because an id that is not in the corpus is worse than no id:
 *   - Every id emitted here is looked up in `config/kb/attack.json` or
 *     `config/kb/d3fend.json` first. A link-table id that the ontology no
 *     longer publishes is dropped and counted in `dropped`, never passed
 *     through.
 *   - A family with no CWE edge returns `mapped: false` with a reason, not a
 *     guessed technique. ATT&CK T1190 ("Exploit Public-Facing Application") is
 *     true of nearly every finding, which is exactly why spraying it on
 *     everything would be useless.
 *   - Deprecated and revoked techniques are excluded: they are in the STIX
 *     bundle for historical reasons, not for reporting.
 *
 *   const threat = require('./threat-map');
 *   threat.map({ family: 'family-sqli' });
 *   threat.forFinding(finding);
 */

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const KB_DIR = path.join(ROOT, 'config', 'kb');
const LINK_DIR = path.join(__dirname, 'kb');

const MAX_ATTACK = 5;
const MAX_D3FEND = 4;
const MAX_OWASP = 3;
/* A primitive like path-traversal owns four CWEs and each one brings its own
   edges; more than eight means the finding is being described by its category
   instead of by what was proven. */
const MAX_CWES = 8;

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (_) {
    return null;
  }
}

let cache = null;

function load() {
  if (cache) return cache;
  cache = {
    attack: readJson(path.join(KB_DIR, 'attack.json')),
    d3fend: readJson(path.join(KB_DIR, 'd3fend.json')),
    owasp: readJson(path.join(KB_DIR, 'owasp.json')),
    familyMap: readJson(path.join(KB_DIR, 'cve-family-map.json')),
    primitives: readJson(path.join(LINK_DIR, 'cwe-primitive.json')),
    attackCwe: readJson(path.join(LINK_DIR, 'attack-cwe.json')),
    d3fendCwe: readJson(path.join(LINK_DIR, 'd3fend-cwe.json')),
    owaspCwe: readJson(path.join(LINK_DIR, 'owasp-cwe.json')),
  };
  cache.ready = Boolean(cache.attack?.techniques && cache.d3fend?.techniques && cache.owasp?.releases);
  return cache;
}

function reload() {
  cache = null;
  return load();
}

/* --------------------------------------------------------------- resolution */

const depth = (cwe) => Number(String(cwe).replace(/[^0-9]/g, '')) || 0;

/** `family:sqli`, `family-sqli` and `sqli` all name the same thing. */
function normalizeFamily(value) {
  const raw = String(value || '').trim();
  if (!raw) return null;
  const bare = raw.startsWith('family:') ? raw.slice('family:'.length) : raw;
  const stripped = bare.replace(/^family-/, '');
  return stripped ? `family-${stripped}` : null;
}

/**
 * The CWEs a finding can honestly be filed under.
 *
 * Order matters: an explicit CWE from a generated CVE module beats the family
 * default, because the CVE's own record says what it is. Within the family, the
 * deepest CWE number wins (CWE-89 over CWE-20) for the same reason the CVE
 * classifier does it: NVD lists the generic weakness first.
 */
function cwesFor(input = {}) {
  const kb = load();
  const found = new Map(); // cwe -> priority (lower is better)

  const push = (cwe, priority) => {
    const key = String(cwe || '').toUpperCase();
    if (!/^CWE-\d+$/.test(key)) return;
    if (!found.has(key) || found.get(key) > priority) found.set(key, priority);
  };

  const explicit = Array.isArray(input.cwe) ? input.cwe : input.cwe ? [input.cwe] : [];
  explicit.forEach((cwe) => push(cwe, 0));

  const family = normalizeFamily(input.family);
  if (family && kb.familyMap?.cwes) {
    for (const [cwe, entry] of Object.entries(kb.familyMap.cwes)) {
      if (String(entry.family || '') === family) push(cwe, 1);
    }
  }

  if (input.primitive && kb.primitives?.primitives) {
    const primitive = kb.primitives.primitives[String(input.primitive)];
    for (const cwe of primitive?.cwe || []) push(cwe, 1);
  }

  return [...found.entries()]
    .sort((a, b) => a[1] - b[1] || depth(b[0]) - depth(a[0]))
    .slice(0, MAX_CWES)
    .map(([cwe]) => cwe);
}

/* ------------------------------------------------------------------ mapping */

function tacticNames(shortnames) {
  const kb = load();
  const nameFor = new Map((kb.attack?.tactics || []).map((t) => [t.shortname, t.name]));
  return (shortnames || []).map((s) => nameFor.get(s) || s).filter(Boolean);
}

function attackFor(cwes) {
  const kb = load();
  const table = kb.attackCwe?.cwes || {};
  const ids = [];
  const dropped = [];
  for (const cwe of cwes) {
    for (const id of table[cwe] || []) {
      if (ids.includes(id)) continue;
      const tech = kb.attack.techniques[id];
      if (!tech) { dropped.push(id); continue; }
      if (tech.deprecated || tech.revoked) continue;
      ids.push(id);
    }
  }
  /* Table order is the curated signal: `attack-cwe.json` lists the entry vector
     first and the follow-on behaviour after it, so T1190 leads for SQL injection
     and T1059 leads for command injection. Re-sorting here would undo that. */
  return {
    list: ids.slice(0, MAX_ATTACK).map((id) => {
      const tech = kb.attack.techniques[id];
      return {
        id,
        name: tech.name,
        tactics: tech.tactics || [],
        tacticNames: tacticNames(tech.tactics),
        sub: Boolean(tech.sub),
      };
    }),
    dropped,
  };
}

/** D3FEND ships its techniques as an array; ATT&CK as an id-keyed object. */
function d3fendIndex(kb) {
  if (kb.d3fendIndex) return kb.d3fendIndex;
  const techniques = kb.d3fend?.techniques;
  const index = new Map();
  if (Array.isArray(techniques)) {
    for (const tech of techniques) if (tech?.id) index.set(tech.id, tech);
  } else if (techniques && typeof techniques === 'object') {
    for (const [id, tech] of Object.entries(techniques)) index.set(id, { id, ...tech });
  }
  kb.d3fendIndex = index;
  return index;
}

function d3fendFor(cwes) {
  const kb = load();
  const index = d3fendIndex(kb);
  const table = kb.d3fendCwe?.cwes || {};
  const ids = [];
  const dropped = [];
  for (const cwe of cwes) {
    for (const id of table[cwe] || []) {
      if (ids.includes(id)) continue;
      if (!index.has(id)) { dropped.push(id); continue; }
      ids.push(id);
    }
  }
  return {
    list: ids.slice(0, MAX_D3FEND).map((id) => {
      const tech = index.get(id);
      return { id, name: tech.name, tactic: tech.tactic || '', definition: tech.definition || '' };
    }),
    dropped,
  };
}

function owaspFor(cwes) {
  const kb = load();
  const table = kb.owaspCwe?.cwes || {};
  const edition = kb.owasp.current;
  const categories = kb.owasp.releases?.[edition] || [];
  const byShort = new Map(
    categories.map((cat) => [String(cat.id).split(':')[0], cat])
  );
  const seen = [];
  for (const cwe of cwes) {
    for (const short of table[cwe] || []) {
      const cat = byShort.get(String(short).toUpperCase());
      if (!cat) continue;
      if (!seen.some((s) => s.id === cat.id)) seen.push({ id: cat.id, title: cat.title, edition });
    }
  }
  return seen.slice(0, MAX_OWASP);
}

/**
 * Map one class of finding to the three corpora.
 * Returns `mapped: false` with a reason when nothing could be resolved, so a
 * caller can print "no ATT&CK edge for this class" instead of an empty chip
 * that looks like a bug.
 */
function map(input = {}) {
  const kb = load();
  if (!kb.ready) {
    return {
      ok: false,
      error: 'KB_MISSING',
      hint: 'python tools/build-kb.py --only attack --only d3fend --only owasp',
    };
  }
  const cwes = cwesFor(input);
  if (!cwes.length) {
    return {
      ok: true,
      mapped: false,
      reason: input.family ? `no CWE edge for ${input.family}` : 'no family or CWE supplied',
      cwes: [],
      attack: [],
      d3fend: [],
      owasp: [],
      dropped: [],
    };
  }
  const attack = attackFor(cwes);
  const d3fend = d3fendFor(cwes);
  return {
    ok: true,
    mapped: Boolean(attack.list.length || d3fend.list.length),
    cwes,
    attack: attack.list,
    d3fend: d3fend.list,
    owasp: owaspFor(cwes),
    dropped: [...new Set([...attack.dropped, ...d3fend.dropped])],
  };
}

/* --------------------------------------------------------------- reporting */

/** One line for the scan log: `T1059 Command and Scripting Interpreter (+1)`. */
function logLabel(input = {}) {
  const hit = map(input);
  if (!hit.ok || !hit.attack.length) return '';
  const [first] = hit.attack;
  const rest = hit.attack.length - 1;
  return `${first.id} ${first.name}${rest > 0 ? ` (+${rest})` : ''}`;
}

/**
 * Remediation sentence built from the D3FEND controls, appended to the
 * component-level advice the report already gives. D3FEND names the control,
 * not the vendor: "Database Query String Analysis" tells a defender what to
 * instrument even when the fix is a code change.
 */
function recommendation(input = {}) {
  const hit = map(input);
  if (!hit.ok || !hit.d3fend.length) return '';
  const names = hit.d3fend.map((d) => `${d.id} ${d.name}`);
  return `Defensive controls (D3FEND): ${names.join('; ')}.`;
}

/**
 * Enrich a persisted finding row. `raw_proof` carries the template id, tags and
 * any CVE classification, which is enough to resolve the family without the
 * caller passing anything else.
 */
function forFinding(finding = {}) {
  const proof = (() => {
    try {
      return JSON.parse(finding.raw_proof || finding.rawProof || '{}') || {};
    } catch (_) {
      return {};
    }
  })();
  const templateId = String(finding.template_id || finding.templateId || proof.script || proof.template || '');
  const family = templateId.startsWith('family:')
    ? templateId
    : (String(finding.tags || proof.family || '').split(',')[0].trim() || null);
  const cveId = proof.classification?.['cve-id'] || proof.cve || null;
  return map({ family, cve: cveId, cwe: proof.cwe || proof.cwes || null, primitive: proof.primitive || null });
}

module.exports = {
  map,
  cwesFor,
  forFinding,
  logLabel,
  recommendation,
  reload,
  _load: load,
};