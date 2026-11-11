'use strict';

/**
 * NEXUS-BOUNTY :: knowledge-base index
 * ---------------------------------------------------------------------------
 * The corpora in config/kb/ (CVEs, ATT&CK, D3FEND, OWASP) are only useful to
 * the agent if it can ask a question across them in one call. This module is
 * that call:
 *
 *   ask("log4j")                -> every corpus answers, each in its own shape
 *   primitive("shell upload")   -> CVEs of that primitive + the ATT&CK technique
 *                                  + the D3FEND countermeasure + the OWASP class
 *   coverage()                  -> what is loaded, what is missing, how stale
 *
 * The joins are explicit and small on purpose:
 *
 *   CWE  ->  ATT&CK technique      via lib/kb/attack-cwe.json
 *   CWE  ->  D3FEND technique      via lib/kb/d3fend-cwe.json
 *   CWE  ->  OWASP Top 10          via lib/kb/owasp-cwe.json
 *
 * Each of those tables is a hand-maintained, reviewable file, not a heuristic.
 * A CWE that is absent returns no cross-reference and says so; guessing a
 * defensive control for a CVE you cannot test is how a report becomes fiction.
 */

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const KB_DIR = process.env.NEXUS_KB_DIR ? path.resolve(process.env.NEXUS_KB_DIR) : path.join(ROOT, 'config', 'kb');
const LINK_DIR = path.join(__dirname, 'kb');
const cveRef = require('./cve-reference');

let cache = {};

function load(name, key = name) {
  if (cache[key] !== undefined) return cache[key];
  try {
    cache[key] = JSON.parse(fs.readFileSync(path.join(KB_DIR, `${name}.json`), 'utf8'));
  } catch (_) {
    cache[key] = null;
  }
  return cache[key];
}

function links(name) {
  try {
    return JSON.parse(fs.readFileSync(path.join(LINK_DIR, `${name}.json`), 'utf8'));
  } catch (_) {
    return null;
  }
}

function reload() {
  cache = {};
  return coverage();
}

/* ------------------------------------------------------------- per corpus */

const FIELDS = {
  cve: ['id', 'published', 'modified', 'status', 'score', 'severity', 'cvss', 'cwe', 'cpes', 'summary', 'exploited'],
};

function hits(text, needle) {
  if (!needle) return true;
  return String(text || '').toLowerCase().includes(needle);
}

function attackSearch(needle, limit) {
  const doc = load('attack');
  if (!doc) return { available: false };
  const rows = Object.values(doc.techniques || {})
    .filter((t) => !t.deprecated && !t.revoked)
    .filter((t) => hits(t.id, needle) || hits(t.name, needle) || hits(t.description, needle))
    .slice(0, limit)
    .map((t) => ({ id: t.id, name: t.name, tactics: t.tactics, sub: t.sub }));
  return { available: true, count: rows.length, rows };
}

function d3fendSearch(needle, limit) {
  const doc = load('d3fend');
  if (!doc) return { available: false };
  const rows = (doc.techniques || [])
    .filter((t) => hits(t.id, needle) || hits(t.name, needle) || hits(t.definition, needle))
    .slice(0, limit)
    .map((t) => ({ id: t.id, name: t.name, tactic: t.tactic }));
  return { available: true, count: rows.length, rows };
}

function owaspSearch(needle, limit) {
  const doc = load('owasp');
  if (!doc) return { available: false };
  const released = doc.releases?.[doc.current] || [];
  const rows = released
    .filter((c) => hits(c.id, needle) || hits(c.title, needle))
    .slice(0, limit);
  return { available: true, release: doc.current, count: rows.length, rows };
}

function cveSearch(needle, limit) {
  const kevDoc = load('kev');
  if (!kevDoc) return { available: false };
  const rows = (kevDoc.entries || [])
    .filter((e) => hits(e.id, needle) || hits(e.name, needle) || hits(e.vendor, needle) || hits(e.product, needle))
    .slice(0, limit)
    .map((e) => ({ id: e.id, vendor: e.vendor, product: e.product, dateAdded: e.dateAdded, ransomware: e.ransomware }));
  return {
    available: true,
    source: 'cisa-kev (authoritative for exploitation, but only the exploited subset)',
    count: rows.length,
    rows,
    fullCorpus: cveRef.indexAvailable() ? 'built: use cveReference.lookup(id) or byFamily(family)' : 'not built',
  };
}

function ask(question, { limit = 8 } = {}) {
  const needle = String(question || '').trim().toLowerCase();
  if (!needle) return { ok: false, error: 'EMPTY_QUERY' };
  return {
    ok: true,
    question,
    coverage: coverage(),
    cve: cveSearch(needle, limit),
    attack: attackSearch(needle, limit),
    d3fend: d3fendSearch(needle, limit),
    owasp: owaspSearch(needle, limit),
  };
}

/* ------------------------------------------------------- the cross-corpus join */

function primitive(name, { limit = 12 } = {}) {
  const needle = String(name || '').trim().toLowerCase();
  if (!needle) return { ok: false, error: 'EMPTY_PRIMITIVE' };

  /* 1. which CWE(s) describe this primitive, per the repo's own table */
  const mapDoc = links('cwe-primitive');
  if (!mapDoc) return { ok: false, error: 'LINK_TABLE_MISSING', detail: 'lib/kb/cwe-primitive.json' };
  /* Resolve by canonical key, then by an alias, then by a fuzzy contains — an
     operator types "shell upload", not "command-injection", and refusing that
     is a worse answer than resolving it to the one primitive it means. */
  const resolve = (entry) => {
    const key = String(entry || '').toLowerCase().trim();
    if (!key) return null;
    const table = mapDoc.primitives || {};
    if (table[key]) return key;
    for (const [name, meta] of Object.entries(table)) {
      if ((meta.aliases || []).some((a) => String(a).toLowerCase() === key)) return name;
    }
    const fuzzy = Object.entries(table).find(([name, meta]) =>
      name.includes(key) || key.includes(name)
      || (meta.aliases || []).some((a) => String(a).toLowerCase().includes(key) || key.includes(String(a).toLowerCase())));
    return fuzzy ? fuzzy[0] : null;
  };
  const canonical = resolve(name);
  if (!canonical) return { ok: false, error: 'UNKNOWN_PRIMITIVE', detail: `no CWE maps to "${name}"`, known: Object.keys(mapDoc.primitives || {}) };
  const canonicalCwes = (mapDoc.primitives[canonical].cwe || []).map((cwe) => ({
    cwe,
    family: null,
  }));
  const familyMapDoc = require('./cve-reference');
  const cwes = canonicalCwes.map((entry) => {
    const hit = familyMapDoc.lookupCwe ? familyMapDoc.lookupCwe(entry.cwe) : null;
    return { cwe: entry.cwe, family: hit?.family || null, template: hit?.template || null };
  });

  /* 2. CVE rows: KEV first (exploited), then the family probe that tests it */
  const families = [...new Set(cwes.map((c) => c.family).filter(Boolean))];
  const exploited = [];
  for (const cwe of cwes) {
    const found = cveRef.byFamily(cwe.family, { limit, exploitedOnly: true });
    if (found.ok) exploited.push(...found.rows.map((r) => ({ ...r, cwe: cwe.cwe })));
  }
  const seen = new Set();
  const uniqueExploited = exploited.filter((r) => (seen.has(r.id) ? false : seen.add(r.id)));

  /* 3. ATT&CK: which offensive techniques this primitive implements */
  const attackDoc = load('attack');
  const attackLinks = links('attack-cwe')?.cwes || {};
  const attackHits = [];
  for (const cwe of cwes) {
    for (const tid of attackLinks[cwe.cwe] || []) {
      const tech = attackDoc?.techniques?.[tid];
      if (tech && !tech.deprecated) {
        attackHits.push({ cve: cwe.cwe, id: tech.id, name: tech.name, tactics: tech.tactics });
      }
    }
  }

  /* 4. D3FEND: the control that actually addresses it */
  const d3Doc = load('d3fend');
  const d3Links = links('d3fend-cwe')?.cwes || {};
  const defends = [];
  for (const cwe of cwes) {
    for (const did of d3Links[cwe.cwe] || []) {
      const tech = (d3Doc?.techniques || []).find((t) => t.id === did);
      if (tech) defends.push({ cwe: cwe.cwe, id: tech.id, name: tech.name, tactic: tech.tactic });
    }
  }

  /* 5. OWASP: which Top-10 category it is filed under */
  const owaspDoc = load('owasp');
  const owaspLinks = links('owasp-cwe')?.cwes || {};
  const owasp = [];
  const release = owaspDoc?.releases?.[owaspDoc.current] || [];
  for (const cwe of cwes) {
    for (const oid of owaspLinks[cwe.cwe] || []) {
      const cat = release.find((c) => c.id.startsWith(oid));
      if (cat) owasp.push({ cwe: cwe.cwe, id: cat.id, title: cat.title });
    }
  }

  return {
    ok: true,
    primitive: needle,
    cwes: cwes.map((c) => c.cwe),
    families,
    exploitedCves: { count: uniqueExploited.length, rows: uniqueExploited.slice(0, limit) },
    attackTechniques: dedupe(attackHits, 'id'),
    d3fendControls: dedupe(defends, 'id'),
    owasp: dedupe(owasp, 'id'),
    note: 'exploitedCves is KEV-sourced; a CVE absent here is not necessarily unexploited, it is merely not confirmed in the wild by CISA',
  };
}

function dedupe(rows, key) {
  const seen = new Set();
  return rows.filter((r) => (seen.has(r[key]) ? false : seen.add(r[key])));
}

/* --------------------------------------------------------------- coverage */

function daysSince(iso) {
  if (!iso) return null;
  const then = new Date(iso).getTime();
  if (!Number.isFinite(then)) return null;
  return Math.floor((Date.now() - then) / 86_400_000);
}

function coverage() {
  const cves = load('cves');
  const attack = load('attack');
  const d3 = load('d3fend');
  const owasp = load('owasp');
  return {
    kbDir: path.relative(ROOT, KB_DIR),
    cves: cves
      ? {
        available: true,
        records: cves.coverage?.records,
        complete: cves.coverage?.complete,
        missingYears: cves.coverage?.missingYears,
        kev: cves.coverage?.kev,
        indexBuilt: cveRef.indexAvailable(),
        generatedAt: cves.generatedAt,
        ageDays: daysSince(cves.generatedAt),
      }
      : { available: false, hint: 'python tools/build-kb.py --only cves --cve-index' },
    attack: attack
      ? { available: true, counts: attack.counts, generatedAt: attack.generatedAt, ageDays: daysSince(attack.generatedAt) }
      : { available: false, hint: 'python tools/build-kb.py --only attack' },
    d3fend: d3
      ? { available: true, counts: d3.counts, generatedAt: d3.generatedAt, ageDays: daysSince(d3.generatedAt) }
      : { available: false, hint: 'python tools/build-kb.py --only d3fend' },
    owasp: owasp
      ? { available: true, current: owasp.current, editions: Object.keys(owasp.releases || {}), generatedAt: owasp.generatedAt }
      : { available: false, hint: 'python tools/build-kb.py --only owasp' },
    cveReference: cveRef.coverage(),
  };
}

module.exports = { ask, primitive, coverage, reload, attackSearch, d3fendSearch, owaspSearch, cveSearch };