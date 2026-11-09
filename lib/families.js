'use strict';

/**
 * Payload family mapping.
 *
 * The hunt library speaks in families (xss, sqli, sqli-blind, ...); nuclei
 * speaks in template tags. The console and the agent page both need to know
 * which family a scan is actually exercising, so the translation lives here
 * instead of being duplicated in the UI or inferred from a target name.
 *
 * A tag can imply several families and an unknown tag implies none: the panel
 * reports what ran, never what someone hoped would run.
 */

const hunt = require('./hunt');

const FAMILY_TAGS = {
  xss: ['xss', 'dom-xss', 'cross-site-scripting'],
  sqli: ['sqli', 'sql-injection', 'sqli-blind', 'blind-sqli', 'sql'],
  ssrf: ['ssrf', 'oast'],
  ssti: ['ssti', 'template-injection', 'template'],
  lfi: ['lfi', 'rfi', 'file-inclusion', 'path-traversal'],
  open_redirect: ['open-redirect', 'redirect'],
  xxe: ['xxe', 'xml'],
  cmdi: ['rce', 'command-injection', 'cmdi'],
  crlf: ['crlf', 'header-injection'],
  nosqli: ['nosqli', 'mongodb'],
  jwt: ['jwt'],
  graphql: ['graphql'],
  proto: ['prototype-pollution'],
  cloud_meta: ['cloud', 'aws', 'gcp', 'azure'],
  bypass_403: ['bypass', 'auth-bypass', '403'],
  cors: ['cors'],
  host_header: ['host-header', 'vhost'],
  deser: ['deserialization', 'deserialize', 'java-deserialization', 'viewstate'],
  jndi: ['jndi', 'log4j', 'log4shell', 'log4j2'],
};

const FAMILY_BY_TAG = (() => {
  const map = new Map();
  for (const [family, tags] of Object.entries(FAMILY_TAGS)) {
    for (const tag of tags) {
      const key = String(tag).toLowerCase();
      if (!map.has(key)) map.set(key, new Set());
      map.get(key).add(family);
    }
  }
  return map;
})();

/** Tags (array or comma string) -> de-duplicated family ids, in library order. */
function familiesForTags(input) {
  const list = Array.isArray(input) ? input : String(input || '').split(',');
  const found = new Set();
  for (const raw of list) {
    const families = FAMILY_BY_TAG.get(String(raw).trim().toLowerCase());
    if (families) for (const family of families) found.add(family);
  }
  return hunt.families().map((family) => family.id).filter((id) => found.has(id));
}

/** The inverse view, handy for docs and for the payload page's tooltips. */
function tagsForFamily(id) {
  return [...(FAMILY_TAGS[String(id || '').toLowerCase()] || [])];
}

/**
 * Pre-scan readiness for every payload family.
 *
 * A family can only be exercised when three things are true: the library has
 * payloads for it, the encoder can derive at least one variant, and a selected
 * template tag maps onto it. Checking this before a scan starts is the
 * difference between "0 findings" and "this family never ran".
 *
 * `tags` is the scan's include-tag string. Empty means "no tag filter": the
 * library check still runs, and nothing is held back for tag reasons.
 */
function preflight(tags = '') {
  const needle = String(tags || '').trim();
  const armed = new Set(familiesForTags(needle));
  const families = hunt.families().map((family) => {
    const sample = hunt.search({ family: family.id, limit: 1 })[0] || null;
    let variants = 0;
    let error = null;
    try {
      variants = hunt.synthesize({ family: family.id, limit: 1 }).count;
    } catch (err) {
      error = err.message;
    }

    let state = 'ready';
    let reason = '';
    if (!family.count || !sample) {
      state = 'empty';
      reason = 'no payloads in the library';
    } else if (error || variants < 1) {
      state = 'broken';
      reason = error || 'encoder produced no variants';
    } else if (needle && !armed.has(family.id)) {
      state = 'held';
      reason = 'no selected template tag maps to this family';
    }

    return {
      id: family.id,
      short: family.short,
      label: family.label,
      cwe: family.cwe,
      severity: family.severity,
      count: family.count,
      variants,
      armed: armed.has(family.id),
      state,
      reason,
      sample: String(sample?.payload || '').slice(0, 80),
    };
  });

  return {
    tags: needle,
    armed: [...armed],
    ready: families.filter((family) => family.state === 'ready').length,
    held: families.filter((family) => family.state !== 'ready').length,
    families,
  };
}

module.exports = { FAMILY_TAGS, familiesForTags, tagsForFamily, preflight };