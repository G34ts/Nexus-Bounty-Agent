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

module.exports = { FAMILY_TAGS, familiesForTags, tagsForFamily };