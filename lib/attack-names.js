'use strict';

/**
 * NEXUS-BOUNTY :: attack class catalogue
 * ---------------------------------------------------------------------------
 * One place that turns a detector id into the name a human reads: in the
 * console, in the review queue, in the xlsx/PDF exports and in the report.
 *
 * Why it exists: the pipeline is full of internal identifiers — `sqli`,
 * `family:sqli`, `family-sqli`, `cors-misconfig`, `sqli-boolean` — and every
 * surface was showing one of them. A reviewer reading "family-cors" cannot tell
 * it from "cors-misconfig", and an operator pasting "family-ssrf" into a report
 * looks like the tool leaked its file layout.
 *
 * Two ids matter:
 *   - `label` is the exact detector id as stored (family:sqli, sqli-boolean,
 *     nuclei:CVE-2024-1234). The xlsx and the API keep it for traceability.
 *   - `name` is the human name: "SQL Injection (boolean differential)".
 *
 * The family table is sourced from lib/inject.js META so the two cannot drift;
 * the library table is sourced from the script registry. Anything unknown falls
 * back to the raw id, never to an invented name.
 */

const FAMILY_NAMES = {
  xss: 'Reflected Cross-Site Scripting (XSS)',
  sqli: 'SQL Injection',
  ssrf: 'Server-Side Request Forgery (SSRF)',
  ssti: 'Server-Side Template Injection (SSTI)',
  lfi: 'Local File Inclusion / Path Traversal',
  open_redirect: 'Open Redirect',
  xxe: 'XML External Entity Injection (XXE)',
  cmdi: 'OS Command Injection',
  crlf: 'CRLF / HTTP Header Injection',
  nosqli: 'NoSQL Injection / Auth Bypass',
  jwt: 'JWT Algorithm Confusion (alg:none)',
  graphql: 'GraphQL Introspection Exposure',
  proto: 'Server-Side Prototype Pollution',
  cloud_meta: 'Cloud Instance Metadata (IMDS) Exposure',
  bypass_403: '403 / 401 Access-Control Bypass',
  cors: 'CORS Origin Reflection',
  host_header: 'Host Header Injection',
  deser: 'Unsafe Deserialization',
  jndi: 'JNDI Lookup Injection (Log4Shell shape)',
};

/* OWASP Top 10 (2021) and CWE per class, for the report and the sheet. These
   are the standard mappings, not inferences from the finding. */
const FAMILY_STANDARDS = {
  xss: { owasp: 'A03:2021 Injection', cwe: 'CWE-79' },
  sqli: { owasp: 'A03:2021 Injection', cwe: 'CWE-89' },
  ssrf: { owasp: 'A10:2021 SSRF', cwe: 'CWE-918' },
  ssti: { owasp: 'A03:2021 Injection', cwe: 'CWE-1336' },
  lfi: { owasp: 'A01:2021 Broken Access Control', cwe: 'CWE-22' },
  open_redirect: { owasp: 'A01:2021 Broken Access Control', cwe: 'CWE-601' },
  xxe: { owasp: 'A05:2021 Security Misconfiguration', cwe: 'CWE-611' },
  cmdi: { owasp: 'A03:2021 Injection', cwe: 'CWE-78' },
  crlf: { owasp: 'A03:2021 Injection', cwe: 'CWE-93' },
  nosqli: { owasp: 'A03:2021 Injection', cwe: 'CWE-943' },
  jwt: { owasp: 'A02:2021 Cryptographic Failures', cwe: 'CWE-347' },
  graphql: { owasp: 'A01:2021 Broken Access Control', cwe: 'CWE-200' },
  proto: { owasp: 'A03:2021 Injection', cwe: 'CWE-1321' },
  cloud_meta: { owasp: 'A10:2021 SSRF', cwe: 'CWE-918' },
  bypass_403: { owasp: 'A01:2021 Broken Access Control', cwe: 'CWE-863' },
  cors: { owasp: 'A05:2021 Security Misconfiguration', cwe: 'CWE-942' },
  host_header: { owasp: 'A03:2021 Injection', cwe: 'CWE-644' },
  deser: { owasp: 'A08:2021 Software and Data Integrity Failures', cwe: 'CWE-502' },
  jndi: { owasp: 'A03:2021 Injection', cwe: 'CWE-917' },
};

const SEVERITY_RANK = { Critical: 0, High: 1, Med: 2, Low: 3 };

/** `family:sqli`, `family-sqli`, `sqli` -> `sqli`. Anything else -> null. */
function familyOf(id) {
  const raw = String(id || '').trim();
  if (!raw) return null;
  const bare = raw.startsWith('family:') ? raw.slice('family:'.length)
    : raw.startsWith('family-') ? raw.slice('family-'.length)
      : raw;
  return Object.prototype.hasOwnProperty.call(FAMILY_NAMES, bare) ? bare : null;
}

/**
 * Human name for a detector id. Family ids resolve through the family table;
 * library ids resolve through the script registry (whose own `name` field is
 * already the human name); a nuclei template reports its template id, because
 * that IS the name of the rule that fired.
 */
function nameOf(id) {
  const raw = String(id || '').trim();
  if (!raw) return 'Unknown';
  const family = familyOf(raw);
  if (family) return FAMILY_NAMES[family];
  if (raw.startsWith('nuclei:')) return `Nuclei template: ${raw.slice('nuclei:'.length)}`;
  if (raw.startsWith('script:')) return nameOf(raw.slice('script:'.length));
  try {
    const template = require('./scripts/registry').get(raw);
    if (template && template.name) return template.name;
  } catch (_) { /* a registry that cannot load must not break a report */ }
  return raw;
}

/** Severity as the tool records it for a class, null when unknown. */
function severityOf(id) {
  const family = familyOf(id);
  if (family) {
    try {
      const meta = require('./inject').META[family];
      if (meta && meta.severity) return meta.severity;
    } catch (_) { /* fall through */
    }
  }
  try {
    const template = require('./scripts/registry').get(String(id || '').trim());
    if (template && template.severity) return template.severity;
  } catch (_) { /* not a registry id */ }
  return null;
}

/** Standards mapping for a class, empty object when unknown. */
function standardsOf(id) {
  const family = familyOf(id);
  return family ? { ...FAMILY_STANDARDS[family] } : {};
}

/** One record per detector: everything a sheet or a report row needs. */
function describe(id) {
  const raw = String(id || '').trim() || 'unknown';
  const family = familyOf(raw);
  return {
    label: raw,
    name: nameOf(raw),
    short: family ? family.replace(/_/g, ' ') : raw,
    category: family ? 'Family probe' : (raw.startsWith('nuclei:') ? 'Nuclei template' : 'Script library'),
    severity: severityOf(raw),
    ...standardsOf(raw),
  };
}

/** Order a detector list risk-first, then alphabetically. Stable and explicit. */
function sortByRisk(ids = []) {
  return [...ids].sort((a, b) => {
    const sa = SEVERITY_RANK[severityOf(a) || 'Low'] ?? 9;
    const sb = SEVERITY_RANK[severityOf(b) || 'Low'] ?? 9;
    return (sa - sb) || String(a).localeCompare(String(b));
  });
}

/** Every family the engine knows, risk-ordered, as full records. */
function families() {
  return sortByRisk(Object.keys(FAMILY_NAMES)).map((id) => describe(`family:${id}`));
}

module.exports = { nameOf, familyOf, severityOf, standardsOf, describe, sortByRisk, families, FAMILY_NAMES, FAMILY_STANDARDS };
