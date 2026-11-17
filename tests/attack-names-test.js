'use strict';

/**
 * NEXUS-BOUNTY :: human attack names
 * ---------------------------------------------------------------------------
 * Internal detector ids (`family:sqli`, `sqli-boolean`, `cors-misconfig`) are
 * what the pipeline stores; they are not what a reviewer or a report should
 * read. This file pins the contract:
 *
 *   - every family id resolves to one canonical name,
 *   - `family:x`, `family-x` and `x` are the same class,
 *   - a library id resolves to the registry's own name (no second naming
 *     table that can drift),
 *   - an unknown id is returned verbatim, never dressed up in a guessed name,
 *   - the standard mappings (OWASP/CWE) are the published ones, not inferred.
 *
 * Run: node tests/attack-names-test.js
 */

const attackNames = require('../lib/attack-names');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* ---------------------------------------------------------- identity aliases */
check('family:sqli resolves', attackNames.familyOf('family:sqli') === 'sqli');
check('family-sqli resolves to the same class', attackNames.familyOf('family-sqli') === 'sqli');
check('a bare family id resolves', attackNames.familyOf('sqli') === 'sqli');
check('the underscore form is preserved', attackNames.familyOf('family:cloud_meta') === 'cloud_meta',
  String(attackNames.familyOf('family:cloud_meta')));
check('a library id is not a family', attackNames.familyOf('sqli-boolean') === null);
check('an empty id is not a family', attackNames.familyOf('') === null);

/* ------------------------------------------------------------------- names */
check('a family gets a full capitalised name',
  attackNames.nameOf('family:sqli') === 'SQL Injection', attackNames.nameOf('family:sqli'));
check('every naming of sqli gives the same name',
  new Set([attackNames.nameOf('sqli'), attackNames.nameOf('family:sqli'), attackNames.nameOf('family-sqli')]).size === 1);
check('a library id uses the registry name',
  attackNames.nameOf('sqli-boolean') === 'SQL injection (boolean differential)', attackNames.nameOf('sqli-boolean'));
check('a nuclei id says it is a template',
  attackNames.nameOf('nuclei:CVE-2024-1234') === 'Nuclei template: CVE-2024-1234', attackNames.nameOf('nuclei:CVE-2024-1234'));
check('the script: prefix is stripped',
  attackNames.nameOf('script:request-smuggling') === attackNames.nameOf('request-smuggling'));
check('an unknown id comes back verbatim, not invented',
  attackNames.nameOf('made-up-detector') === 'made-up-detector');
check('an empty id says Unknown', attackNames.nameOf('') === 'Unknown');

/* ---------------------------------------------------------------- severity */
check('family severity comes from the engine META',
  attackNames.severityOf('family:cmdi') === 'Critical', String(attackNames.severityOf('family:cmdi')));
check('library severity comes from the registry',
  attackNames.severityOf('request-smuggling') === 'Critical', String(attackNames.severityOf('request-smuggling')));
check('an unknown id has no severity', attackNames.severityOf('made-up-detector') === null);

/* --------------------------------------------------------------- standards */
const sql = attackNames.standardsOf('family:sqli');
check('SQL injection maps to OWASP A03 and CWE-89',
  sql.owasp === 'A03:2021 Injection' && sql.cwe === 'CWE-89', JSON.stringify(sql));
check('SSRF maps to A10', attackNames.standardsOf('family:ssrf').owasp === 'A10:2021 SSRF');
check('a library id has no family mapping', Object.keys(attackNames.standardsOf('sqli-boolean')).length === 0);

/* ------------------------------------------------------------------ covers */
const fams = attackNames.families();
check('every engine family has a name', fams.length === 19, `${fams.length}`);
check('no name is still an internal id', fams.every((f) => !/^family[-:]/.test(f.name) && !/^[a-z_]+$/.test(f.name)),
  fams.filter((f) => /^family[-:]/.test(f.name)).map((f) => f.label).join(',') || 'all named');
check('every family carries a severity', fams.every((f) => ['Critical', 'High', 'Med', 'Low'].includes(f.severity)),
  fams.filter((f) => !f.severity).map((f) => f.label).join(',') || 'complete');
check('every family carries an OWASP and a CWE citation',
  fams.every((f) => f.owasp && /^CWE-\d+$/.test(f.cwe || '')),
  fams.filter((f) => !f.owasp || !f.cwe).map((f) => f.label).join(',') || 'complete');
check('the risk sort puts Critical before High before Med before Low', (() => {
  /* cors is Med in the engine META and open_redirect is Med too, so compare the
     bands explicitly rather than assuming an order inside a band. */
  const order = attackNames.sortByRisk(['family:cors', 'family:cmdi', 'family:xss', 'family:open_redirect']);
  const rank = (id) => ({ Critical: 0, High: 1, Med: 2, Low: 3 }[attackNames.severityOf(id)]);
  return order[0] === 'family:cmdi'
    && rank(order[0]) < rank(order[1])
    && rank(order[1]) < rank(order[3])
    && rank(order[2]) === rank(order[3]);
})(), JSON.stringify(attackNames.sortByRisk(['family:cors', 'family:cmdi', 'family:xss', 'family:open_redirect'])));

/* -------------------------------------------------- the registry join holds */
const registry = require('../lib/scripts/registry');
const templates = registry.list();
check('every registry template has a human name', templates.every((t) => t.name && t.name.length > 3),
  templates.filter((t) => !t.name).map((t) => t.id).join(',') || 'all named');
check('no registry template is named like a family id',
  templates.every((t) => !/^family[-:]/.test(t.name)), 'checked');
check('the 19 family probes are all in the registry',
  attackNames.families().every((f) => templates.some((t) => t.id === `family-${f.short.replace(/ /g, '_')}`)
    || templates.some((t) => t.tags && t.tags.includes(f.short.replace(/ /g, '_')))),
  'checked');

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
