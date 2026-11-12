'use strict';

/**
 * NEXUS-BOUNTY :: threat-map test
 * ---------------------------------------------------------------------------
 * The join is only worth having if it cannot invent an id. These assertions
 * pin the three ways it would lie:
 *
 *   1. an ATT&CK or D3FEND id that is not in the downloaded ontology (a
 *      defensive recommendation pointing at a control MITRE does not publish);
 *   2. a class that quietly gains a technique because a fallback matched
 *      "exploit" somewhere in a summary;
 *   3. a family the repo can prove but cannot attribute, reported as mapped.
 *
 * The report hook is tested through renderHtml(), because a correct map that
 * never reaches the document is not a feature.
 */

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const KB = path.join(ROOT, 'config', 'kb');

let passed = 0;
let failed = 0;
function test(name, fn) {
  try {
    const checks = fn() || [];
    const bad = checks.filter((c) => !c[0]);
    if (bad.length) {
      failed += 1;
      console.log(`  FAIL  ${name} -> ${bad.map((c) => c[1]).join('; ')}`);
    } else {
      passed += 1;
      console.log(`  PASS  ${name}${checks.length ? `  (${checks.map((c) => c[1]).join(', ')})` : ''}`);
    }
  } catch (err) {
    failed += 1;
    console.log(`  FAIL  ${name} -> threw ${err.message}`);
  }
}

function readJson(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (_) { return null; }
}

const threat = require('../lib/threat-map');
const report = require('../lib/report-export');

const attackDoc = readJson(path.join(KB, 'attack.json'));
const d3Doc = readJson(path.join(KB, 'd3fend.json'));
const d3Index = new Set(
  Array.isArray(d3Doc?.techniques)
    ? d3Doc.techniques.map((t) => t.id)
    : Object.keys(d3Doc?.techniques || {})
);

/* Every family the probe engine can actually run. A family that disappears
   from this list is a silent loss of attribution, so the count is pinned. */
const FAMILIES = [
  'family-sqli', 'family-nosqli', 'family-xss', 'family-cmdi', 'family-jndi',
  'family-lfi', 'family-ssrf', 'family-xxe', 'family-ssti', 'family-deser',
  'family-jwt', 'family-graphql', 'family-proto', 'family-crlf', 'family-cors',
  'family-bypass_403', 'family-open_redirect', 'family-host_header',
];

console.log('threat map');

test('every runnable family maps to at least one ATT&CK technique', () => {
  const checks = [];
  for (const family of FAMILIES) {
    const hit = threat.map({ family });
    checks.push([hit.ok === true, `${family}: ok`]);
    checks.push([hit.attack.length > 0, `${family}: attack=${hit.attack.map((a) => a.id).join(',') || 'NONE'}`]);
  }
  checks.push([FAMILIES.length === 18, `families=${FAMILIES.length}`]);
  return checks;
});

test('every emitted id exists in the downloaded ontology', () => {
  const checks = [];
  for (const family of FAMILIES) {
    const hit = threat.map({ family });
    for (const tech of hit.attack) {
      checks.push([Boolean(attackDoc?.techniques?.[tech.id]), `${tech.id} in attack.json`]);
      checks.push([!attackDoc.techniques[tech.id].deprecated, `${tech.id} not deprecated`]);
      checks.push([!attackDoc.techniques[tech.id].revoked, `${tech.id} not revoked`]);
      checks.push([tech.name === attackDoc.techniques[tech.id].name, `${tech.id} name matches`]);
    }
    for (const def of hit.d3fend) {
      checks.push([d3Index.has(def.id), `${def.id} in d3fend.json`]);
    }
  }
  return checks;
});

test('the headline technique matches the curated link table', () => {
  const headline = (family) => threat.map({ family }).attack[0]?.id;
  return [
    [headline('family-sqli') === 'T1190', `sqli -> ${headline('family-sqli')}`],
    [headline('family-cmdi') === 'T1059', `cmdi -> ${headline('family-cmdi')}`],
    [headline('family-xss') === 'T1059.007', `xss -> ${headline('family-xss')}`],
    [headline('family-jwt') === 'T1550.001', `jwt -> ${headline('family-jwt')}`],
    [threat.map({ family: 'family-ssrf' }).attack.some((a) => a.id === 'T1552.005'), 'ssrf carries T1552.005 (IMDS)'],
    [threat.map({ family: 'family-jndi' }).attack.some((a) => a.id === 'T1059'), 'jndi carries T1059'],
  ];
});

test('D3FEND controls come through with a name a defender can act on', () => {
  const sqli = threat.map({ family: 'family-sqli' });
  const xss = threat.map({ family: 'family-xss' });
  return [
    [sqli.d3fend.length > 0, `sqli controls=${sqli.d3fend.map((d) => d.id).join(',')}`],
    [sqli.d3fend.some((d) => d.id === 'D3-DQSA'), 'sqli -> D3-DQSA'],
    [xss.d3fend.some((d) => d.id === 'D3-CSPP'), 'xss -> D3-CSPP'],
    [sqli.d3fend.every((d) => typeof d.name === 'string' && d.name.length > 3), 'every control has a name'],
    [sqli.d3fend.every((d) => ['Harden', 'Detect', 'Isolate', 'Deceive', 'Evict'].includes(d.tactic)), 'every control has a D3FEND tactic'],
  ];
});

test('OWASP resolves against the current edition', () => {
  const sqli = threat.map({ family: 'family-sqli' });
  const edition = readJson(path.join(KB, 'owasp.json'))?.current;
  return [
    [sqli.owasp.length === 1, `sqli categories=${sqli.owasp.map((o) => o.id).join(',')}`],
    [sqli.owasp[0]?.edition === edition, `edition=${sqli.owasp[0]?.edition}`],
    [/^A\d{2}:\d{4}$/.test(sqli.owasp[0]?.id || ''), `id=${sqli.owasp[0]?.id}`],
  ];
});

test('a class with no edge refuses to guess', () => {
  const unknown = threat.map({ family: 'family-does-not-exist' });
  const empty = threat.map({});
  return [
    [unknown.ok === true, 'ok'],
    [unknown.mapped === false, 'mapped=false'],
    [unknown.attack.length === 0, 'no attack'],
    [unknown.d3fend.length === 0, 'no d3fend'],
    [typeof unknown.reason === 'string' && unknown.reason.includes('no CWE edge'), `reason=${unknown.reason}`],
    [empty.mapped === false, 'empty input mapped=false'],
  ];
});

test('a link-table id that the ontology dropped is reported, never emitted', () => {
  /* D3-ITT was removed from the published CSV; a stale link must land in
     `dropped` and must not reach `d3fend`. */
  const stale = readJson(path.join(ROOT, 'lib', 'kb', 'd3fend-cwe.json'));
  const hasStale = Object.values(stale?.cwes || {}).some((ids) => ids.includes('D3-ITT'));
  if (!hasStale) return [[true, 'no stale id in the table (skipped)']];
  const hit = threat.map({ family: 'family-cmdi' });
  return [
    [hit.dropped.includes('D3-ITT'), 'D3-ITT reported in dropped'],
    [!hit.d3fend.some((d) => d.id === 'D3-ITT'), 'D3-ITT not emitted'],
  ];
});

test('logLabel and recommendation are safe on unmapped input', () => {
  return [
    [threat.logLabel({ family: 'family-sqli' }).startsWith('T1190 '), `sqli label=${threat.logLabel({ family: 'family-sqli' })}`],
    [threat.logLabel({ family: 'family-cmdi' }).includes('(+'), 'cmdi label carries a count'],
    [threat.logLabel({ family: 'nope' }) === '', 'unknown family -> empty label'],
    [threat.recommendation({ family: 'family-sqli' }).startsWith('Defensive controls (D3FEND):'), 'sqli recommendation'],
    [threat.recommendation({ family: 'nope' }) === '', 'unknown family -> empty recommendation'],
  ];
});

test('forFinding resolves a persisted row without extra arguments', () => {
  const familyRow = { template_id: 'family:sqli', tags: 'sqli', raw_proof: '{}' };
  const cveRow = {
    template_id: 'cve:CVE-2021-44228',
    tags: 'jndi',
    raw_proof: JSON.stringify({ cwe: ['CWE-917'], classification: { 'cve-id': 'CVE-2021-44228' } }),
  };
  const familyHit = threat.forFinding(familyRow);
  const cveHit = threat.forFinding(cveRow);
  return [
    [familyHit.attack.some((a) => a.id === 'T1190'), `row family -> ${familyHit.attack.map((a) => a.id).join(',')}`],
    [cveHit.attack.some((a) => a.id === 'T1059'), `row cwe -> ${cveHit.attack.map((a) => a.id).join(',')}`],
  ];
});

test('the report prints the ATT&CK line and the D3FEND controls', () => {
  const html = report.renderHtml({
    scan: { id: 'scan-test', target: 'lab.local', started_at: '2026-11-12T00:00:00Z' },
    counts: { Critical: 0, High: 1, Med: 0, Low: 0 },
    total: 1,
    findings: [{
      id: 1,
      severity: 'High',
      title: 'SQL injection · family-sqli',
      endpoint: 'http://lab.local/item?id=1',
      template_id: 'family:sqli',
      tags: 'sqli',
      raw_proof: JSON.stringify({ source: 'family-script', script: 'sqli-error' }),
    }],
    events: [],
  });
  return [
    [html.includes('ATT&amp;CK · T1190'), 'ATT&CK line present'],
    [html.includes('Defensive controls (D3FEND)'), 'D3FEND sentence present'],
    [html.includes('D3-DQSA'), 'control id present'],
    [!html.includes('ATT&amp;CK · undefined'), 'no undefined technique'],
  ];
});

test('an unmapped finding prints no ATT&CK line', () => {
  const html = report.renderHtml({
    scan: { id: 'scan-test', target: 'lab.local' },
    counts: { Critical: 0, High: 0, Med: 1, Low: 0 },
    total: 1,
    findings: [{
      id: 2,
      severity: 'Med',
      title: 'Manual note',
      endpoint: 'http://lab.local/',
      template_id: null,
      tags: null,
      raw_proof: '{}',
    }],
    events: [],
  });
  return [
    [!html.includes('ATT&amp;CK ·'), 'no ATT&CK line for an unmapped finding'],
    [html.includes('Recommendation'), 'recommendation block still renders'],
  ];
});

console.log(`\n  ${passed} passed, ${failed} failed`);
if (failed) process.exitCode = 1;