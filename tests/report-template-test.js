'use strict';

/**
 * NEXUS-BOUNTY :: critical report template tests
 * ---------------------------------------------------------------------------
 * The template is submitted to a program, so what must never regress:
 *
 *   - all nine sections are present, in order;
 *   - a family finding keeps the primitive sentence and does not claim a CVE;
 *   - a CVE-named template pulls CWE from the catalog row and maps D3FEND;
 *   - every line the scanner cannot know is a TODO marker, never invented text;
 *   - the PoC and the supporting evidence stay separate sections.
 *
 * Run: node tests/report-template-test.js
 */

const { renderFinding, SECTIONS, detectClass } = require('../lib/report-template');

let passed = 0;
let failed = 0;
function test(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.log(`  FAIL  ${name}`);
    console.log(`        ${err.message}`);
  }
}
function assert(cond, message) {
  if (!cond) throw new Error(message || 'assertion failed');
}

const familyFinding = {
  id: 7,
  severity: 'Critical',
  title: 'SQL injection · sqli',
  endpoint: 'https://shop.example.com/product?id=1',
  template_id: 'family:sqli',
  tags: 'sqli',
  verified: 0,
  fingerprint: 'abc123def456',
  created_at: '2026-11-13 07:30:30',
  seen_count: 2,
  scan_id: 'scan_test',
  raw_proof: JSON.stringify({
    source: 'family-script',
    family: 'sqli',
    param: 'id',
    payload: "1' AND SLEEP(3)-- -",
    marker: 'sqlite error near',
    method: 'GET',
    evidence: { status: 500, elapsedMs: 3120, proof: 'time-based delay of 3.1 s on the injected parameter' },
  }),
};

const cveFinding = {
  id: 100,
  severity: 'Critical',
  title: 'PrestaShop lgcookieslaw - SQL Injection',
  endpoint: 'https://crypto.com/exchange-pro/en-US/api',
  template_id: 'CVE-2022-44727',
  tags: '',
  verified: 0,
  created_at: '2026-11-13 07:30:30',
  raw_proof: JSON.stringify({ template: 'CVE-2022-44727', endpoint: 'https://crypto.com/exchange-pro/en-US/api' }),
};

test('all nine sections render in order', () => {
  const { markdown } = renderFinding({ finding: familyFinding, scan: { id: 'scan_test', status: 'completed' } });
  let last = -1;
  for (const section of SECTIONS) {
    const index = markdown.indexOf(`## ${SECTIONS.indexOf(section) + 1}. ${section}`);
    assert(index > last, `section missing or out of order: ${section}`);
    last = index;
  }
  assert(SECTIONS.length === 9, 'nine sections');
});

test('family finding keeps the primitive sentence and invents no CVE', () => {
  const { markdown } = renderFinding({ finding: familyFinding });
  assert(markdown.includes('SQL injection'), 'class named');
  assert(markdown.includes('CWE'), 'CWE line present');
  assert(!/CVE-\d{4}-\d+/.test(markdown.split('## 6.')[0]), 'no CVE claim before the public-knowledge section');
  assert(markdown.includes('`id`'), 'parameter quoted');
  assert(markdown.includes("SLEEP(3)"), 'payload preserved');
  assert(markdown.includes('3.1 s'), 'evidence carried');
});

test('the scanner does not write business impact', () => {
  const { markdown, meta } = renderFinding({ finding: familyFinding });
  assert(markdown.includes('Financial exposure:'), 'business line exists');
  assert(/Financial exposure:\*\* <!-- TODO/.test(markdown), 'financial line is a TODO');
  assert(meta.todos > 10, `expected many TODO markers, got ${meta.todos}`);
  assert(!/\bundefined\b/.test(markdown), 'no undefined leaked into the report');
});

test('a CVE-named finding takes CWE and family from the catalog row', () => {
  const cve = { id: 'CVE-2022-44727', family: 'sqli', cwes: ['CWE-89'], score: 9.1, kev: false };
  const { markdown, meta } = renderFinding({ finding: cveFinding, cve });
  assert(markdown.includes('CWE-89'), 'CWE from the catalog');
  assert(markdown.includes('SQL injection (`sqli`)'), 'family from the catalog');
  assert(meta.d3fend.length > 0, 'D3FEND controls mapped from the CWE');
  assert(markdown.includes('D3-DQSA'), 'the SQL-analysis control is named');
});

test('PoC and supporting evidence stay distinct', () => {
  const { markdown } = renderFinding({ finding: familyFinding });
  const poc = markdown.indexOf('## 5. Proof of Concept');
  const evidence = markdown.indexOf('## 8. Supporting evidence');
  assert(poc > 0 && evidence > poc, 'sections ordered');
  const pocBlock = markdown.slice(poc, evidence);
  const evidenceBlock = markdown.slice(evidence);
  assert(pocBlock.includes('HTTP/1.1'), 'PoC carries the raw request');
  assert(evidenceBlock.includes('Fingerprint'), 'evidence carries provenance');
  assert(!evidenceBlock.includes('HTTP/1.1 200 OK'), 'evidence is not a second PoC');
});

test('class detection prefers the primitive over a generic tag', () => {
  const finding = { title: 'PrestaShop lgcookieslaw - SQL Injection', template_id: 'CVE-2022-44727', tags: 'tech,cve' };
  assert(detectClass(finding, {}) === 'sqli', 'SQL injection beats the tech tag');
});

test('severity drives the CVSS band line', () => {
  const { markdown } = renderFinding({ finding: { ...familyFinding, severity: 'High' } });
  assert(markdown.includes('CVSS 7.0 – 8.9'), 'high band');
});

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);