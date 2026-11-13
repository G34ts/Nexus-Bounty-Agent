'use strict';

/**
 * NEXUS-BOUNTY :: finding report — both profiles, end to end
 * ---------------------------------------------------------------------------
 * The canonical profile has its own test (report-template-test.js) because it is
 * the one a program receives. This file covers what v2 added, against real
 * rendered output rather than a description of it:
 *
 *   cvss       the score matches FIRST's published values, and a bad vector is
 *              rejected instead of defaulted;
 *   playbook   every class in the table is reachable by name, and a class with
 *              no playbook degrades to TODOs instead of invented proof;
 *   images     a screenshot that does not exist is a TODO row, never a broken
 *              ![]() in the output — a draft must not claim an artefact it
 *              cannot see;
 *   longform   the narrative sections render in order, with the chain hop by hop
 *              and the "what did not work" section present;
 *   mismatch   a severity that contradicts its own vector is surfaced, not
 *              silently reconciled.
 *
 * Run: node tests/report-template-longform-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const cvss = require('../lib/cvss');
const playbook = require('../lib/report-playbook');
const { renderFinding, SECTIONS, SECTIONS_LONG, resolveImages } = require('../lib/report-template');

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

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-report-'));
const realShot = path.join(tmp, '01-request.png');
fs.writeFileSync(realShot, 'png');

const finding = {
  id: 42,
  severity: 'Critical',
  title: 'IDOR on the invoice endpoint allows a normal user to read another tenant\'s invoices',
  endpoint: 'https://app.example.com/api/v2/invoices/8841?format=json',
  template_id: 'family:idor',
  tags: 'idor',
  verified: 1,
  fingerprint: 'deadbeefcafe0001',
  created_at: '2026-11-13 07:30:30',
  scan_id: 'scan_x',
  seen_count: 3,
  raw_proof: JSON.stringify({
    source: 'family-script',
    family: 'idor',
    param: 'id',
    payload: '8841',
    method: 'GET',
    marker: '"tenant":"northwind"',
    evidence: { status: 200, proof: 'account B tenant id returned to account A' },
    negativeControl: 'the same request with id 1 returns 403 for account A',
  }),
};

const chain = [
  { title: 'Enumerate a foreign invoice id', request: 'GET /api/v2/invoices/8841', result: '200 with northwind tenant', image: realShot, unlocked: 'object ids are sequential and unowned' },
  { title: 'Walk to the tenant export', request: 'GET /api/v2/invoices/8841/export', result: 'full CSV', unlocked: 'bulk data, not one record' },
];
const attempts = [
  { tried: 'id=99999999', result: '404, so ids are validated for existence but not ownership' },
  { tried: 'PUT on the same id', result: '403, write is protected' },
];

/* --------------------------------------------------------------- cvss */

test('CVSS matches the FIRST reference values', () => {
  const cases = [
    ['AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', '9.8'],
    ['AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', '10.0'],
    ['AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', '8.8'],
    ['AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', '6.1'],
    ['AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N', '6.5'],
    ['AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', '0.0'],
  ];
  for (const [vector, expected] of cases) {
    const result = cvss.score(`CVSS:3.1/${vector}`);
    assert(result.base === expected, `${vector} -> ${result.base}, expected ${expected}`);
  }
});

test('CVSS rejects a bad vector instead of defaulting a metric', () => {
  let threw = false;
  try { cvss.score('CVSS:3.1/AV:N/AC:L/PR:X/UI:N/S:U/C:H/I:H/A:H'); } catch (_) { threw = true; }
  assert(threw, 'invalid PR accepted');
  threw = false;
  try { cvss.score('AV:N/AC:L'); } catch (_) { threw = true; }
  assert(threw, 'incomplete vector accepted');
});

test('scope changes both PR and the formula', () => {
  const unchanged = cvss.score('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H');
  const changed = cvss.score('CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H');
  assert(changed.score > unchanged.score, 'S:C must score above S:U for the same metrics');
});

/* ----------------------------------------------------------- playbook */

test('every playbook class is reachable and complete', () => {
  const ids = Object.keys(playbook.PLAYBOOK);
  assert(ids.length >= 15, `only ${ids.length} classes`);
  for (const id of ids) {
    const entry = playbook.forClass(id);
    assert(entry && entry.id === id, `${id} not reachable by its own name`);
    for (const key of ['label', 'cwe', 'cvss', 'proof', 'screenshot', 'notProven', 'triage']) {
      assert(entry[key] && entry[key].length !== 0 || typeof entry[key] === 'string', `${id} is missing ${key}`);
    }
    assert(!Number.isNaN(cvss.score(`CVSS:3.1/${entry.cvss}`).score), `${id} has an unscoreable default vector`);
  }
});

test('aliases resolve to a real playbook', () => {
  assert(playbook.forClass('family:sqli').id === 'sqli', 'family:sqli');
  assert(playbook.forClass('account_takeover').id === 'account_takeover', 'ato full name');
  assert(playbook.forClass('ato').id === 'account_takeover', 'ato alias');
  assert(playbook.forClass('path_traversal').id === 'lfi', 'traversal alias');
  assert(playbook.forClass('nonsense-class') === null, 'unknown class must not resolve');
});

/* ------------------------------------------------------------- images */

test('a screenshot that exists is linked, one that does not is a TODO', () => {
  const rows = resolveImages([realShot, { path: 'does/not/exist.png', caption: 'missing one' }], tmp);
  assert(rows.length === 2, 'both rows kept');
  assert(rows[0].exists === true, 'real file marked present');
  assert(rows[1].exists === false, 'absent file marked missing');

  const { markdown } = renderFinding({ finding, baseDir: tmp, images: [realShot, { path: 'does/not/exist.png', caption: 'missing one' }] });
  assert(markdown.includes(path.basename(realShot)), 'present screenshot linked');
  assert(!markdown.includes('![](does/not/exist.png)'), 'a missing file must never become a broken image');
  assert(/TODO: screenshot missing on disk: does\/not\/exist\.png/.test(markdown), 'missing file becomes a TODO row');
});

/* ----------------------------------------------------------- longform */

test('longform renders its sections in order', () => {
  const { markdown, sections, profile } = renderFinding({ finding, profile: 'longform' });
  assert(profile === 'longform', 'profile echoed');
  assert(sections.length === SECTIONS_LONG.length, 'section list');
  let last = -1;
  for (let i = 0; i < SECTIONS_LONG.length; i += 1) {
    const index = markdown.indexOf(`## ${i + 1}. ${SECTIONS_LONG[i]}`);
    assert(index > last, `section missing or out of order: ${SECTIONS_LONG[i]}`);
    last = index;
  }
});

test('the chain renders hop by hop with what each hop unlocked', () => {
  const { markdown, meta } = renderFinding({ finding, profile: 'longform', chain, images: [realShot] });
  assert(meta.chain === 2, `meta.chain=${meta.chain}`);
  assert(markdown.includes('Enumerate a foreign invoice id'), 'hop 1 title');
  assert(markdown.includes('Walk to the tenant export'), 'hop 2 title');
  assert(markdown.includes('object ids are sequential'), 'what hop 1 unlocked');
  assert(markdown.includes('| 2 |'), 'hop table row');
});

test('a chain hop renders its result and its screenshot by file name', () => {
  const { markdown } = renderFinding({
    finding,
    baseDir: tmp,
    profile: 'longform',
    images: [realShot],
    chain: [{ title: 'Hop one', request: 'GET /x', result: '200 with the tenant', image: '01-request.png', unlocked: 'ownership is unchecked' }],
  });
  assert(markdown.includes('200 with the tenant'), 'hop result rendered, not a TODO');
  assert(!markdown.includes('missing screenshot for hop 1'), 'the shot was found by basename');
  assert(markdown.includes(path.basename(realShot)), 'hop image linked');
  assert(markdown.includes('ownership is unchecked'), 'unlocked line rendered');
});

test('the "what did not work" section carries the ruled-out attempts', () => {
  const { markdown, meta } = renderFinding({ finding, profile: 'longform', attempts });
  assert(meta.attempts === 2, `meta.attempts=${meta.attempts}`);
  assert(markdown.includes('id=99999999'), 'attempt 1 listed');
  assert(markdown.includes('write is protected'), 'outcome listed');
  assert(markdown.includes('Not proven by this research'), 'the not-proven block survived');
});

test('canonical keeps the nine sections and still carries the chain', () => {
  const { markdown, sections } = renderFinding({ finding, chain, attempts, images: [realShot] });
  assert(sections.length === 9, 'canonical is nine sections');
  let last = -1;
  for (const section of SECTIONS) {
    const index = markdown.indexOf(`## ${SECTIONS.indexOf(section) + 1}. ${section}`);
    assert(index > last, `section missing or out of order: ${section}`);
    last = index;
  }
  assert(markdown.includes('### 3.5 Attack chain'), 'chain folded into impact');
  assert(markdown.includes('Preflight'), 'the preflight checklist is present');
});

/* ----------------------------------------------------------- honesty */

test('a severity that contradicts its vector is surfaced, not hidden', () => {
  const low = { ...finding, severity: 'Low', template_id: 'family:idor', tags: 'idor' };
  const { markdown } = renderFinding({ finding: low });
  assert(markdown.includes('Severity mismatch'), 'mismatch called out');
  assert(markdown.includes('the vector') || markdown.includes('vector `'), 'the vector is shown beside it');
});

test('an operator-supplied vector wins over the class default', () => {
  const custom = { ...finding, raw_proof: JSON.stringify({ ...JSON.parse(finding.raw_proof), cvss: 'AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N' }) };
  const { markdown, meta } = renderFinding({ finding: custom });
  assert(meta.cvss.explicit === true, 'marked explicit');
  assert(meta.cvss.vector === 'AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N', `got ${meta.cvss.vector}`);
  assert(!markdown.includes('class default'), 'no default disclaimer on an explicit vector');
});

test('a class with no playbook degrades to TODO instead of inventing proof', () => {
  const odd = { ...finding, title: 'Something odd on the portal', template_id: 'manual', tags: '', raw_proof: '{}' };
  const { markdown, meta } = renderFinding({ finding: odd, profile: 'longform' });
  assert(meta.todos > 20, `expected many TODOs, got ${meta.todos}`);
  assert(!/Financial exposure:\*\* [^<]/.test(markdown), 'business impact is not invented');
  assert(!markdown.includes('undefined'), 'no undefined leaked');
});

test('every evidence signal renders, not just the first', () => {
  /* `add` takes one argument; an array spread into it kept only the first line,
     so a four-field proof rendered one. Lock the count down. */
  const { markdown } = renderFinding({ finding });
  for (const needle of ['**Parameter:** `id`', '**Payload:** `8841`', '**Marker:**', '**HTTP status:** `200`']) {
    assert(markdown.includes(needle), `evidence line missing: ${needle}`);
  }
});

test('the report never asserts a CVE for a family finding', () => {
  const { markdown } = renderFinding({ finding });
  const before = markdown.split('## 6.')[0];
  assert(!/CVE-\d{4}-\d+/.test(before), 'no CVE claim before the public-knowledge section');
});

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);