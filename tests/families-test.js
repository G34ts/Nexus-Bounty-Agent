'use strict';
/**
 * Tests for the nuclei-tag -> payload-family mapping (lib/families.js).
 *
 * The mapping decides what the console strip and the agent page claim a scan
 * covers, so a wrong entry is a reporting bug, not a cosmetic one: it would tell
 * an operator that XSS templates ran when the scan only touched exposures.
 */

const { familiesForTags, tagsForFamily, FAMILY_TAGS } = require('../lib/families');
const hunt = require('../lib/hunt');

const cases = [
  { name: 'single tag', input: 'xss', want: ['xss'] },
  { name: 'comma string, library order', input: 'sqli,xss', want: ['xss', 'sqli'] },
  { name: 'array input', input: ['oast'], want: ['ssrf'] },
  { name: 'alias tag', input: 'blind-sqli', want: ['sqli'] },
  { name: 'whitespace and case', input: ' XSS , SSRF ', want: ['xss', 'ssrf'] },
  { name: 'unknown tag is dropped', input: 'cve,exposure', want: [] },
  { name: 'empty input', input: '', want: [] },
  { name: 'null input', input: null, want: [] },
  { name: 'duplicates collapse', input: 'xss,xss,dom-xss', want: ['xss'] },
  { name: 'multi-family tags', input: 'rce,cors', want: ['cmdi', 'cors'] },
];

let passed = 0;
let failed = 0;

for (const testCase of cases) {
  const got = familiesForTags(testCase.input);
  const ok = JSON.stringify(got) === JSON.stringify(testCase.want);
  if (ok) {
    passed += 1;
    console.log(`  PASS  ${testCase.name}`);
  } else {
    failed += 1;
    console.log(`  FAIL  ${testCase.name} -> ${JSON.stringify(got)} want ${JSON.stringify(testCase.want)}`);
  }
}

/* Every mapped family must exist in the payload library: a typo here would make
   a real family unreachable from the UI and silently arm nothing. */
const libraryIds = new Set(hunt.families().map((family) => family.id));
const unknown = Object.keys(FAMILY_TAGS).filter((id) => !libraryIds.has(id));
if (unknown.length === 0) {
  passed += 1;
  console.log(`  PASS  every mapped family exists in lib/hunt.js (${libraryIds.size} families)`);
} else {
  failed += 1;
  console.log(`  FAIL  unknown family ids: ${unknown.join(', ')}`);
}

/* And the inverse helper must round-trip, since the payload page shows tags. */
const roundTrip = tagsForFamily('xss').includes('xss') && tagsForFamily('nope').length === 0;
if (roundTrip) {
  passed += 1;
  console.log('  PASS  tagsForFamily round-trips and fails closed');
} else {
  failed += 1;
  console.log('  FAIL  tagsForFamily round-trip');
}

/* Pre-scan readiness. The endpoint the console calls before a scan starts:
   library-only mode must mark every family ready, and a tag filter must hold
   back exactly the families no selected tag can reach. */
const { preflight } = require('../lib/families');
const library = preflight('');
const libReady = library.families.filter((family) => family.state === 'ready');
if (libReady.length === library.families.length && library.ready === library.families.length) {
  passed += 1;
  console.log(`  PASS  library-only preflight marks every family ready (${libReady.length}/${library.families.length})`);
} else {
  failed += 1;
  console.log(`  FAIL  library-only preflight -> ${library.ready}/${library.families.length} ready`);
}

if (libReady.every((family) => family.count > 0 && family.variants > 0 && family.sample)) {
  passed += 1;
  console.log('  PASS  every ready family loads payloads and derives variants');
} else {
  failed += 1;
  console.log('  FAIL  a ready family has no payloads or no variants');
}

const tagged = preflight('xss,sqli');
const taggedReady = tagged.families.filter((family) => family.state === 'ready').map((family) => family.id);
const taggedHeld = tagged.families.filter((family) => family.state === 'held').map((family) => family.id);
if (JSON.stringify(taggedReady) === JSON.stringify(['xss', 'sqli']) && taggedHeld.includes('jndi')) {
  passed += 1;
  console.log(`  PASS  tag filter arms exactly its families and holds the rest (${taggedReady.join(',')} vs ${taggedHeld.length} held)`);
} else {
  failed += 1;
  console.log(`  FAIL  tag filter -> ready ${taggedReady.join(',')} held ${taggedHeld.join(',')}`);
}

const held = tagged.families.find((family) => family.state === 'held');
if (held && /tag/.test(held.reason)) {
  passed += 1;
  console.log('  PASS  a held family states the tag reason');
} else {
  failed += 1;
  console.log('  FAIL  held family has no reason');
}

const noTag = preflight('cve,exposure');
if (noTag.ready === 0 && noTag.families.every((family) => family.state === 'held')) {
  passed += 1;
  console.log('  PASS  exposure-only tags arm no injection family');
} else {
  failed += 1;
  console.log(`  FAIL  exposure-only tags -> ${noTag.ready} ready`);
}

const deterministic = JSON.stringify(preflight('xss')) === JSON.stringify(preflight('xss'));
if (deterministic) {
  passed += 1;
  console.log('  PASS  preflight is deterministic for the same tags');
} else {
  failed += 1;
  console.log('  FAIL  preflight differs between identical calls');
}

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;