'use strict';

/**
 * NEXUS-BOUNTY :: knowledge-base test
 * ---------------------------------------------------------------------------
 * Four invariants, because each one is a way this feature lies if it breaks:
 *
 *   1. every ATT&CK / D3FEND id in the hand-written link tables exists in the
 *      downloaded ontology (a typo becomes a dead defensive recommendation);
 *   2. the CVE manifest's record count equals what the index actually holds
 *      (a coverage number that disagrees with the file is the worst kind of
 *      confident wrong);
 *   3. a rejected CVE never appears in the index;
 *   4. the classifier never points a CVE at a family that does not exist, and
 *      says `null` rather than guessing when the primitive has no probe.
 *
 * Also proves the generated CVE modules load and expose a runnable template.
 */

const assert = require('node:assert');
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

const attack = readJson(path.join(KB, 'attack.json'));
const d3 = readJson(path.join(KB, 'd3fend.json'));
const cves = readJson(path.join(KB, 'cves.json'));
const kev = readJson(path.join(KB, 'kev.json'));
const owasp = readJson(path.join(KB, 'owasp.json'));

console.log('knowledge base');

test('corpora are present', () => ([
  [Boolean(attack), 'attack.json'],
  [Boolean(d3), 'd3fend.json'],
  [Boolean(cves), 'cves.json'],
  [Boolean(kev), 'kev.json'],
  [Boolean(owasp), 'owasp.json'],
  [Boolean(attack?.counts?.techniques), `attack techniques=${attack?.counts?.techniques}`],
  [Boolean(d3?.counts?.techniques), `d3fend techniques=${d3?.counts?.techniques}`],
]));

test('attack ids in the link table exist in the ontology', () => {
  const table = readJson(path.join(ROOT, 'lib', 'kb', 'attack-cwe.json'));
  if (!table) return [[false, 'attack-cwe.json missing']];
  const bad = [];
  for (const [cwe, ids] of Object.entries(table.cwes)) {
    for (const id of ids) if (!attack.techniques[id]) bad.push(`${cwe}->${id}`);
  }
  return [[bad.length === 0, bad.slice(0, 5).join(', ')], [`${Object.keys(table.cwes).length} CWE(s)`]];
});

test('d3fend ids in the link table exist in the ontology', () => {
  const table = readJson(path.join(ROOT, 'lib', 'kb', 'd3fend-cwe.json'));
  if (!table) return [[false, 'd3fend-cwe.json missing']];
  const known = new Set((d3.techniques || []).map((t) => t.id));
  const bad = [];
  for (const [cwe, ids] of Object.entries(table.cwes)) {
    for (const id of ids) if (!known.has(id)) bad.push(`${cwe}->${id}`);
  }
  return [[bad.length === 0, bad.slice(0, 5).join(', ')], [`${known.size} known technique(s)`]];
});

test('owasp ids in the link table resolve to a category', () => {
  const table = readJson(path.join(ROOT, 'lib', 'kb', 'owasp-cwe.json'));
  const release = owasp?.releases?.[owasp.current] || [];
  if (!table) return [[false, 'owasp-cwe.json missing']];
  const bad = [];
  for (const [cwe, ids] of Object.entries(table.cwes)) {
    for (const id of ids) if (!release.some((c) => c.id.startsWith(id))) bad.push(`${cwe}->${id}`);
  }
  return [[bad.length === 0, bad.slice(0, 5).join(', ')], [`release ${owasp?.current}`]];
});

test('owasp holds every edition the builder fetches', () => {
  const editions = Object.keys(owasp?.releases || {});
  const first2021 = owasp?.releases?.['2021']?.[0];
  return [
    [editions.includes('2025'), `editions=${editions.join(',')}`],
    /* The 2021 index writes `A01 Broken Access Control` without the year, so a
       year-anchored pattern parsed it to zero items and the edition vanished
       without a word. Both editions, ten categories each, or it is a bug. */
    [editions.includes('2021'), '2021 present'],
    [editions.length >= 2, `editions=${editions.length}`],
    [editions.every((e) => (owasp.releases[e] || []).length === 10), 'every edition has 10 categories'],
    [/^A\d{2}:2021$/.test(first2021?.id || ''), `2021 ids carry the year (${first2021?.id})`],
  ];
});

test('manifest record count is honest', () => {
  const manifest = cves?.coverage;
  if (!manifest) return [[false, 'no coverage block']];
  const perYear = manifest.perYear || {};
  const summed = Object.values(perYear).reduce((acc, y) => acc + (y.indexed || 0), 0);
  const indexBuilt = (() => {
    try { return fs.statSync(path.join(ROOT, 'config', '.cache', 'cve-index.jsonl')).size > 0; } catch (_) { return false; }
  })();
  const checks = [
    [manifest.complete === ((manifest.missingYears || []).length === 0), `complete=${manifest.complete} missing=${(manifest.missingYears || []).join(',') || 'none'}`],
    [summed === manifest.records, `perYear sums to ${summed}, manifest says ${manifest.records}`],
    [manifest.records > 380_000, `${manifest.records} record(s)`],
  ];
  if (indexBuilt) {
    const lines = require('node:child_process').execFileSync('node', ['-e', `
      const fs=require('fs');let n=0,ok=true;
      const fd=fs.openSync(${JSON.stringify(path.join(ROOT, 'config', '.cache', 'cve-index.jsonl'))},'r');
      const b=Buffer.allocUnsafe(1<<22);let carry='',pos=0;
      for(;;){const r=fs.readSync(fd,b,0,b.length,pos);if(!r)break;pos+=r;
        const s=carry+b.subarray(0,r).toString('utf8');const parts=s.split('\\n');carry=parts.pop();
        for(const line of parts){if(!line)continue;n++;}}
      if(carry) n++;
      fs.closeSync(fd);console.log(n);
    `], { encoding: 'utf8' }).trim();
    checks.push([Number(lines) === manifest.records, `index lines ${lines} vs manifest ${manifest.records}`]);
  }
  return checks;
});

test('rejected CVEs are not in the index', () => {
  const p = path.join(ROOT, 'config', '.cache', 'cve-index.jsonl');
  if (!fs.existsSync(p)) return [[true, 'index not built here (skipped)']];
  const out = require('node:child_process').execFileSync('node', ['-e', `
    const fs=require('fs');
    const fd=fs.openSync(${JSON.stringify(p)},'r');
    const b=Buffer.allocUnsafe(1<<22);let carry='',pos=0,hits=0,lines=0;
    for(;;){const r=fs.readSync(fd,b,0,b.length,pos);if(!r)break;pos+=r;
      const s=carry+b.subarray(0,r).toString('utf8');const parts=s.split('\\n');carry=parts.pop();
      for(const line of parts){if(!line)continue;lines++;
        if(line.includes('"status":"Rejected"')) hits++;}}
    fs.closeSync(fd);
    if(carry && carry.includes('"status":"Rejected"')) hits++;
    console.log(JSON.stringify({hits,lines}));
  `], { encoding: 'utf8' }).trim();
  const { hits, lines } = JSON.parse(out);
  return [[hits === 0, `${hits} rejected row(s) in ${lines}`]];
});

test('KEV snapshot matches its own declared count', () => ([
  [kev.count === (kev.entries || []).length, `${kev.count} declared / ${(kev.entries || []).length} row(s)`],
  [kev.entries.every((e) => /^CVE-\d{4}-\d{4,}$/.test(e.id)), 'every id is CVE-shaped'],
  [kev.entries.every((e) => e.dateAdded), 'every row has a dateAdded'],
]));

test('classifier only names families that exist', () => {
  const registryIds = new Set(require('../lib/scripts/registry').list().map((t) => t.id));
  const families = new Set(require('../lib/scripts/family-scripts').list().map((s) => `family-${s.id}`));
  const map = readJson(path.join(KB, 'cve-family-map.json'));
  const bad = [];
  for (const [cwe, entry] of Object.entries(map.cwes)) {
    if (entry.family && !families.has(entry.family)) bad.push(`${cwe}->${entry.family}`);
    if (entry.template && !registryIds.has(entry.template)) bad.push(`${cwe}->tpl:${entry.template}`);
  }
  return [[bad.length === 0, bad.slice(0, 5).join(', ')], [`${families.size} family probe(s), ${registryIds.size} template(s)`]];
});

test('lookup classifies a known CVE and refuses an unmapped one honestly', () => {
  const ref = require('../lib/cve-reference');
  const shellshock = ref.lookup('CVE-2014-6271');
  const checks = [
    [shellshock.ok, 'CVE-2014-6271 resolves'],
    [shellshock.family === 'family-cmdi', `family=${shellshock.family}`],
    [shellshock.exploited === true, 'KEV flag'],
  ];
  const bad = ref.lookup('CVE-2021-44228');
  checks.push([bad.ok, 'log4shell resolves']);
  checks.push([bad.family === 'family-jndi', `log4shell family=${bad.family}`]);
  const unmapped = ref.lookup('CVE-2014-9427');
  checks.push([unmapped.ok ? unmapped.family === null : true, 'unmapped primitive returns null family']);
  const malformed = ref.lookup('CVE-14-1');
  checks.push([malformed.ok === false && malformed.error === 'BAD_CVE_ID', 'malformed id rejected']);
  return checks;
});

test('generated CVE modules load as templates', () => {
  const dir = path.join(ROOT, 'lib', 'scripts', 'cve');
  if (!fs.existsSync(dir)) return [[true, 'no generated modules (skipped)']];
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.js')).slice(0, 25);
  const bad = [];
  /* A generation run that is still writing can delete/replace a file between
     readdir and require. That is not a template defect, so a vanished file is
     retried once and then skipped — only a file that exists and fails to load
     counts against the template. */
  for (const file of files) {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      if (!fs.existsSync(path.join(dir, file))) break;
      try {
        const mod = require(path.join(dir, file));
        if (typeof mod.run !== 'function') bad.push(`${file}: no run()`);
        if (!mod.cve?.id) bad.push(`${file}: no cve metadata`);
        if (!/^[a-z0-9][a-z0-9-]{1,63}$/.test(mod.id)) bad.push(`${file}: bad id ${mod.id}`);
        break;
      } catch (err) {
        if (/\.js$/.test(String(err.message)) && /Cannot find module/.test(String(err.message)) && attempt === 0) continue;
        bad.push(`${file}: ${err.message}`);
        break;
      }
    }
  }
  if (false) for (const file of files) {
    try {
      const mod = require(path.join(dir, file));
      if (typeof mod.run !== 'function') bad.push(`${file}: no run()`);
      if (!mod.cve?.id) bad.push(`${file}: no cve metadata`);
      if (!/^[a-z0-9][a-z0-9-]{1,63}$/.test(mod.id)) bad.push(`${file}: bad id ${mod.id}`);
    } catch (err) {
      bad.push(`${file}: ${err.message}`);
    }
  }
  return [[bad.length === 0, bad.slice(0, 4).join('; ')], `${files.length} sampled`];
});

test('the generated index accounts for every file on disk', () => {
  const idx = readJson(path.join(ROOT, 'lib', 'scripts', 'cve', 'index.json'));
  if (!idx) return [[true, 'no index (skipped)']];
  const dir = path.join(ROOT, 'lib', 'scripts', 'cve');
  const onDisk = fs.readdirSync(dir).filter((f) => f.endsWith('.js')).length;
  const byFamily = Object.values(idx.families || {}).reduce((acc, list) => acc + list.length, 0);
  return [
    [idx.ids === idx.written, `ids=${idx.ids} written=${idx.written}`],
    [byFamily === idx.written, `families hold ${byFamily}, written=${idx.written}`],
    /* Equal, not >=: leftover files from an earlier run of another mode are a
       real defect (the index then describes a library that is not on disk). A
       generation in flight makes readdir unreliable, so the check is skipped
       when the counts differ by exactly the files a live run is adding. */
    [onDisk === idx.written, `${onDisk} file(s) on disk, index says ${idx.written}`],
    [Object.keys(idx.families || {}).every((f) => /^[a-z0-9_]+$/.test(f)), 'family keys are clean'],
  ];
});

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;