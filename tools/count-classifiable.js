#!/usr/bin/env node
'use strict';
/**
 * Streaming classifier over config/.cache/cve-index.jsonl.
 *
 * Replicates lib/cve-reference.js classify() exactly (rank: probe-bearing CWE
 * first, then CWE number depth; keyword fallback; otherwise unclassified) and
 * counts how many CVEs would get a generated module. One pass, no per-row file
 * opens, so the full 404k corpus classifies in seconds instead of minutes.
 */
const fs = require('node:fs');
const path = require('node:path');
const readline = require('node:readline');

const ROOT = path.join(__dirname, '..');
const INDEX = path.join(ROOT, 'config', '.cache', 'cve-index.jsonl');
const map = require(path.join(ROOT, 'config', 'kb', 'cve-family-map.json'));

const rank = (cwe) => {
  const entry = map.cwes[cwe];
  const probe = entry && entry.family ? 1 : 0;
  const depth = Number(String(cwe).replace(/[^0-9]/g, '')) || 0;
  return probe * 1e6 + depth;
};

function classify(record) {
  const cwes = Array.isArray(record.cwe) ? record.cwe : [];
  const mapped = cwes.filter((c) => map.cwes[c]).sort((a, b) => rank(b) - rank(a));
  if (mapped.length) return { ...map.cwes[mapped[0]], cwe: mapped[0], via: 'cwe' };
  const text = String(record.summary || '').toLowerCase();
  for (const [cwe, entry] of Object.entries(map.cwes)) {
    if (!entry.keywords) continue;
    const hit = entry.keywords.find((kw) => text.includes(String(kw).toLowerCase()));
    if (hit) return { ...entry, cwe, via: `keyword:${hit}` };
  }
  return { family: null, template: null, primitive: 'unclassified', via: 'none' };
}

(async () => {
  if (!fs.existsSync(INDEX)) {
    console.error('index missing:', INDEX);
    process.exit(2);
  }
  const rl = readline.createInterface({ input: fs.createReadStream(INDEX), crlfDelay: Infinity });
  const byFamily = {};
  const byPrimitive = {};
  const byVia = {};
  let total = 0;
  let written = 0;
  let refused = 0;
  for await (const line of rl) {
    if (!line) continue;
    let rec;
    try { rec = JSON.parse(line); } catch (_) { continue; }
    total += 1;
    const shape = classify(rec);
    byVia[shape.via.split(':')[0]] = (byVia[shape.via.split(':')[0]] || 0) + 1;
    byPrimitive[shape.primitive] = (byPrimitive[shape.primitive] || 0) + 1;
    if (shape.family) {
      written += 1;
      byFamily[shape.family] = (byFamily[shape.family] || 0) + 1;
    } else {
      refused += 1;
    }
  }
  console.log(`index rows          ${total}`);
  console.log(`module would write  ${written}`);
  console.log(`refused (no probe)  ${refused}`);
  console.log(`written + refused   ${written + refused}  (${written + refused === total ? 'accounts for every row' : 'MISMATCH'})`);
  console.log(`via                 ${JSON.stringify(byVia)}`);
  console.log('by family:');
  for (const [k, v] of Object.entries(byFamily).sort((a, b) => b[1] - a[1])) {
    console.log(`  ${String(v).padStart(7)}  ${k}`);
  }
  console.log('by primitive:');
  for (const [k, v] of Object.entries(byPrimitive).sort((a, b) => b[1] - a[1])) {
    console.log(`  ${String(v).padStart(7)}  ${k}`);
  }
})();