'use strict';
/* The full attack catalogue as JSON, for the xlsx/PDF exports.
   Usage: node tools/export-attack-names.js <out.json> */
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const attackNames = require(path.join(ROOT, 'lib', 'attack-names'));
const registry = require(path.join(ROOT, 'lib', 'scripts', 'registry'));

const out = process.argv[2];
if (!out) {
  console.error('usage: node tools/export-attack-names.js <out.json>');
  process.exit(1);
}

const families = attackNames.families().map((row) => ({ ...row, kind: 'family' }));
const scripts = registry.list().map((t) => ({
  label: t.id,
  name: t.name,
  short: t.id,
  category: t.category,
  severity: t.severity,
  kind: 'library',
}));
const payload = {
  generatedAt: new Date().toISOString(),
  version: require(path.join(ROOT, 'package.json')).version,
  count: families.length + scripts.length,
  families,
  scripts,
};
fs.writeFileSync(out, JSON.stringify(payload, null, 2));
console.log(`wrote ${out} · ${payload.count} entries (${families.length} families, ${scripts.length} library)`);
