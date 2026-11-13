#!/usr/bin/env node
'use strict';

/**
 * NEXUS-BOUNTY :: critical-finding report template (CLI)
 * ---------------------------------------------------------------------------
 *   node scripts/report-template.js --finding 12
 *   node scripts/report-template.js --finding 12 --out reports/finding-12.md
 *   node scripts/report-template.js --list --severity Critical
 *
 * Reads the persisted finding (plus its target, scan and any scan artifacts)
 * and renders the nine-section bounty template. Every sentence that needs human
 * judgement is a TODO marker: the renderer never invents an impact.
 */

const fs = require('node:fs');
const path = require('node:path');

const store = require('../database/db');
const cveCatalog = require('../lib/cve-catalog');
const { renderFinding } = require('../lib/report-template');

const ROOT = path.join(__dirname, '..');

function usage() {
  console.log(`NEXUS report template

  node scripts/report-template.js --finding <id> [--out <file>] [--program <name>]
  node scripts/report-template.js --list [--severity Critical] [--limit 20]
  node scripts/report-template.js --latest [--severity Critical] [--out <file>]

The output is Markdown. Sections marked <!-- TODO: ... --> are the parts only
the operator can write: business impact, negative controls, remediation wording.
`);
}

function arg(name, fallback = null) {
  const index = process.argv.indexOf(`--${name}`);
  if (index === -1) return fallback;
  const value = process.argv[index + 1];
  return value && !value.startsWith('--') ? value : true;
}

function artifactsFor(scanId) {
  if (!scanId) return [];
  const dir = path.join(ROOT, 'logs');
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir)
    .filter((file) => file.startsWith(`${scanId}.`))
    .slice(0, 24)
    .map((file) => path.join('logs', file));
}

async function build(finding, programName) {
  const target = finding.target_id ? store.getTarget(finding.target_id) : null;
  const scan = finding.scan_id ? store.getScan(finding.scan_id) : null;
  const program = programName ? { name: String(programName) } : null;
  /* CVE-named templates get their CWE and family from the catalog, which is the
     difference between "Critical, unclassified" and a triageable report. */
  let cve = null;
  const id = String(finding.template_id || '');
  if (/^CVE-\d{4}-\d{4,}$/i.test(id)) {
    try {
      const row = await cveCatalog.lookup(id.toUpperCase());
      if (row && row.ok) cve = row.row || row;
    } catch (_) { /* the template still renders without it */ }
  }
  return renderFinding({ finding, target, scan, scope: null, program, artifacts: artifactsFor(finding.scan_id), cve });
}

async function main() {
  if (process.argv.includes('--help') || process.argv.includes('-h')) return usage();

  if (process.argv.includes('--list')) {
    const severity = arg('severity');
    const limit = Number(arg('limit', 20)) || 20;
    const items = store.listFindings(500)
      .filter((row) => !severity || String(row.severity).toLowerCase() === String(severity).toLowerCase())
      .slice(0, limit);
    for (const row of items) {
      console.log(`${String(row.id).padStart(4)}  ${String(row.severity).padEnd(8)}  ${String(row.endpoint || '').slice(0, 60).padEnd(60)}  ${String(row.title || '').slice(0, 60)}`);
    }
    console.log(`\n  ${items.length} finding(s)`);
    return;
  }

  const latest = process.argv.includes('--latest');
  const idArg = arg('finding');
  let finding = null;
  if (latest) {
    const severity = arg('severity', 'Critical');
    const items = store.listFindings(500)
      .filter((row) => String(row.severity).toLowerCase() === String(severity).toLowerCase());
    finding = items[0] || null;
    if (!finding) return console.error(`no ${severity} finding matches`);
  } else {
    const id = Number(idArg);
    if (!Number.isInteger(id) || id <= 0) return usage();
    finding = store.getFinding(id);
  }
  if (!finding) return console.error(`finding ${idArg} not found`);

  const result = await build(finding, arg('program'));
  const out = arg('out');
  if (typeof out === 'string') {
    const target = path.resolve(out);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, `${result.markdown}\n`, 'utf8');
    console.error(`wrote ${path.relative(ROOT, target)} · ${result.meta.todos} TODO marker(s) · ${result.meta.d3fend.length} D3FEND control(s)`);
    return;
  }
  process.stdout.write(`${result.markdown}\n`);
}

main().catch((err) => { console.error(err.message); process.exit(1); });