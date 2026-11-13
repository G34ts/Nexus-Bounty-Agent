#!/usr/bin/env node
'use strict';

/**
 * NEXUS-BOUNTY :: finding report (CLI)
 * ---------------------------------------------------------------------------
 *   node scripts/report-template.js --finding 12
 *   node scripts/report-template.js --finding 12 --out reports/finding-12.md
 *   node scripts/report-template.js --finding 12 --profile longform --images shots/
 *   node scripts/report-template.js --finding 12 --chain chain.json --out reports/blog.md
 *   node scripts/report-template.js --list --severity Critical
 *
 * Two profiles:
 *   canonical (default)  the nine sections a program's form maps onto; paste it.
 *   longform             the narrative a blog writeup needs: context, recon,
 *                        chain hop by hop, what did not work, timeline. Markdown
 *                        with an image manifest, because a writeup without
 *                        screenshots teaches nobody.
 *
 * Sidecar files (all optional, all plain JSON so they can be written by hand):
 *
 *   images.json   ["shots/01-request.png", {"path":"shots/02-response.png","caption":"B is returned","step":3}]
 *                 or a directory argument, in which case every image under it is
 *                 used with the filename as the caption, ordered naturally.
 *   chain.json    [{"title":"Leak the reset token","request":"GET /...","result":"...","image":"shots/03.png","unlocked":"..."}]
 *   attempts.json [{"tried":"double-encoded traversal","result":"403 from the WAF"}]
 *
 * A screenshot that does not exist on disk renders as a TODO row, never as a
 * broken image: the draft never claims an artefact it cannot see.
 */

const fs = require('node:fs');
const path = require('node:path');

const store = require('../database/db');
const cveCatalog = require('../lib/cve-catalog');
const { renderFinding } = require('../lib/report-template');

const ROOT = path.join(__dirname, '..');
const IMAGE_EXT = /\.(png|jpe?g|gif|webp|avif|bmp|svg|mp4|webm|mov)$/i;

function usage() {
  console.log(`NEXUS report template

  node scripts/report-template.js --finding <id> [options]
  node scripts/report-template.js --latest [--severity Critical] [options]
  node scripts/report-template.js --list [--severity Critical] [--limit 20]

Options
  --profile <canonical|longform>  canonical is the submission form (default)
  --out <file>                    write instead of stdout
  --program <name>                program name for the header and authorisation line
  --author <handle>               researcher handle (longform byline)
  --images <dir|file.json>        screenshot manifest: a directory of images, or JSON
  --chain <file.json>             attack-chain hops
  --attempts <file.json>          what was tried and ruled out
  --timeline <file.json>          { found, reported, triaged, fixed, disclosed }

The output is Markdown. Sections marked <!-- TODO: ... --> are the parts only
the operator can write: business impact, negative controls, remediation wording.
A missing screenshot is a TODO row, not a broken image.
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

/** Read a JSON sidecar, or exit with a message that names the file. */
function readJson(file, fallback) {
  if (typeof file !== 'string') return fallback;
  const absolute = path.isAbsolute(file) ? file : path.resolve(file);
  if (!fs.existsSync(absolute)) {
    console.error(`sidecar not found: ${file}`);
    process.exit(2);
  }
  try {
    return JSON.parse(fs.readFileSync(absolute, 'utf8'));
  } catch (err) {
    console.error(`sidecar is not JSON: ${file} — ${err.message}`);
    process.exit(2);
  }
}

/** Natural sort so 2-step.png comes before 10-step.png. */
function natural(a, b) {
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: 'base' });
}

/**
 * A directory becomes a manifest ordered by filename, with the filename (minus
 * extension, dashes to spaces) as the caption. That is enough structure for most
 * writeups and it is zero work for the operator.
 */
function manifestFrom(dir, baseDir = ROOT) {
  const absolute = path.isAbsolute(dir) ? dir : path.resolve(dir);
  if (!fs.existsSync(absolute) || !fs.statSync(absolute).isDirectory()) {
    console.error(`--images expects a directory or a .json file, got: ${dir}`);
    process.exit(2);
  }
  /* The link has to work from where the Markdown lands, not from the repo root:
     a report written to reports/ and pointing at ../../AppData/... renders a
     broken image for whoever opens it. Relative to the output directory it just
     works. */
  return fs.readdirSync(absolute)
    .filter((file) => IMAGE_EXT.test(file))
    .sort(natural)
    .map((file) => {
      const step = /^(\d+)/.exec(file);
      return {
        path: path.relative(baseDir, path.join(absolute, file)).replace(/\\/g, '/'),
        caption: path.basename(file, path.extname(file)).replace(/^\d+[-_. ]*/, '').replace(/[-_]+/g, ' ') || file,
        step: step ? Number(step[1]) : undefined,
      };
    });
}

async function build(finding, options) {
  const target = finding.target_id ? store.getTarget(finding.target_id) : null;
  const scan = finding.scan_id ? store.getScan(finding.scan_id) : null;
  const program = options.program ? { name: String(options.program) } : null;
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

  const imagesArg = options.images;
  let images = [];
  if (typeof imagesArg === 'string') {
    images = imagesArg.toLowerCase().endsWith('.json')
      ? readJson(imagesArg, [])
      : manifestFrom(imagesArg, options.outDir || ROOT);
  }

  return renderFinding({
    finding,
    target,
    scan,
    scope: null,
    program,
    artifacts: artifactsFor(finding.scan_id),
    cve,
    profile: options.profile === 'longform' ? 'longform' : 'canonical',
    images,
    chain: readJson(options.chain, []),
    attempts: readJson(options.attempts, []),
    timeline: readJson(options.timeline, {}),
    author: typeof options.author === 'string' ? options.author : null,
    /* The manifest paths are relative to the output directory, so image
       existence is resolved there too. */
    baseDir: options.outDir || ROOT,
  });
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

  /* Resolve the destination first: the image manifest is emitted relative to it,
     so the links work from wherever the Markdown is written. */
  const out = arg('out');
  const outDir = typeof out === 'string' ? path.dirname(path.resolve(out)) : ROOT;

  const result = await build(finding, {
    profile: arg('profile'),
    program: arg('program'),
    author: arg('author'),
    images: arg('images'),
    chain: arg('chain'),
    attempts: arg('attempts'),
    timeline: arg('timeline'),
    outDir,
  });


  if (typeof out === 'string') {
    const target = path.resolve(out);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, `${result.markdown}\n`, 'utf8');
    const bits = [
      `${result.meta.todos} TODO marker(s)`,
      `${result.meta.d3fend.length} D3FEND control(s)`,
      result.meta.cvss ? `CVSS ${result.meta.cvss.score}` : 'no CVSS',
    ];
    if (result.meta.images.total) bits.push(`${result.meta.images.total - result.meta.images.missing}/${result.meta.images.total} screenshot(s) present`);
    if (result.meta.chain) bits.push(`${result.meta.chain} chain hop(s)`);
    console.error(`wrote ${path.relative(ROOT, target)} · ${bits.join(' · ')}`);
    return;
  }
  process.stdout.write(`${result.markdown}\n`);
}

main().catch((err) => { console.error(err.message); process.exit(1); });