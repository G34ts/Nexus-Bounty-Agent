#!/usr/bin/env node
'use strict';

/**
 * NEXUS-BOUNTY :: Phase 5 Curated Knowledge & Wordlist Sync
 * ---------------------------------------------------------------------------
 * Keeps local $0 knowledge assets fresh without bloating scans:
 *   1. Updates `nuclei-templates` via `nuclei -update-templates` (if installed)
 *   2. Pulls a compact curated slice of high-signal API/BOLA/SSRF parameter
 *      names from `danielmiessler/SecLists` -> `config/.cache/seclists-params.json`
 *      (read automatically by `lib/param-mine.js`, strictly bounded).
 *   3. Pulls curated verification checklists from `swisskyrepo/PayloadsAllTheThings`
 *      -> `config/.cache/patt/*.md` (ready for local RAG indexing).
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { createToolchain } = require('../lib/toolchain');

const ROOT = path.join(__dirname, '..');
const CACHE_DIR = path.join(ROOT, 'config', '.cache');
const SECLISTS_URL = 'https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/burp-parameter-names.txt';

const PATT_DOCS = [
  { slug: 'idor-bola.md', url: 'https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/Insecure%20Direct%20Object%20References/README.md' },
  { slug: 'ssrf.md', url: 'https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/Server%20Side%20Request%20Forgery/README.md' },
  { slug: 'graphql.md', url: 'https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/GraphQL%20Injection/README.md' },
  { slug: 'jwt.md', url: 'https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/JSON%20Web%20Token/README.md' },
  { slug: 'cors.md', url: 'https://raw.githubusercontent.com/swisskyrepo/PayloadsAllTheThings/master/CORS%20Misconfiguration/README.md' },
];

async function syncSecLists({ fetchImpl = global.fetch, outFile = path.join(CACHE_DIR, 'seclists-params.json'), maxParams = 200 } = {}) {
  const res = await fetchImpl(SECLISTS_URL, {
    headers: { 'User-Agent': 'Nexus-Bounty-Agent/KnowledgeSync' },
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) throw new Error(`SecLists HTTP ${res.status}`);
  const text = await res.text();
  const params = [...new Set(
    text.split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#') && /^[a-zA-Z0-9_.-]{2,40}$/.test(l))
  )].slice(0, maxParams);
  fs.mkdirSync(path.dirname(outFile), { recursive: true });
  fs.writeFileSync(outFile, JSON.stringify({ syncedAt: new Date().toISOString(), source: SECLISTS_URL, params }, null, 2), 'utf8');
  return { ok: true, count: params.length, outFile };
}

async function syncPatt({ fetchImpl = global.fetch, outDir = path.join(CACHE_DIR, 'patt') } = {}) {
  fs.mkdirSync(outDir, { recursive: true });
  let saved = 0;
  const errors = [];
  for (const doc of PATT_DOCS) {
    try {
      const res = await fetchImpl(doc.url, {
        headers: { 'User-Agent': 'Nexus-Bounty-Agent/KnowledgeSync' },
        signal: AbortSignal.timeout(20_000),
      });
      if (!res.ok) { errors.push(`${doc.slug}: HTTP ${res.status}`); continue; }
      const body = await res.text();
      fs.writeFileSync(path.join(outDir, doc.slug), body.slice(0, 250_000), 'utf8');
      saved += 1;
    } catch (err) {
      errors.push(`${doc.slug}: ${err.message}`);
    }
  }
  return { ok: saved > 0, saved, total: PATT_DOCS.length, errors, outDir };
}

function updateNucleiTemplates() {
  const { resolveTool } = createToolchain({ ROOT });
  const nuclei = resolveTool('nuclei');
  if (!nuclei.ok) return { ok: false, skipped: nuclei.reason };
  const res = spawnSync(nuclei.cmd, [...nuclei.baseArgs, '-update-templates'], {
    encoding: 'utf8',
    timeout: 120_000,
    windowsHide: true,
    shell: false,
  });
  return {
    ok: res.status === 0,
    status: res.status,
    output: `${res.stdout || ''}\n${res.stderr || ''}`.trim().slice(-500),
  };
}

async function main() {
  const flags = new Set(process.argv.slice(2));
  const doAll = flags.size === 0;

  if (doAll || flags.has('--nuclei')) {
    console.log('[sync] updating nuclei-templates...');
    const n = updateNucleiTemplates();
    console.log('  nuclei:', n.ok ? 'OK' : (n.skipped || `exit ${n.status}`));
  }
  if (doAll || flags.has('--seclists')) {
    console.log('[sync] pulling curated SecLists parameter slice...');
    const s = await syncSecLists();
    console.log(`  seclists: ${s.count} param(s) -> ${s.outFile}`);
  }
  if (doAll || flags.has('--patt')) {
    console.log('[sync] pulling PayloadsAllTheThings checklists...');
    const p = await syncPatt();
    console.log(`  patt: ${p.saved}/${p.total} saved -> ${p.outDir}`);
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error('[sync] error:', err.message);
    process.exit(1);
  });
}

module.exports = { syncSecLists, syncPatt, updateNucleiTemplates, PATT_DOCS };
