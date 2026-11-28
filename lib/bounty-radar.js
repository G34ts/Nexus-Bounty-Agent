'use strict';

/**
 * NEXUS-BOUNTY :: Phase 3 Fresh-Program & New-Wildcard Target Radar
 * ---------------------------------------------------------------------------
 * Consumes public hourly JSON dumps from `arkadiyt/bounty-targets-data`
 * (YesWeHack, Intigriti, HackerOne, Bugcrowd), caches normalized snapshots
 * under `config/.cache/bounty-radar/`, and computes diffs vs the previous
 * snapshot so operators spot brand-new programs & freshly added wildcards
 * before big hunter crowds arrive.
 *
 * Zero target traffic: fetches only public GitHub raw JSON files on operator
 * demand.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const ROOT = path.join(__dirname, '..');
const DEFAULT_CACHE_DIR = path.join(ROOT, 'config', '.cache', 'bounty-radar');

const FEED_BASE = 'https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data';
const PLATFORM_FEEDS = {
  yeswehack: `${FEED_BASE}/yeswehack_data.json`,
  intigriti: `${FEED_BASE}/intigriti_data.json`,
  hackerone: `${FEED_BASE}/hackerone_data.json`,
  bugcrowd: `${FEED_BASE}/bugcrowd_data.json`,
};

function cacheDir(override = null) {
  if (override) return path.resolve(override);
  if (process.env.NEXUS_RADAR_CACHE_DIR) return path.resolve(process.env.NEXUS_RADAR_CACHE_DIR);
  return DEFAULT_CACHE_DIR;
}

function readJsonSafe(file, fallback = null) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (_) {
    return fallback;
  }
}

function writeJsonAtomic(file, obj) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(3).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), 'utf8');
  fs.renameSync(tmp, file);
}

function isWildcardTarget(raw) {
  const s = String(raw || '').trim().toLowerCase();
  return s.includes('*.') || s.startsWith('*');
}

function cleanTargetIdent(raw) {
  return String(raw || '').trim().slice(0, 220);
}

function normalizeProgram(platform, raw) {
  if (!raw || typeof raw !== 'object') return null;
  const name = String(raw.name || raw.title || raw.handle || raw.id || '').trim();
  if (!name) return null;

  const slug = String(raw.id || raw.handle || raw.slug || name.toLowerCase().replace(/[^a-z0-9]+/g, '-')).trim();
  let url = String(raw.url || '').trim();
  if (!url) {
    if (platform === 'yeswehack' && slug) url = `https://yeswehack.com/programs/${slug}`;
    else if (platform === 'hackerone' && raw.handle) url = `https://hackerone.com/${raw.handle}`;
  }

  const inScopeRaw = (raw.targets && Array.isArray(raw.targets.in_scope))
    ? raw.targets.in_scope
    : (Array.isArray(raw.in_scope) ? raw.in_scope : []);

  const assets = [];
  const wildcards = [];
  let anyBountyAsset = false;

  for (const item of inScopeRaw) {
    if (!item || typeof item !== 'object') continue;
    const ident = cleanTargetIdent(
      item.target || item.asset_identifier || item.endpoint || item.uri || item.name || ''
    );
    if (!ident) continue;
    const type = String(item.type || item.asset_type || 'web').toLowerCase();
    const eligible = item.eligible_for_bounty !== false && item.bounty !== false;
    if (eligible) anyBountyAsset = true;
    assets.push({ target: ident, type, eligible });
    if (isWildcardTarget(ident)) wildcards.push(ident);
  }

  const minBounty = Number(
    raw.min_bounty ?? raw.minimum_bounty ?? (raw.min_payout && raw.min_payout.value) ?? 0
  ) || 0;
  const maxBounty = Number(
    raw.max_bounty ?? raw.maximum_bounty ?? (raw.max_payout && raw.max_payout.value) ?? 0
  ) || 0;

  let paysBounty = false;
  if (typeof raw.offers_bounties === 'boolean') paysBounty = raw.offers_bounties;
  else if (typeof raw.bounty === 'boolean') paysBounty = raw.bounty;
  else if (minBounty > 0 || maxBounty > 0) paysBounty = true;
  else if (platform === 'yeswehack') paysBounty = !Boolean(raw.vdp) && (maxBounty > 0 || minBounty > 0 || !raw.disabled);
  else paysBounty = anyBountyAsset && maxBounty > 0;

  const uniqueWildcards = [...new Set(wildcards)];
  return {
    key: `${platform}:${slug.toLowerCase()}`,
    platform,
    slug,
    name,
    url,
    paysBounty: Boolean(paysBounty),
    minBounty,
    maxBounty,
    assetCount: assets.length,
    wildcardCount: uniqueWildcards.length,
    wildcards: uniqueWildcards.slice(0, 40),
    sampleAssets: assets.slice(0, 25).map((a) => a.target),
    rawTargets: assets.slice(0, 80),
  };
}

function diffSnapshots(previousPrograms = [], currentPrograms = []) {
  const prevByKey = new Map();
  for (const p of Array.isArray(previousPrograms) ? previousPrograms : []) {
    if (p && p.key) prevByKey.set(p.key, p);
  }

  const newPrograms = [];
  const expandedPrograms = [];
  const newWildcards = [];

  const annotated = (Array.isArray(currentPrograms) ? currentPrograms : []).map((prog) => {
    const prev = prevByKey.get(prog.key);
    if (!prev) {
      newPrograms.push(prog.key);
      for (const w of prog.wildcards || []) newWildcards.push({ programKey: prog.key, program: prog.name, platform: prog.platform, target: w });
      return { ...prog, isNew: prevByKey.size > 0, newAssets: prog.sampleAssets.slice(0, 10), newWildcards: prog.wildcards.slice(0, 10) };
    }
    const prevAssetSet = new Set((prev.rawTargets || prev.sampleAssets || []).map((x) => (typeof x === 'string' ? x : x.target)));
    const prevWildSet = new Set(prev.wildcards || []);
    const addedAssets = (prog.rawTargets || []).map((x) => x.target).filter((t) => !prevAssetSet.has(t));
    const addedWilds = (prog.wildcards || []).filter((w) => !prevWildSet.has(w));
    if (addedAssets.length || addedWilds.length) {
      expandedPrograms.push(prog.key);
      for (const w of addedWilds) newWildcards.push({ programKey: prog.key, program: prog.name, platform: prog.platform, target: w });
    }
    return {
      ...prog,
      isNew: false,
      newAssets: addedAssets.slice(0, 15),
      newWildcards: addedWilds.slice(0, 15),
    };
  });

  return {
    programs: annotated,
    diff: {
      hadPrevious: prevByKey.size > 0,
      newProgramsCount: prevByKey.size > 0 ? newPrograms.length : 0,
      expandedProgramsCount: expandedPrograms.length,
      newWildcardsCount: prevByKey.size > 0 ? newWildcards.length : 0,
      newWildcards: prevByKey.size > 0 ? newWildcards.slice(0, 100) : [],
    },
  };
}

async function syncFeeds({
  platforms = ['yeswehack', 'intigriti', 'hackerone', 'bugcrowd'],
  fetchImpl = global.fetch,
  dir = null,
  timeoutMs = 20_000,
} = {}) {
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch is unavailable in this Node runtime');
  }
  const chosen = (Array.isArray(platforms) ? platforms : [])
    .map((p) => String(p || '').toLowerCase())
    .filter((p) => Boolean(PLATFORM_FEEDS[p]));
  if (!chosen.length) throw new Error('No valid platforms specified');

  const baseDir = cacheDir(dir);
  const latestFile = path.join(baseDir, 'latest.json');
  const prevFile = path.join(baseDir, 'previous.json');
  const previous = readJsonSafe(latestFile, null);

  const fetchedPrograms = [];
  const platformStats = {};
  const errors = [];

  for (const plat of chosen) {
    const url = PLATFORM_FEEDS[plat];
    try {
      const res = await fetchImpl(url, {
        headers: { Accept: 'application/json', 'User-Agent': 'Nexus-Bounty-Agent/Radar' },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) {
        errors.push(`${plat}: HTTP ${res.status}`);
        platformStats[plat] = { ok: false, count: 0, error: `HTTP ${res.status}` };
        continue;
      }
      const data = await res.json();
      const rows = Array.isArray(data) ? data : [];
      let count = 0;
      for (const row of rows) {
        const norm = normalizeProgram(plat, row);
        if (norm) {
          fetchedPrograms.push(norm);
          count += 1;
        }
      }
      platformStats[plat] = { ok: true, count };
    } catch (err) {
      errors.push(`${plat}: ${err.message}`);
      platformStats[plat] = { ok: false, count: 0, error: err.message };
    }
  }

  if (!fetchedPrograms.length && errors.length) {
    return { ok: false, error: 'RADAR_SYNC_FAILED', detail: errors.join('; '), platformStats };
  }

  const { programs, diff } = diffSnapshots(previous ? previous.programs : [], fetchedPrograms);
  const snapshot = {
    syncedAt: new Date().toISOString(),
    platforms: chosen,
    platformStats,
    errors,
    totalPrograms: programs.length,
    diff,
    programs,
  };

  if (previous) writeJsonAtomic(prevFile, previous);
  writeJsonAtomic(latestFile, snapshot);

  return {
    ok: true,
    syncedAt: snapshot.syncedAt,
    totalPrograms: snapshot.totalPrograms,
    platformStats,
    errors,
    diff,
  };
}

function loadSnapshot(dir = null) {
  return readJsonSafe(path.join(cacheDir(dir), 'latest.json'), null);
}

function queryOpportunities({
  dir = null,
  platforms = null,
  wildcardOnly = false,
  paysBounty = true,
  onlyNew = false,
  minLowReward = 0,
  q = '',
  limit = 60,
} = {}) {
  const snap = loadSnapshot(dir);
  if (!snap) {
    return {
      ok: true,
      syncedAt: null,
      totalPrograms: 0,
      matched: 0,
      diff: null,
      items: [],
    };
  }

  const platSet = Array.isArray(platforms) && platforms.length
    ? new Set(platforms.map((p) => String(p).toLowerCase()))
    : null;
  const needle = String(q || '').trim().toLowerCase();
  const minLow = Math.max(0, Number(minLowReward) || 0);
  const cap = Math.max(1, Math.min(250, Number(limit) || 60));

  let rows = Array.isArray(snap.programs) ? snap.programs : [];
  rows = rows.filter((p) => {
    if (platSet && !platSet.has(p.platform)) return false;
    if (paysBounty && !p.paysBounty) return false;
    if (wildcardOnly && !(p.wildcardCount > 0)) return false;
    if (minLow > 0 && (Number(p.minBounty) || 0) < minLow && (Number(p.maxBounty) || 0) < minLow) return false;
    if (onlyNew && !p.isNew && !(Array.isArray(p.newWildcards) && p.newWildcards.length) && !(Array.isArray(p.newAssets) && p.newAssets.length)) {
      return false;
    }
    if (needle) {
      const hay = `${p.name} ${p.slug} ${p.platform} ${(p.wildcards || []).join(' ')} ${(p.sampleAssets || []).join(' ')}`.toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    return true;
  });

  rows.sort((a, b) => {
    const aNew = (a.isNew ? 3 : 0) + ((a.newWildcards && a.newWildcards.length) ? 2 : 0) + ((a.newAssets && a.newAssets.length) ? 1 : 0);
    const bNew = (b.isNew ? 3 : 0) + ((b.newWildcards && b.newWildcards.length) ? 2 : 0) + ((b.newAssets && b.newAssets.length) ? 1 : 0);
    if (bNew !== aNew) return bNew - aNew;
    if ((b.wildcardCount || 0) !== (a.wildcardCount || 0)) return (b.wildcardCount || 0) - (a.wildcardCount || 0);
    return (b.assetCount || 0) - (a.assetCount || 0);
  });

  return {
    ok: true,
    syncedAt: snap.syncedAt,
    totalPrograms: snap.totalPrograms,
    platformStats: snap.platformStats || {},
    diff: snap.diff || null,
    matched: rows.length,
    items: rows.slice(0, cap),
  };
}

function buildIntakeDraft(programKey, dir = null) {
  const snap = loadSnapshot(dir);
  if (!snap || !Array.isArray(snap.programs)) return null;
  const prog = snap.programs.find((p) => p.key === String(programKey || '').toLowerCase());
  if (!prog) return null;
  const lines = [
    `Program: ${prog.name} (${prog.platform})`,
    prog.url ? `Source URL: ${prog.url}` : '',
    prog.paysBounty ? `Bounty: paid (${prog.minBounty || '?'} - ${prog.maxBounty || '?'})` : 'Bounty: VDP / unspecified',
    '',
    'In-Scope Assets:',
    ...(prog.rawTargets || []).map((a) => `- ${a.target} (${a.type || 'web'})`),
  ].filter((l) => l !== null && l !== undefined);
  return {
    programKey: prog.key,
    name: prog.name,
    platform: prog.platform,
    url: prog.url,
    briefText: lines.join('\n'),
    wildcards: prog.wildcards || [],
    assets: prog.rawTargets || [],
  };
}

module.exports = {
  PLATFORM_FEEDS,
  normalizeProgram,
  diffSnapshots,
  syncFeeds,
  loadSnapshot,
  queryOpportunities,
  buildIntakeDraft,
};
