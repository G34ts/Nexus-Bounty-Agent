'use strict';

/**
 * NEXUS-BOUNTY :: Program Intake — Universal Bug Bounty Platform Support
 * ---------------------------------------------------------------------------
 * Recognizes and parses program URLs from every major bug bounty platform:
 *   HackerOne, YesWeHack, Bugcrowd, Intigriti, Immunefi, Federacy,
 *   HackenProof, Yogosha, OpenBugBounty, Cantina, Huntr, BugRap, BugBase,
 *   Code4rena, Sherlock, Patchstack, Synack, Cobalt, Inspectiv, StandOff365,
 *   RFC 9116 security.txt, and any self-hosted HTTPS security policy URL.
 *
 * For platforms whose HTML pages are client-rendered SPAs or anti-bot gated
 * (HackerOne, Bugcrowd, Intigriti, Federacy), uses official public APIs / CSVs
 * and/or the public `arkadiyt/bounty-targets-data` hourly JSON feeds (zero
 * CAPTCHA bypass, zero authentication bypass — private programs cleanly prompt
 * the operator to paste their scope & rules).
 */

const fs = require('node:fs');
const path = require('node:path');
const programPolicy = require('../program-policy');
const {
  PLATFORM_HOSTS,
  unique,
  clampInt,
  normHost,
  isValidHostOrWildcard,
  isValidCidr,
} = require('./scope-filter');
const {
  stripHtml,
  parseYesWeHackUrl,
  mapYesWeHackScopeType,
  extractHostsAndPathsFromItem,
} = require('./yeswehack');

const ROOT = path.join(__dirname, '..', '..');
const FEED_BASE = 'https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data';
const BOUNTY_TARGETS_FEEDS = {
  hackerone: `${FEED_BASE}/hackerone_data.json`,
  bugcrowd: `${FEED_BASE}/bugcrowd_data.json`,
  intigriti: `${FEED_BASE}/intigriti_data.json`,
  yeswehack: `${FEED_BASE}/yeswehack_data.json`,
  federacy: `${FEED_BASE}/federacy_data.json`,
};

const FEED_MAX_BYTES = 32 * 1024 * 1024;
const FEED_MEMORY_TTL_MS = 10 * 60 * 1000;
const feedMemoryCache = new Map();

const H1_RESERVED_PATHS = new Set([
  'hacktivity', 'opportunities', 'directory', 'users', 'reports', 'settings',
  'sign_in', 'sign_up', 'login', 'logout', 'leaderboard', 'bugs', 'inbox',
  'programs', 'teams', 'security-center', 'blog', 'pricing', 'about',
  'careers', 'press', 'legal', 'privacy', 'terms', 'contact', 'docs',
  'api', 'graphql', 'assets', 'bounty-programs', 'organizations', 'products',
  'solutions', 'resources', 'customers', 'events', 'partners', 'search',
]);

const BC_RESERVED_PATHS = new Set([
  'programs', 'engagements', 'crowdstream', 'hackers', 'user', 'users',
  'login', 'signup', 'sign_in', 'sign_up', 'leaderboard', 'resources',
  'blog', 'company', 'contact', 'about', 'legal', 'terms', 'privacy',
  'products', 'solutions', 'customers', 'press', 'careers', 'events',
]);

const PLATFORM_LABELS = {
  yeswehack: 'YesWeHack',
  hackerone: 'HackerOne',
  bugcrowd: 'Bugcrowd',
  intigriti: 'Intigriti',
  immunefi: 'Immunefi',
  federacy: 'Federacy',
  hackenproof: 'HackenProof',
  yogosha: 'Yogosha',
  openbugbounty: 'OpenBugBounty',
  cantina: 'Cantina',
  huntr: 'Huntr',
  bugrap: 'BugRap',
  bugbase: 'BugBase',
  code4rena: 'Code4rena',
  sherlock: 'Sherlock',
  patchstack: 'Patchstack',
  synack: 'Synack',
  cobalt: 'Cobalt',
  inspectiv: 'Inspectiv',
  standoff365: 'StandOff365',
  'security-txt': 'security.txt',
  custom: 'Custom Policy',
};

function platformLabel(platform) {
  return PLATFORM_LABELS[String(platform || '').toLowerCase()] || String(platform || 'Program');
}

/**
 * Detect any bug bounty platform program URL (or security.txt / custom policy URL).
 * Returns { platform, label, slug, company?, webUrl, apiUrl?, csvUrl?, feedPlatform?, isPlatform: boolean }
 * or null if rawUrl is not a valid URL.
 */
function parsePlatformProgramUrl(rawUrl) {
  const value = String(rawUrl || '').trim();
  if (!value) return null;
  let parsed;
  try { parsed = new URL(value); } catch (_) { return null; }

  const host = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname || '/';
  const segments = pathname.split('/').filter(Boolean);

  /* 1. YesWeHack */
  const ywh = parseYesWeHackUrl(value);
  if (ywh) {
    return {
      ...ywh,
      label: PLATFORM_LABELS.yeswehack,
      feedPlatform: 'yeswehack',
      isPlatform: true,
    };
  }

  /* 2. HackerOne */
  if (host === 'hackerone.com' || host === 'www.hackerone.com' || host === 'api.hackerone.com') {
    let handle = '';
    if (segments[0] && (segments[0].toLowerCase() === 'programs' || segments[0].toLowerCase() === 'teams') && segments[1]) {
      handle = segments[1].toLowerCase();
    } else if (segments[0] && !H1_RESERVED_PATHS.has(segments[0].toLowerCase())) {
      handle = segments[0].toLowerCase();
    }
    if (handle && /^[a-z0-9][a-z0-9._-]{0,100}$/i.test(handle)) {
      return {
        platform: 'hackerone',
        label: PLATFORM_LABELS.hackerone,
        slug: handle,
        webUrl: `https://hackerone.com/${encodeURIComponent(handle)}`,
        csvUrl: `https://hackerone.com/teams/${encodeURIComponent(handle)}/assets/download_csv.csv`,
        feedPlatform: 'hackerone',
        isPlatform: true,
      };
    }
  }

  /* 3. Bugcrowd */
  if (host === 'bugcrowd.com' || host === 'www.bugcrowd.com') {
    let slug = '';
    let isEngagement = false;
    if (segments[0] && segments[0].toLowerCase() === 'engagements' && segments[1]) {
      slug = segments[1].toLowerCase();
      isEngagement = true;
    } else if (segments[0] && !BC_RESERVED_PATHS.has(segments[0].toLowerCase())) {
      slug = segments[0].toLowerCase();
    }
    if (slug && /^[a-z0-9][a-z0-9._-]{0,100}$/i.test(slug)) {
      return {
        platform: 'bugcrowd',
        label: PLATFORM_LABELS.bugcrowd,
        slug,
        webUrl: isEngagement
          ? `https://bugcrowd.com/engagements/${encodeURIComponent(slug)}`
          : `https://bugcrowd.com/${encodeURIComponent(slug)}`,
        feedPlatform: 'bugcrowd',
        isPlatform: true,
      };
    }
  }

  /* 4. Intigriti */
  if (host === 'intigriti.com' || host === 'www.intigriti.com' || host === 'app.intigriti.com' || host === 'api.intigriti.com') {
    const progIdx = segments.findIndex((s) => s.toLowerCase() === 'programs');
    if (progIdx >= 0 && segments[progIdx + 1] && segments[progIdx + 2]) {
      const company = segments[progIdx + 1].toLowerCase();
      const handle = segments[progIdx + 2].toLowerCase();
      return {
        platform: 'intigriti',
        label: PLATFORM_LABELS.intigriti,
        company,
        slug: handle,
        webUrl: `https://app.intigriti.com/programs/${encodeURIComponent(company)}/${encodeURIComponent(handle)}`,
        apiUrl: `https://app.intigriti.com/api/core/public/programs/${encodeURIComponent(company)}/${encodeURIComponent(handle)}`,
        feedPlatform: 'intigriti',
        isPlatform: true,
      };
    }
  }

  /* 5. Immunefi */
  if (host === 'immunefi.com' || host === 'www.immunefi.com') {
    const m = /^\/(?:bug-bounty|bounty)\/([a-z0-9][a-z0-9._-]{0,100})(?:\/.*)?$/i.exec(pathname);
    if (m) {
      const slug = m[1].toLowerCase();
      return {
        platform: 'immunefi',
        label: PLATFORM_LABELS.immunefi,
        slug,
        webUrl: `https://immunefi.com/bug-bounty/${encodeURIComponent(slug)}/information/`,
        scopeUrl: `https://immunefi.com/bug-bounty/${encodeURIComponent(slug)}/scope/`,
        isPlatform: true,
      };
    }
  }

  /* 6. Federacy */
  if (host === 'federacy.com' || host === 'www.federacy.com' || host === 'app.federacy.com') {
    const slug = (segments[0]?.toLowerCase() === 'programs' ? segments[1] : segments[0]) || '';
    if (slug && /^[a-z0-9][a-z0-9._-]{0,100}$/i.test(slug)) {
      return {
        platform: 'federacy',
        label: PLATFORM_LABELS.federacy,
        slug: slug.toLowerCase(),
        webUrl: `https://www.federacy.com/${encodeURIComponent(slug.toLowerCase())}`,
        feedPlatform: 'federacy',
        isPlatform: true,
      };
    }
  }

  /* 7. HackenProof */
  if (host === 'hackenproof.com' || host === 'www.hackenproof.com') {
    const slug = segments[0]?.toLowerCase() === 'programs'
      ? (segments[1] || '')
      : (segments[1] || segments[0] || '');
    if (slug && /^[a-z0-9][a-z0-9._-]{0,100}$/i.test(slug)) {
      return {
        platform: 'hackenproof',
        label: PLATFORM_LABELS.hackenproof,
        slug: slug.toLowerCase(),
        webUrl: parsed.toString(),
        isPlatform: true,
      };
    }
  }

  /* 8. Yogosha */
  if (host === 'yogosha.com' || host === 'www.yogosha.com' || host === 'app.yogosha.com') {
    const progIdx = segments.findIndex((s) => s.toLowerCase() === 'programs');
    const slug = (progIdx >= 0 ? segments[progIdx + 1] : segments[0]) || 'yogosha-program';
    return {
      platform: 'yogosha',
      label: PLATFORM_LABELS.yogosha,
      slug: slug.toLowerCase(),
      webUrl: parsed.toString(),
      isPlatform: true,
    };
  }

  /* 9. OpenBugBounty */
  if (host === 'openbugbounty.org' || host === 'www.openbugbounty.org') {
    const slug = (segments[0]?.toLowerCase() === 'bugbounty' ? segments[1] : segments[0]) || 'openbugbounty';
    return {
      platform: 'openbugbounty',
      label: PLATFORM_LABELS.openbugbounty,
      slug: slug.toLowerCase(),
      webUrl: parsed.toString(),
      isPlatform: true,
    };
  }

  /* 10. Cantina */
  if (host === 'cantina.xyz' || host === 'www.cantina.xyz') {
    const slug = segments[1] || segments[0] || 'cantina-program';
    return {
      platform: 'cantina',
      label: PLATFORM_LABELS.cantina,
      slug: slug.toLowerCase(),
      webUrl: parsed.toString(),
      isPlatform: true,
    };
  }

  /* 11. Huntr */
  if (host === 'huntr.com' || host === 'www.huntr.com' || host === 'huntr.dev') {
    const slug = segments.slice(-2).join('-').toLowerCase() || 'huntr-program';
    return {
      platform: 'huntr',
      label: PLATFORM_LABELS.huntr,
      slug,
      webUrl: parsed.toString(),
      isPlatform: true,
    };
  }

  /* 12. Additional recognized platforms */
  const simpleHostPlatforms = [
    [/^(?:www\.)?bugrap\.io$/i, 'bugrap'],
    [/^(?:www\.)?bugbase\.ai$/i, 'bugbase'],
    [/^(?:www\.)?code4rena\.com$/i, 'code4rena'],
    [/^(?:www\.|audits\.)?sherlock\.xyz$/i, 'sherlock'],
    [/^(?:www\.)?patchstack\.com$/i, 'patchstack'],
    [/^(?:www\.|platform\.)?synack\.com$/i, 'synack'],
    [/^(?:www\.|app\.)?cobalt\.io$/i, 'cobalt'],
    [/^(?:www\.|app\.)?inspectiv\.com$/i, 'inspectiv'],
    [/^(?:www\.|bugbounty\.)?standoff365\.com$/i, 'standoff365'],
  ];
  for (const [re, plat] of simpleHostPlatforms) {
    if (re.test(host)) {
      const slug = (segments[segments.length - 1] || plat).toLowerCase();
      return {
        platform: plat,
        label: platformLabel(plat),
        slug,
        webUrl: parsed.toString(),
        isPlatform: true,
      };
    }
  }

  /* 13. RFC 9116 security.txt */
  if (/^\/(?:\.well-known\/)?security\.txt$/i.test(pathname)) {
    return {
      platform: 'security-txt',
      label: PLATFORM_LABELS['security-txt'],
      slug: host.replace(/[^a-z0-9.-]/g, '-'),
      webUrl: parsed.toString(),
      isPlatform: false,
    };
  }

  /* 14. Generic custom HTTPS policy URL */
  return {
    platform: 'custom',
    label: PLATFORM_LABELS.custom,
    slug: host.replace(/[^a-z0-9.-]/g, '-'),
    webUrl: parsed.toString(),
    isPlatform: false,
  };
}

/**
 * Normalize asset types from HackerOne, Bugcrowd, Intigriti, Immunefi, Federacy, etc.
 * into Nexus-Bounty's standard scope asset types.
 */
function mapPlatformAssetType(rawType, identifier) {
  const id = String(identifier || '').trim();
  const t = String(rawType || '').toLowerCase().trim();

  if (t.includes('smart_contract') || t.includes('blockchain') || t.includes('web3') || t === 'smart contract') {
    return 'SOURCE_CODE';
  }
  if (t.includes('ios') || t.includes('apple') || t.includes('app_store')) return 'APPLE_STORE_APP_ID';
  if (t.includes('android') || t.includes('google_play') || t.includes('apk')) return 'GOOGLE_PLAY_APP_ID';
  if (t.includes('source_code') || t.includes('github') || t.includes('gitlab') || t.includes('open_source')) {
    return 'SOURCE_CODE';
  }
  if (t.includes('downloadable') || t.includes('executable') || t.includes('desktop') || t.includes('windows') || t.includes('macos')) {
    return 'EXECUTABLE';
  }
  if (t.includes('hardware') || t.includes('iot')) return 'HARDWARE';
  if (t.includes('ai_model') || t.includes('llm')) return 'AI_MODEL';
  if (t.includes('cidr')) return 'CIDR';
  if (t.includes('ip_address') || t === 'ip') return isValidCidr(id) ? 'CIDR' : 'IP_ADDRESS';

  return mapYesWeHackScopeType(rawType, identifier);
}

function buildStructuredObject({
  platform,
  programName,
  slug,
  sourceUrl,
  inScopeAssets = [],
  outHosts = [],
  outPaths = [],
  outCidrs = [],
  outNotes = [],
  qualifying = [],
  nonQualifying = [],
  customHeaders = [],
  vpnRequired = false,
  maxRequestsPerSecond = null,
  description = '',
  rules = '',
  extraNotes = [],
}) {
  const cleanTitle = String(programName || slug || platformLabel(platform)).trim().slice(0, 100);
  const cleanSlug = String(slug || programPolicy.slugify(cleanTitle)).trim().toLowerCase();
  const label = platformLabel(platform);

  /* Scan rules/description for explicit custom header requirements */
  const headers = [...customHeaders];
  const headerMatches = `${rules}\n${description}`.match(/\b(X-(?:YesWeHack|HackerOne|Bugcrowd|Intigriti|Bug-?Bounty|Researcher|Scanner|Security)[A-Za-z0-9-]{0,30})\s*:\s*([^\r\n,;]{1,80})/gi) || [];
  for (const hm of headerMatches) {
    const clean = hm.trim();
    if (!headers.includes(clean)) headers.push(clean);
  }

  const textParts = [
    `${cleanTitle} (${label} Bug Bounty Program)`,
    sourceUrl ? `Source: ${sourceUrl}` : '',
    ...extraNotes.filter(Boolean),
    '',
    'In Scope:',
    ...(inScopeAssets.length
      ? inScopeAssets.map((a) => `- ${a.identifier} (${a.type}${a.bounty === false ? ', VDP/no-bounty' : ''}${a.instruction ? ` — ${a.instruction}` : ''})`)
      : ['- (none listed)']),
    '',
    'Out of Scope:',
    ...(outNotes.length ? outNotes.map((n) => `- ${n}`) : ['- (none listed)']),
    ...(nonQualifying.length ? ['', 'Non-Qualifying Vulnerabilities:', ...nonQualifying.map((n) => `- ${String(n)}`)] : []),
    ...(qualifying.length ? ['', 'Qualifying Vulnerabilities:', ...qualifying.map((n) => `- ${String(n)}`)] : []),
    ...(description ? ['', 'Description:', description] : []),
    ...(rules ? ['', 'Program Rules:', rules] : []),
  ];

  return {
    platform,
    programName: cleanTitle,
    slug: cleanSlug,
    sourceUrl,
    vpnRequired: Boolean(vpnRequired),
    maxRequestsPerSecond: clampInt(maxRequestsPerSecond, 0, 0, 500) || null,
    inScopeAssets,
    outOfScope: {
      hosts: unique(outHosts),
      paths: unique(outPaths),
      cidrs: unique(outCidrs),
      notes: unique(outNotes),
    },
    qualifying: qualifying.map((x) => String(x)).slice(0, 40),
    nonQualifying: nonQualifying.map((x) => String(x)).slice(0, 40),
    customHeaders: unique(headers).slice(0, 6),
    policyText: textParts.filter((line) => line !== undefined).join('\n').slice(0, 80_000),
  };
}

/**
 * Parse a program entry from `arkadiyt/bounty-targets-data` JSON feeds
 * (supports HackerOne, Bugcrowd, Intigriti, YesWeHack, Federacy schemas).
 */
function parseBountyTargetsProgramJson(platform, raw, sourceUrl = '') {
  if (!raw || typeof raw !== 'object') return null;
  const plat = String(platform || 'custom').toLowerCase();

  const programName = String(raw.name || raw.title || raw.handle || raw.id || '').trim() || `${platformLabel(plat)} Program`;
  const slug = String(raw.handle || raw.slug || raw.id || programPolicy.slugify(programName)).trim().toLowerCase();
  const resolvedSource = sourceUrl || String(raw.url || '').trim();

  const rawInScope = Array.isArray(raw.targets?.in_scope)
    ? raw.targets.in_scope
    : Array.isArray(raw.in_scope)
      ? raw.in_scope
      : [];
  const rawOutOfScope = Array.isArray(raw.targets?.out_of_scope)
    ? raw.targets.out_of_scope
    : Array.isArray(raw.out_of_scope)
      ? raw.out_of_scope
      : [];

  const inScopeAssets = [];
  const seenIn = new Set();
  for (const item of rawInScope) {
    if (!item) continue;
    const identifier = typeof item === 'string'
      ? item.trim()
      : String(item.asset_identifier || item.target || item.endpoint || item.uri || item.scope || item.name || '').trim();
    if (!identifier) continue;
    if (PLATFORM_HOSTS.has(normHost(identifier))) continue;
    const rawType = typeof item === 'object' ? (item.asset_type || item.type || item.scope_type || '') : '';
    const type = mapPlatformAssetType(rawType, identifier);
    const bounty = typeof item === 'object'
      ? (item.eligible_for_bounty !== undefined
        ? Boolean(item.eligible_for_bounty)
        : (item.bounty !== undefined ? Boolean(item.bounty) : raw.offers_bounties !== false))
      : true;
    const instruction = typeof item === 'object'
      ? stripHtml(item.instruction || item.description || item.impact || '').slice(0, 300)
      : '';
    const key = `${type}|${identifier.toLowerCase()}`;
    if (seenIn.has(key)) continue;
    seenIn.add(key);
    inScopeAssets.push({ identifier, type, rawType: String(rawType || ''), bounty, instruction });
  }

  const outHosts = [];
  const outPaths = [];
  const outCidrs = [];
  const outNotes = [];
  for (const item of rawOutOfScope) {
    const rawIdent = typeof item === 'string'
      ? item.trim()
      : String(item?.asset_identifier || item?.target || item?.endpoint || item?.uri || item?.scope || item?.name || '').trim();
    const rawInstr = typeof item === 'object' ? stripHtml(item?.instruction || item?.description || '').slice(0, 140) : '';
    const extracted = extractHostsAndPathsFromItem(rawIdent);
    outHosts.push(...extracted.hosts);
    outPaths.push(...extracted.paths);
    outCidrs.push(...extracted.cidrs);
    const note = rawIdent ? (rawInstr ? `${rawIdent} — ${rawInstr}` : rawIdent) : rawInstr;
    if (note) outNotes.push(note.slice(0, 240));
  }

  const extraNotes = [];
  if (raw.offers_bounties === false) extraNotes.push('Program Type: VDP (no monetary bounty listed)');
  if (raw.max_payout?.value || raw.max_bounty) {
    const minVal = raw.min_payout?.value ?? raw.min_bounty ?? '';
    const maxVal = raw.max_payout?.value ?? raw.max_bounty ?? '';
    const cur = raw.max_payout?.currency || 'USD';
    extraNotes.push(`Bounty Range: ${minVal ? `${minVal}–` : 'up to '}${maxVal} ${cur}`);
  }
  if (raw.managed_program) extraNotes.push('Managed Program: yes');

  const desc = stripHtml(raw.description || raw.tagline || '');
  const rules = stripHtml(raw.policy || raw.rules || raw.rules_of_engagement || '');

  return buildStructuredObject({
    platform: plat,
    programName,
    slug,
    sourceUrl: resolvedSource,
    inScopeAssets,
    outHosts,
    outPaths,
    outCidrs,
    outNotes,
    description: desc,
    rules,
    extraNotes,
  });
}

/**
 * Parse Intigriti's official public program JSON (`/api/core/public/programs/:company/:handle`).
 */
function parseIntigritiProgramJson(json, sourceUrl = '') {
  if (!json || typeof json !== 'object') return null;
  const programName = String(json.name || json.handle || 'Intigriti Program').trim();
  const slug = String(json.handle || programPolicy.slugify(programName)).trim().toLowerCase();

  const domains = Array.isArray(json.domains?.content)
    ? json.domains.content
    : Array.isArray(json.domains)
      ? json.domains
      : [];

  const inScopeAssets = [];
  const outHosts = [];
  const outPaths = [];
  const outCidrs = [];
  const outNotes = [];

  for (const d of domains) {
    if (!d || typeof d !== 'object') continue;
    const ident = String(d.endpoint || d.target || d.name || '').trim();
    if (!ident) continue;
    const tierName = String(d.bountyTier?.value || d.tier?.value || '').toLowerCase();
    const isOut = tierName.includes('out of scope') || d.bountyTier?.id === 5 || d.tier?.id === 5;
    const instr = stripHtml(d.description || '').slice(0, 260);
    if (isOut) {
      const extracted = extractHostsAndPathsFromItem(ident);
      outHosts.push(...extracted.hosts);
      outPaths.push(...extracted.paths);
      outCidrs.push(...extracted.cidrs);
      outNotes.push(instr ? `${ident} — ${instr}` : ident);
    } else {
      const rawType = String(d.type?.value || d.type || '');
      inScopeAssets.push({
        identifier: ident,
        type: mapPlatformAssetType(rawType, ident),
        rawType,
        bounty: !tierName.includes('no bounty'),
        instruction: instr,
      });
    }
  }

  const rawOutText = stripHtml(json.rulesOfEngagement?.content?.outOfScope || json.outOfScope || '');
  if (rawOutText) {
    for (const line of rawOutText.split(/\r?\n/)) {
      const clean = line.replace(/^[-*•]\s*/, '').trim();
      if (!clean) continue;
      const extracted = extractHostsAndPathsFromItem(clean);
      outHosts.push(...extracted.hosts);
      outPaths.push(...extracted.paths);
      outCidrs.push(...extracted.cidrs);
      if (extracted.hosts.length || extracted.paths.length || extracted.cidrs.length) {
        outNotes.push(clean.slice(0, 240));
      }
    }
  }

  const desc = stripHtml(json.rulesOfEngagement?.content?.description || json.description || '');
  const testingReqs = stripHtml(json.rulesOfEngagement?.content?.testingRequirements || '');
  const rules = [
    testingReqs,
    rawOutText ? `Out of Scope Notes:\n${rawOutText}` : '',
  ].filter(Boolean).join('\n\n');

  const customHeaders = [];
  const reqHeader = json.rulesOfEngagement?.content?.requestHeader;
  if (typeof reqHeader === 'string' && reqHeader.trim()) customHeaders.push(reqHeader.trim());

  return buildStructuredObject({
    platform: 'intigriti',
    programName,
    slug,
    sourceUrl,
    inScopeAssets,
    outHosts,
    outPaths,
    outCidrs,
    outNotes,
    customHeaders,
    description: desc,
    rules,
  });
}

/**
 * Simple RFC-4180 CSV parser (handles quoted fields, escaped quotes, and newlines inside quotes).
 */
function parseCsvRows(csvText) {
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;
  const s = String(csvText || '');
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (inQuotes) {
      if (ch === '"' && s[i + 1] === '"') {
        field += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      continue;
    } else if (ch === '\n') {
      row.push(field);
      if (row.some((cell) => cell.trim() !== '')) rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field.length || row.length) {
    row.push(field);
    if (row.some((cell) => cell.trim() !== '')) rows.push(row);
  }
  return rows;
}

/**
 * Parse HackerOne's official scope CSV (`https://hackerone.com/teams/:handle/assets/download_csv.csv`).
 */
function parseHackerOneCsv(csvText, handle, sourceUrl = '') {
  const rows = parseCsvRows(csvText);
  if (rows.length < 2) return null;
  const header = rows[0].map((h) => h.trim().toLowerCase());
  const idxIdent = header.indexOf('identifier');
  if (idxIdent < 0) return null;
  const idxType = header.indexOf('asset_type');
  const idxInstr = header.indexOf('instruction');
  const idxBounty = header.indexOf('eligible_for_bounty');
  const idxSub = header.indexOf('eligible_for_submission');

  const inScopeAssets = [];
  const outHosts = [];
  const outPaths = [];
  const outCidrs = [];
  const outNotes = [];

  for (let i = 1; i < rows.length; i += 1) {
    const cols = rows[i];
    const identifier = String(cols[idxIdent] || '').trim();
    if (!identifier) continue;
    const rawType = idxType >= 0 ? String(cols[idxType] || '').trim() : '';
    const instr = idxInstr >= 0 ? String(cols[idxInstr] || '').trim().slice(0, 300) : '';
    const subVal = idxSub >= 0 ? String(cols[idxSub] || '').trim().toLowerCase() : 'true';
    const bountyVal = idxBounty >= 0 ? String(cols[idxBounty] || '').trim().toLowerCase() : 'true';
    const isOut = subVal === 'false' || subVal === '0' || subVal === 'no';

    if (isOut) {
      const extracted = extractHostsAndPathsFromItem(identifier);
      outHosts.push(...extracted.hosts);
      outPaths.push(...extracted.paths);
      outCidrs.push(...extracted.cidrs);
      outNotes.push(instr ? `${identifier} — ${instr}` : identifier);
    } else if (!PLATFORM_HOSTS.has(normHost(identifier))) {
      inScopeAssets.push({
        identifier,
        type: mapPlatformAssetType(rawType, identifier),
        rawType,
        bounty: !(bountyVal === 'false' || bountyVal === '0' || bountyVal === 'no'),
        instruction: instr,
      });
    }
  }

  if (!inScopeAssets.length && !outNotes.length) return null;
  const title = String(handle || 'HackerOne Program')
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());

  return buildStructuredObject({
    platform: 'hackerone',
    programName: title,
    slug: String(handle || '').toLowerCase(),
    sourceUrl: sourceUrl || `https://hackerone.com/${handle}`,
    inScopeAssets,
    outHosts,
    outPaths,
    outCidrs,
    outNotes,
  });
}

/**
 * Extract structured program data from Next.js `__NEXT_DATA__` or JSON-LD embedded
 * in SPA pages (Immunefi, Cantina, Bugcrowd, HackenProof, etc.).
 */
function extractEmbeddedJsonPolicy(html, platformInfo) {
  const src = String(html || '');
  const platform = platformInfo?.platform || 'custom';
  const sourceUrl = platformInfo?.webUrl || '';
  const slug = platformInfo?.slug || '';

  const nextMatch = /<script[^>]+id=["']__NEXT_DATA__["'][^>]*>([\s\S]*?)<\/script>/i.exec(src);
  if (nextMatch) {
    try {
      const data = JSON.parse(nextMatch[1]);
      const pageProps = data?.props?.pageProps || {};
      const bounty = pageProps.bounty || pageProps.program || pageProps.engagement || pageProps.project || null;
      if (bounty && typeof bounty === 'object') {
        const title = String(bounty.project || bounty.name || bounty.title || slug || platformLabel(platform)).trim();
        const rawAssets = Array.isArray(bounty.assets)
          ? bounty.assets
          : Array.isArray(bounty.targets)
            ? bounty.targets
            : [];
        const inScopeAssets = [];
        for (const a of rawAssets) {
          if (!a || typeof a !== 'object') continue;
          const ident = String(a.url || a.target || a.identifier || a.address || a.name || '').trim();
          if (!ident || PLATFORM_HOSTS.has(normHost(ident))) continue;
          const rawType = String(a.type || a.asset_type || '');
          inScopeAssets.push({
            identifier: ident,
            type: mapPlatformAssetType(rawType, ident),
            rawType,
            bounty: true,
            instruction: stripHtml(a.description || a.information || '').slice(0, 260),
          });
        }
        const outHosts = [];
        const outPaths = [];
        const outCidrs = [];
        const outNotes = [];
        const rawOut = bounty.outOfScope || bounty.out_of_scope || bounty.outOfScopeAndRules || '';
        const outLines = Array.isArray(rawOut)
          ? rawOut.map((x) => (typeof x === 'string' ? x : String(x?.target || x?.url || x?.description || '')))
          : stripHtml(rawOut).split(/\r?\n/);
        for (const line of outLines) {
          const clean = String(line || '').replace(/^[-*•]\s*/, '').trim();
          if (!clean) continue;
          const extracted = extractHostsAndPathsFromItem(clean);
          outHosts.push(...extracted.hosts);
          outPaths.push(...extracted.paths);
          outCidrs.push(...extracted.cidrs);
          outNotes.push(clean.slice(0, 240));
        }

        const desc = stripHtml(bounty.description || bounty.overview || bounty.tagline || '');
        const rules = stripHtml([
          bounty.programOverview,
          bounty.rules,
          bounty.policy,
          bounty.impacts ? (Array.isArray(bounty.impacts) ? bounty.impacts.map((x) => x.title || x.description || '').join('\n') : bounty.impacts) : '',
        ].filter(Boolean).join('\n\n'));

        if (inScopeAssets.length || desc.length >= 60 || rules.length >= 60) {
          return buildStructuredObject({
            platform,
            programName: title,
            slug,
            sourceUrl,
            inScopeAssets,
            outHosts,
            outPaths,
            outCidrs,
            outNotes: outNotes.slice(0, 50),
            description: desc,
            rules,
          });
        }
      }
    } catch (_) { /* ignore malformed __NEXT_DATA__ */ }
  }
  return null;
}

/**
 * Parse RFC 9116 security.txt text into readable summary + optional Policy URL.
 */
function parseSecurityTxt(text, sourceUrl = '') {
  const lines = String(text || '').split(/\r?\n/);
  const policies = [];
  const contacts = [];
  const canonicals = [];
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^([a-zA-Z-]+)\s*:\s*(.+)$/.exec(line);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const val = m[2].trim();
    if (key === 'policy' && /^https:\/\//i.test(val)) policies.push(val);
    else if (key === 'contact') contacts.push(val);
    else if (key === 'canonical') canonicals.push(val);
  }
  return {
    policies: unique(policies),
    contacts: unique(contacts),
    canonicals: unique(canonicals),
    rawText: String(text || '').trim().slice(0, 12_000),
    sourceUrl,
  };
}

/**
 * Match a program inside an `arkadiyt/bounty-targets-data` platform array by slug,
 * handle, company+handle, or canonical URL.
 */
function matchProgramInFeed(platform, items, info) {
  if (!Array.isArray(items) || !info) return null;
  const wantSlug = String(info.slug || '').toLowerCase();
  const wantCompany = String(info.company || '').toLowerCase();
  const wantUrl = String(info.webUrl || '').toLowerCase().replace(/\/+$/, '');

  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const handle = String(item.handle || '').toLowerCase();
    const id = String(item.id || '').toLowerCase();
    const slug = String(item.slug || '').toLowerCase();
    const companyHandle = String(item.company_handle || '').toLowerCase();
    const itemUrl = String(item.url || '').toLowerCase().replace(/\/+$/, '');

    if (platform === 'intigriti') {
      if (wantCompany && companyHandle === wantCompany && handle === wantSlug) return item;
      if (itemUrl && wantUrl && itemUrl === wantUrl) return item;
      if (handle && handle === wantSlug && (!wantCompany || itemUrl.includes(`/${wantCompany}/`))) return item;
      continue;
    }

    if (platform === 'bugcrowd') {
      if (itemUrl && wantUrl && (itemUrl === wantUrl || itemUrl.endsWith(`/${wantSlug}`))) return item;
      if (slug && slug === wantSlug) return item;
      if (handle && handle === wantSlug) return item;
      const urlLast = itemUrl.split('/').filter(Boolean).pop() || '';
      if (urlLast && urlLast === wantSlug) return item;
      continue;
    }

    if (handle === wantSlug || slug === wantSlug || id === wantSlug) return item;
    if (itemUrl && wantUrl && itemUrl === wantUrl) return item;
    if (itemUrl && wantSlug && itemUrl.endsWith(`/${wantSlug}`)) return item;
  }

  /* Secondary fuzzy match on slugified name (handles Bugcrowd legacy slugs) */
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const nameSlug = programPolicy.slugify(String(item.name || item.title || ''));
    if (nameSlug && nameSlug === wantSlug) return item;
  }
  return null;
}

/**
 * Look up a public program in the `arkadiyt/bounty-targets-data` hourly JSON feed.
 * Uses a 10-minute in-memory cache + optional disk cache under
 * `config/.cache/bounty-radar/raw/<platform>_data.json` so repeated URL drops are instant.
 */
async function lookupBountyTargetsFeed(info, { safeHttpsGet, assertPublicHost, fetchImpl, timeoutMs = 15_000, useCache = true } = {}) {
  const plat = info?.feedPlatform;
  const feedUrl = plat ? BOUNTY_TARGETS_FEEDS[plat] : '';
  if (!feedUrl || typeof safeHttpsGet !== 'function') return null;

  let list = null;
  const now = Date.now();
  const isDefaultFetch = !fetchImpl || fetchImpl === global.fetch;

  /* Only read in-memory / disk cache when using real global fetch (so unit test mocks stay isolated) */
  if (useCache && isDefaultFetch) {
    const mem = feedMemoryCache.get(plat);
    if (mem && (now - mem.fetchedAt) < FEED_MEMORY_TTL_MS && Array.isArray(mem.items)) {
      list = mem.items;
    } else {
      const diskPath = path.join(ROOT, 'config', '.cache', 'bounty-radar', 'raw', `${plat}_data.json`);
      try {
        const st = fs.statSync(diskPath);
        if ((now - st.mtimeMs) < 60 * 60 * 1000) {
          const parsed = JSON.parse(fs.readFileSync(diskPath, 'utf8'));
          if (Array.isArray(parsed)) {
            list = parsed;
            feedMemoryCache.set(plat, { fetchedAt: now, items: parsed });
          }
        }
      } catch (_) { /* cache miss */ }
    }
  }

  if (!list) {
    const res = await safeHttpsGet(feedUrl, {
      assertPublicHost,
      fetchImpl,
      accept: 'application/json',
      timeoutMs: Math.max(timeoutMs, 15_000),
      maxBytes: FEED_MAX_BYTES,
    });
    if (!res || !res.ok || !res.bodyText) {
      return { ok: false, error: res?.error || `HTTP_${res?.status || 0}`, detail: res?.detail || 'Feed unavailable' };
    }
    try {
      const parsed = JSON.parse(res.bodyText);
      if (!Array.isArray(parsed)) return null;
      list = parsed;
      if (useCache && isDefaultFetch) {
        feedMemoryCache.set(plat, { fetchedAt: now, items: list });
        try {
          const diskDir = path.join(ROOT, 'config', '.cache', 'bounty-radar', 'raw');
          fs.mkdirSync(diskDir, { recursive: true });
          fs.writeFileSync(path.join(diskDir, `${plat}_data.json`), res.bodyText, 'utf8');
        } catch (_) { /* best-effort disk cache */ }
      }
    } catch (_) {
      return null;
    }
  }

  const matched = matchProgramInFeed(plat, list, info);
  if (!matched) return { ok: false, notFound: true, feedUrl };

  const structured = parseBountyTargetsProgramJson(plat, matched, info.webUrl || matched.url || '');
  if (!structured) return null;
  return { ok: true, feedUrl, structured, raw: matched };
}

/**
 * Extract the best program URL from free-form chat text, prioritizing known
 * bug bounty platform URLs over incidental URLs.
 */
function extractPlatformUrlFromText(text) {
  const s = String(text || '');
  const matches = s.match(/https:\/\/[a-z0-9.-]+\.[a-z]{2,}(?:\/[^\s"'<>)]*)?/gi) || [];
  let fallback = '';
  for (const raw of matches) {
    const clean = raw.replace(/[.,;!?]+$/, '');
    const info = parsePlatformProgramUrl(clean);
    if (info && info.isPlatform) return clean;
    if (!fallback) fallback = clean;
  }
  return fallback;
}

module.exports = {
  BOUNTY_TARGETS_FEEDS,
  PLATFORM_LABELS,
  platformLabel,
  parsePlatformProgramUrl,
  mapPlatformAssetType,
  parseBountyTargetsProgramJson,
  parseIntigritiProgramJson,
  parseHackerOneCsv,
  extractEmbeddedJsonPolicy,
  parseSecurityTxt,
  matchProgramInFeed,
  lookupBountyTargetsFeed,
  extractPlatformUrlFromText,
};
