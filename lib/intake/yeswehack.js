'use strict';

/**
 * NEXUS-BOUNTY :: Program Intake — YesWeHack URL & Structured JSON Parser
 * Extracted from lib/program-intake-llm.js (Phase 3A).
 */

const net = require('node:net');
const {
  PLATFORM_HOSTS,
  unique,
  clampInt,
  normHost,
  isValidHostOrWildcard,
  isValidCidr,
} = require('./scope-filter');

function stripHtml(html) {
  return String(html || '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<(?:br|\/p|\/div|\/li|\/h[1-6]|\/tr)\b[^>]*>/gi, '\n')
    .replace(/<li\b[^>]*>/gi, '\n- ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .replace(/[ \t]{2,}/g, ' ')
    .trim();
}

function parseYesWeHackUrl(rawUrl) {
  const value = String(rawUrl || '').trim();
  if (!value) return null;
  let parsed;
  try { parsed = new URL(value); } catch (_) { return null; }
  const host = parsed.hostname.toLowerCase();
  if (host === 'yeswehack.com' || host === 'www.yeswehack.com' || host === 'api.yeswehack.com') {
    const m = /^\/(?:api\/)?programs\/([a-z0-9][a-z0-9._-]{1,100})(?:\/.*)?$/i.exec(parsed.pathname);
    if (m) {
      return {
        platform: 'yeswehack',
        slug: m[1].toLowerCase(),
        apiUrl: `https://api.yeswehack.com/programs/${encodeURIComponent(m[1].toLowerCase())}`,
        webUrl: `https://yeswehack.com/programs/${encodeURIComponent(m[1].toLowerCase())}`,
      };
    }
  }
  return null;
}

const KNOWN_PLATFORM_URL_RE = /https:\/\/(?:(?:www|api|app|audits|platform|bugbounty)\.)?(?:yeswehack\.com|hackerone\.com|bugcrowd\.com|intigriti\.com|immunefi\.com|federacy\.com|hackenproof\.com|yogosha\.com|openbugbounty\.org|cantina\.xyz|huntr\.(?:com|dev)|bugrap\.io|bugbase\.ai|code4rena\.com|sherlock\.xyz|patchstack\.com|synack\.com|cobalt\.io|inspectiv\.com|standoff365\.com)\/[^\s"'<>)]+/i;

function extractUrlFromText(text) {
  const s = String(text || '');
  const plat = s.match(KNOWN_PLATFORM_URL_RE);
  if (plat) return plat[0].replace(/[.,;!?]+$/, '');
  const anyHttps = s.match(/https:\/\/[a-z0-9.-]+\.[a-z]{2,}(?:\/[^\s"'<>)]*)?/i);
  if (anyHttps) return anyHttps[0].replace(/[.,;!?]+$/, '');
  return '';
}

const KNOWN_SCOPE_TYPES = new Set([
  'URL', 'WILDCARD', 'DOMAIN', 'IP_ADDRESS', 'CIDR',
  'APPLE_STORE_APP_ID', 'GOOGLE_PLAY_APP_ID', 'SOURCE_CODE',
  'HARDWARE', 'EXECUTABLE', 'AI_MODEL', 'OTHER',
]);

function isConcreteHostname(raw) {
  const h = normHost(raw);
  if (!h || h.includes('*') || h.length > 253) return false;
  if (net.isIP(h)) return true;
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(h);
}

function apexOfHost(raw) {
  const h = normHost(raw);
  if (!h || h.includes('*') || net.isIP(h)) return h;
  const parts = h.split('.').filter(Boolean);
  if (parts.length <= 2) return h;
  const last2 = parts.slice(-2).join('.');
  if (/^(?:co|com|org|net|gov|edu|ac)\.[a-z]{2}$/i.test(last2) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return last2;
}

function extractWildcardApex(raw) {
  const hostPart = String(raw || '').trim().toLowerCase().replace(/^https?:\/\//, '').split(/[/?#]/)[0];
  const labels = hostPart.split('.').filter(Boolean);
  const tail = [];
  for (let i = labels.length - 1; i >= 0; i -= 1) {
    if (labels[i].includes('*')) break;
    tail.unshift(labels[i]);
  }
  return tail.length >= 2 ? tail.join('.') : '';
}

/**
 * Extract the root domain ONLY for a true leading wildcard (e.g. `*.example.com`
 * -> `example.com`). Mid-label globs like `swiss-backup*.infomaniak.com` do NOT
 * authorize the bare apex `infomaniak.com`, so they return ''.
 */
function extractLeadingWildcardRoot(raw) {
  const hostPart = String(raw || '').trim().toLowerCase().replace(/^https?:\/\//, '').split(/[/?#]/)[0];
  if (!hostPart.startsWith('*.')) return '';
  const root = hostPart.slice(2).replace(/\.+$/, '');
  return isConcreteHostname(root) ? root : '';
}

function hostWithinScopeHost(host, scopeHost) {
  const h = normHost(host);
  const s = normHost(scopeHost);
  if (!h || !s) return false;
  return h === s || h.endsWith(`.${s}`);
}

function toConcreteSeedUrl(rawIdentifier, requiredScopeHost = '') {
  const raw = String(rawIdentifier || '').trim();
  if (!raw) return '';
  const hasScheme = /^https?:\/\//i.test(raw);
  const hostPart = (hasScheme ? raw.replace(/^https?:\/\//i, '') : raw).split(/[/?#]/)[0];
  /* NEVER turn wildcard or mid-label glob hosts (e.g. swiss-backup*.infomaniak.com) into seed URLs */
  if (!hostPart || hostPart.includes('*') || !isConcreteHostname(hostPart)) return '';

  let parsed;
  try {
    parsed = new URL(hasScheme ? raw : `https://${raw}`);
  } catch (_) {
    return '';
  }
  if (!/^https?:$/i.test(parsed.protocol)) return '';
  const cleanHost = normHost(parsed.hostname);
  if (!isConcreteHostname(cleanHost) || PLATFORM_HOSTS.has(cleanHost)) return '';
  if (requiredScopeHost) {
    /* Match server.js validateDiscoveredHost(seedHost, record.apex_domain) verbatim:
       every seed must equal the active scan target host or be a child subdomain of it.
       Sibling subdomains (e.g. ksuite.infomaniak.com when target is login.infomaniak.com)
       would be rejected with SEED_OUT_OF_SCOPE. */
    const scopeHost = normHost(requiredScopeHost);
    if (scopeHost && !hostWithinScopeHost(cleanHost, scopeHost)) return '';
  }
  let cleanPath = (parsed.pathname || '').replace(/\/+$/, '');
  if (cleanPath.includes('*')) {
    cleanPath = cleanPath.slice(0, cleanPath.indexOf('*')).replace(/\/+$/, '');
  }
  return `${parsed.protocol}//${cleanHost}${parsed.port ? `:${parsed.port}` : ''}${cleanPath}`;
}

/**
 * Align the primary scan target and seedUrls so every seed passes server.js's
 * validateDiscoveredHost(seedHost, targetHost) AND target itself is authorized
 * by scope-targets.json:
 * - If a true leading wildcard (e.g. `*.acme.com`) covers the chosen subdomain
 *   target AND sibling hosts exist under that wildcard, promote target to the
 *   wildcard root (`acme.com`) so all sibling seeds can be scanned together.
 * - Otherwise (e.g. discrete subdomains like `login.infomaniak.com` +
 *   `ksuite.infomaniak.com` with no `*.infomaniak.com`, or exact-host-only
 *   programs like `m.dana.id`), keep the concrete host target and retain ONLY
 *   seeds whose host equals or sits beneath that exact target host.
 */
function alignTargetAndSeeds(rawTarget, assets = [], candidateSeeds = [], { forceExactHostOnly = false, hostIsExcluded = () => false } = {}) {
  const list = Array.isArray(assets) ? assets : [];
  let target = String(rawTarget || '').trim();
  let targetHost = normHost(target);
  let promotedWildcard = false;

  if (!forceExactHostOnly && targetHost) {
    const leadingRoots = unique(
      list
        .filter((a) => a && a.type === 'WILDCARD')
        .map((a) => extractLeadingWildcardRoot(a.identifier))
        .filter((r) => r && !hostIsExcluded(r)),
    );
    const coveringRoot = leadingRoots
      .filter((root) => root !== targetHost && hostWithinScopeHost(targetHost, root))
      .sort((a, b) => a.length - b.length)[0];

    if (coveringRoot) {
      const siblingExists = [
        ...candidateSeeds,
        ...list.filter((a) => a && (a.type === 'DOMAIN' || a.type === 'URL')).map((a) => a.identifier),
      ].some((item) => {
        const s = toConcreteSeedUrl(item, coveringRoot);
        if (!s || hostIsExcluded(s)) return false;
        const h = normHost(s);
        return h && !hostWithinScopeHost(h, targetHost);
      });
      if (siblingExists) {
        target = coveringRoot;
        targetHost = coveringRoot;
        promotedWildcard = true;
      }
    }
  }

  const seedPool = unique([
    ...(Array.isArray(candidateSeeds) ? candidateSeeds : []),
    ...list.filter((a) => a && (a.type === 'URL' || a.type === 'DOMAIN')).map((a) => a.identifier),
  ]);

  const seedUrls = unique(
    seedPool
      .map((u) => toConcreteSeedUrl(u, targetHost))
      .filter((u) => u && !hostIsExcluded(u)),
  ).slice(0, 25);

  return { target, targetHost, seedUrls, promotedWildcard };
}

function mapYesWeHackScopeType(rawType, identifier) {
  const id = String(identifier || '').trim();
  const hasScheme = /^https?:\/\//i.test(id);
  const isCidr = isValidCidr(id);
  const hostPart = (hasScheme ? id.replace(/^https?:\/\//i, '') : id).split(/[/?#]/)[0];
  const hasHostWildcard = hostPart.includes('*');
  const hasSchemelessPath = !hasScheme && !isCidr && /^[a-z0-9*.-]+\.[a-z]{2,24}\/.+/i.test(id);

  if (hasHostWildcard) return 'WILDCARD';
  if (hasScheme || hasSchemelessPath) return 'URL';

  const rawUpper = String(rawType || '').trim().toUpperCase().replace(/[\s-]+/g, '_');
  if (KNOWN_SCOPE_TYPES.has(rawUpper)) return rawUpper;
  const t = String(rawType || '').toLowerCase().trim();
  if (isCidr) return 'CIDR';
  if (net.isIP(id)) return 'IP_ADDRESS';
  if (t.includes('mobile') && t.includes('ios')) return 'APPLE_STORE_APP_ID';
  if (t.includes('mobile') && t.includes('android')) return 'GOOGLE_PLAY_APP_ID';
  if (t.includes('open-source') || t.includes('source')) return 'SOURCE_CODE';
  if (t.includes('hardware') || t.includes('iot')) return 'HARDWARE';
  if (t.includes('executable') || t.includes('application-desktop')) return 'EXECUTABLE';
  if (t.includes('ip') || t.includes('cidr')) return isCidr ? 'CIDR' : 'IP_ADDRESS';
  if (t.includes('web') || t.includes('api') || t.includes('domain') || t.includes('url')) {
    return hasHostWildcard ? 'WILDCARD' : 'DOMAIN';
  }
  return isValidHostOrWildcard(id) ? (hasHostWildcard ? 'WILDCARD' : 'DOMAIN') : 'OTHER';
}

function extractHostsAndPathsFromItem(rawItem) {
  const text = typeof rawItem === 'string'
    ? rawItem.trim()
    : String(rawItem?.scope || rawItem?.target || rawItem?.identifier || rawItem?.name || '').trim();
  const hosts = [];
  const paths = [];
  const cidrs = [];
  if (!text) return { hosts, paths, cidrs, raw: '' };

  if (isValidCidr(text)) {
    cidrs.push(text);
    return { hosts, paths, cidrs, raw: text };
  }
  if (/^https?:\/\//i.test(text)) {
    try {
      const u = new URL(text);
      const h = u.hostname.toLowerCase();
      if (isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h)) {
        if (u.pathname && u.pathname !== '/') {
          paths.push(`${h}${u.pathname.replace(/\/+$/, '')}`);
        } else {
          hosts.push(h);
        }
      }
      return { hosts, paths, cidrs, raw: text };
    } catch (_) { /* fall through */ }
  }
  if (isValidHostOrWildcard(text) && !PLATFORM_HOSTS.has(text.toLowerCase().replace(/^\*\./, ''))) {
    hosts.push(text.toLowerCase());
    return { hosts, paths, cidrs, raw: text };
  }

  /* Extract embedded domains/wildcards/URLs inside descriptive out-of-scope lines */
  const urlMatches = text.match(/https?:\/\/[^\s,;)"]+/gi) || [];
  for (const m of urlMatches) {
    try {
      const u = new URL(m.replace(/[.,;]+$/, ''));
      const h = u.hostname.toLowerCase();
      if (isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h)) {
        if (u.pathname && u.pathname !== '/') paths.push(`${h}${u.pathname.replace(/\/+$/, '')}`);
        else hosts.push(h);
      }
    } catch (_) { /* skip */ }
  }
  const wildcardRe = /(?:^|[\s,;("'`-])(\*\.[a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi;
  for (const m of text.matchAll(wildcardRe)) {
    const h = m[1].toLowerCase();
    if (isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h.replace(/^\*\./, ''))) {
      hosts.push(h);
    }
  }
  const hostRe = /\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b/gi;
  for (const m of text.matchAll(hostRe)) {
    const h = m[1].toLowerCase();
    /* Avoid duplicating the bare suffix of an already-captured *.wildcard */
    if (hosts.includes(`*.${h}`)) continue;
    if (isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h)) {
      hosts.push(h);
    }
  }
  const pathRe = /(?:^|\s)(\/[a-z0-9._~/-]{2,80})(?=\s|,|;|$)/gi;
  for (const m of text.matchAll(pathRe)) {
    if (!m[1].startsWith('//')) paths.push(m[1].replace(/\/+$/, ''));
  }

  return { hosts: unique(hosts), paths: unique(paths), cidrs: unique(cidrs), raw: text };
}

/**
 * Parse a YesWeHack program JSON payload (from api.yeswehack.com/programs/:slug
 * or bounty-targets-data mirror shape) into structured scope + readable policy text.
 */
function parseYesWeHackProgramJson(json, sourceUrl = '') {
  if (!json || typeof json !== 'object') return null;
  const title = String(json.title || json.name || json.business_unit?.name || json.slug || 'YesWeHack Program').trim().slice(0, 100);
  const slug = String(json.slug || programPolicy.slugify(title)).trim().toLowerCase();

  const rawInScope = Array.isArray(json.scopes)
    ? json.scopes
    : Array.isArray(json.targets?.in_scope)
      ? json.targets.in_scope
      : Array.isArray(json.in_scope)
        ? json.in_scope
        : [];

  const rawOutOfScope = Array.isArray(json.out_of_scope)
    ? json.out_of_scope
    : Array.isArray(json.targets?.out_of_scope)
      ? json.targets.out_of_scope
      : [];

  const inScopeAssets = [];
  for (const item of rawInScope) {
    const identifier = typeof item === 'string'
      ? item.trim()
      : String(item?.scope || item?.target || item?.identifier || '').trim();
    if (!identifier) continue;
    const rawType = typeof item === 'object' ? (item.scope_type || item.type || '') : '';
    const type = mapYesWeHackScopeType(rawType, identifier);
    const bounty = typeof item === 'object'
      ? (item.bounty !== undefined ? Boolean(item.bounty) : json.bounty !== false)
      : true;
    const instruction = typeof item === 'object'
      ? String(item.description || item.instruction || item.asset_value || '').trim().slice(0, 300)
      : '';
    inScopeAssets.push({ identifier, type, rawType: String(rawType || ''), bounty, instruction });
  }

  const outHosts = [];
  const outPaths = [];
  const outCidrs = [];
  const outNotes = [];
  for (const item of rawOutOfScope) {
    const extracted = extractHostsAndPathsFromItem(item);
    outHosts.push(...extracted.hosts);
    outPaths.push(...extracted.paths);
    outCidrs.push(...extracted.cidrs);
    if (extracted.raw) outNotes.push(extracted.raw.slice(0, 240));
  }

  const qualifying = Array.isArray(json.qualifying_vulnerability) ? json.qualifying_vulnerability : [];
  const nonQualifying = Array.isArray(json.non_qualifying_vulnerability) ? json.non_qualifying_vulnerability : [];
  const rulesText = stripHtml(json.rules_html || json.rules || json.policy || '');
  const descText = stripHtml(json.description_html || json.description || '');

  const customHeaders = [];
  if (typeof json.custom_header === 'string' && json.custom_header.trim()) {
    customHeaders.push(json.custom_header.trim());
  }
  if (Array.isArray(json.custom_headers)) {
    for (const h of json.custom_headers) {
      if (typeof h === 'string' && h.trim()) customHeaders.push(h.trim());
    }
  }
  if (typeof json.user_agent === 'string' && json.user_agent.trim()) {
    customHeaders.push(`User-Agent: ${json.user_agent.trim()}`);
  }
  /* Also scan rules text for explicit YesWeHack custom header requirements like X-YesWeHack / X-Bug-Bounty */
  const headerMatches = `${rulesText}\n${descText}`.match(/\b(X-[A-Za-z0-9-]{2,40})\s*:\s*([^\r\n,;]{1,80})/gi) || [];
  for (const hm of headerMatches) {
    const clean = hm.trim();
    if (!customHeaders.includes(clean)) customHeaders.push(clean);
  }

  const textParts = [
    `${title} (YesWeHack Bug Bounty Program)`,
    sourceUrl ? `Source: ${sourceUrl}` : '',
    '',
    'In Scope:',
    ...(inScopeAssets.length
      ? inScopeAssets.map((a) => `- ${a.identifier} (${a.type}${a.instruction ? ` — ${a.instruction}` : ''})`)
      : ['- (none listed)']),
    '',
    'Out of Scope:',
    ...(outNotes.length ? outNotes.map((n) => `- ${n}`) : ['- (none listed)']),
    ...(nonQualifying.length ? ['', 'Non-Qualifying Vulnerabilities:', ...nonQualifying.map((n) => `- ${String(n)}`)] : []),
    ...(qualifying.length ? ['', 'Qualifying Vulnerabilities:', ...qualifying.map((n) => `- ${String(n)}`)] : []),
    ...(descText ? ['', 'Description:', descText] : []),
    ...(rulesText ? ['', 'Program Rules:', rulesText] : []),
  ];

  return {
    platform: 'yeswehack',
    programName: title,
    slug,
    sourceUrl: sourceUrl || `https://yeswehack.com/programs/${slug}`,
    vpnRequired: Boolean(json.vpn_active || json.vpn),
    maxRequestsPerSecond: clampInt(json.max_requests_per_second || json.rate_limit, 0, 0, 500) || null,
    inScopeAssets,
    outOfScope: {
      hosts: unique(outHosts),
      paths: unique(outPaths),
      cidrs: unique(outCidrs),
      notes: unique(outNotes),
    },
    qualifying: qualifying.map((x) => String(x)).slice(0, 40),
    nonQualifying: nonQualifying.map((x) => String(x)).slice(0, 40),
    customHeaders: unique(customHeaders).slice(0, 6),
    policyText: textParts.filter((line) => line !== undefined).join('\n').slice(0, 80_000),
  };
}

module.exports = {
  KNOWN_SCOPE_TYPES,
  stripHtml,
  parseYesWeHackUrl,
  extractUrlFromText,
  isConcreteHostname,
  apexOfHost,
  extractWildcardApex,
  extractLeadingWildcardRoot,
  hostWithinScopeHost,
  toConcreteSeedUrl,
  alignTargetAndSeeds,
  mapYesWeHackScopeType,
  extractHostsAndPathsFromItem,
  parseYesWeHackProgramJson,
};
