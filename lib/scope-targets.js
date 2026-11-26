'use strict';

/**
 * NEXUS-BOUNTY :: imported scope (HackerOne opportunities CSV)
 * ---------------------------------------------------------------------------
 * A program's scope CSV is the contract. This module turns it into a list of
 * matchable assets and answers one question for every host or URL the pipeline
 * wants to touch: *is this row in the program's list?*
 *
 * Format (HackerOne "scopes" export, one row per asset):
 *
 *   identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,
 *   availability_requirement,confidentiality_requirement,integrity_requirement,
 *   max_severity,system_tags,created_at,updated_at
 *
 * Only `identifier` is required. `asset_type` is inferred when absent, so a
 * hand-written two-column CSV (`identifier,asset_type`) also parses.
 *
 * Matching rules, chosen to fail closed:
 *
 *   URL         exact host, and the target path must sit under the listed path
 *   WILDCARD    `*.example.com` = the apex and every subdomain
 *   DOMAIN      that host only (a program that also wants subdomains lists a
 *               WILDCARD row; assuming they do is how a scan leaves scope)
 *   IP_ADDRESS  that literal address
 *   CIDR        a literal address inside the range
 *
 * Non-scannable asset types (store listings, source code, hardware, …) are
 * imported and shown, never matched: they cannot be tested over HTTP, and
 * pretending otherwise would make the count lie.
 */

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');

const ROOT = path.join(__dirname, '..');
/* Overridable so tests never touch the operator's live scope file. */
const FILE = process.env.NEXUS_SCOPE_TARGETS
  ? path.resolve(process.env.NEXUS_SCOPE_TARGETS)
  : path.join(ROOT, 'config', 'scope-targets.json');

const SCANNABLE = new Set(['URL', 'WILDCARD', 'DOMAIN', 'IP_ADDRESS', 'CIDR']);

const TYPE_ALIASES = {
  URL: 'URL',
  URI: 'URL',
  WILDCARD: 'WILDCARD',
  DOMAIN: 'DOMAIN',
  HOST: 'DOMAIN',
  IP_ADDRESS: 'IP_ADDRESS',
  IP: 'IP_ADDRESS',
  CIDR: 'CIDR',
  NETWORK: 'CIDR',
  APPLE_STORE_APP_ID: 'APPLE_STORE_APP_ID',
  GOOGLE_PLAY_APP_ID: 'GOOGLE_PLAY_APP_ID',
  SOURCE_CODE: 'SOURCE_CODE',
  HARDWARE: 'HARDWARE',
  EXECUTABLE: 'EXECUTABLE',
  AI_MODEL: 'AI_MODEL',
  OTHER: 'OTHER',
};

/* --------------------------------------------------------------- csv parse */

/** RFC-4180 enough: quoted fields, "" escapes, CRLF or LF, trailing empty cell. */
function parseCsv(text) {
  const src = String(text || '').replace(/^\uFEFF/, '');
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;

  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    if (quoted) {
      if (ch === '"') {
        if (src[i + 1] === '"') { field += '"'; i += 1; } else { quoted = false; }
      } else {
        field += ch;
      }
      continue;
    }
    if (ch === '"') { quoted = true; continue; }
    if (ch === ',') { row.push(field); field = ''; continue; }
    if (ch === '\r') continue;
    if (ch === '\n') { row.push(field); rows.push(row); row = []; field = ''; continue; }
    field += ch;
  }
  if (field.length || row.length) { row.push(field); rows.push(row); }
  return rows.filter((cells) => cells.some((cell) => String(cell).trim() !== ''));
}

/* -------------------------------------------------------------- classify */

function normHost(value) {
  return String(value || '').trim().toLowerCase().replace(/\.$/, '');
}

function escapeRegex(s) {
  return String(s || '').replace(/[.+?^${}()|[\]\\]/g, '\\$&');
}

function globToRegex(pattern, { hostMode = false } = {}) {
  const escaped = escapeRegex(String(pattern || '').trim().toLowerCase())
    .replace(/\*/g, hostMode ? '[a-z0-9.-]*' : '.*');
  return new RegExp(`^${escaped}$`, 'i');
}

function classify(identifier, assetType) {
  const raw = String(identifier || '').trim();
  const declared = String(assetType || '').trim().toUpperCase().replace(/[\s-]+/g, '_');
  let type = TYPE_ALIASES[declared] || null;

  const looksUrl = /^https?:\/\//i.test(raw);
  const isCidrLike = /^[^\s/]+\/\d{1,3}$/.test(raw) && net.isIP(raw.split('/')[0]);
  const looksSchemelessUrl = !looksUrl && !isCidrLike && /^[a-z0-9*.-]+\.[a-z]{2,24}\/.+/i.test(raw);
  const hostPart = looksUrl
    ? raw.replace(/^https?:\/\//i, '').split(/[/?#]/)[0]
    : (looksSchemelessUrl ? raw.split(/[/?#]/)[0] : raw);
  const hasHostWildcard = hostPart.includes('*');

  const inferred = hasHostWildcard
    ? 'WILDCARD'
    : (looksUrl || looksSchemelessUrl)
      ? 'URL'
      : net.isIP(raw)
        ? 'IP_ADDRESS'
        : isCidrLike
          ? 'CIDR'
          : raw
            ? 'DOMAIN'
            : null;

  /* Override misdeclared DOMAIN when identifier actually carries a host wildcard or path */
  if (type === 'DOMAIN' && hasHostWildcard) type = 'WILDCARD';
  if (type === 'DOMAIN' && (looksUrl || looksSchemelessUrl)) type = 'URL';
  if (type === 'URL' && hasHostWildcard) type = 'WILDCARD';

  const finalType = type || inferred;
  if (!finalType) return { ok: false, reason: 'empty identifier' };

  const entry = {
    raw,
    type: finalType,
    scannable: SCANNABLE.has(finalType),
    scheme: null,
    host: '',
    path: '',
    wildcard: finalType === 'WILDCARD',
  };

  if (finalType === 'URL') {
    let url;
    try { url = new URL(looksUrl ? raw : `https://${raw}`); } catch (_) { return { ok: false, reason: 'not a URL' }; }
    if (!['http:', 'https:'].includes(url.protocol)) return { ok: false, reason: `scheme ${url.protocol} is not http(s)` };
    entry.scheme = url.protocol.replace(':', '');
    entry.host = normHost(url.hostname);
    const rawPath = (url.pathname || '/').replace(/\/+$/, '');
    if (rawPath.includes('*')) {
      entry.pathGlob = rawPath;
      const beforeStar = rawPath.slice(0, rawPath.indexOf('*')).replace(/\/+$/, '');
      entry.path = beforeStar || '';
    } else {
      entry.path = rawPath === '' ? '' : rawPath;
    }
  } else if (finalType === 'WILDCARD') {
    const cleanHost = normHost(hostPart);
    if (cleanHost.startsWith('*.') && !cleanHost.slice(2).includes('*')) {
      const host = cleanHost.slice(2);
      if (!host) return { ok: false, reason: 'wildcard has no suffix' };
      entry.host = host;
    } else if (cleanHost.includes('*')) {
      /* Mid-label glob wildcard e.g. swiss-backup*.infomaniak.com or storage*.infomaniak.com */
      const labels = cleanHost.split('.').filter(Boolean);
      const nonWildcardTail = [];
      for (let i = labels.length - 1; i >= 0; i -= 1) {
        if (labels[i].includes('*')) break;
        nonWildcardTail.unshift(labels[i]);
      }
      if (nonWildcardTail.length < 2) return { ok: false, reason: 'wildcard has no valid domain suffix' };
      entry.glob = cleanHost;
      entry.host = nonWildcardTail.join('.');
    } else {
      if (!cleanHost) return { ok: false, reason: 'wildcard has no suffix' };
      entry.host = cleanHost;
    }
  } else if (finalType === 'CIDR') {
    const [base, bits] = raw.split('/');
    if (!net.isIP(base) || !/^\d{1,3}$/.test(bits || '')) return { ok: false, reason: 'not a CIDR' };
    entry.host = `${base}/${bits}`;
  } else {
    entry.host = normHost(raw);
  }

  if (!entry.host) return { ok: false, reason: 'no host in identifier' };
  return { ok: true, entry };
}

/* --------------------------------------------------------------- matching */

function ipv4ToInt(ip) {
  return ip.split('.').reduce((acc, octet) => ((acc << 8) + Number(octet)) >>> 0, 0);
}

function cidrContains(ip, cidr) {
  const [base, bitsRaw] = String(cidr).split('/');
  const bits = Number(bitsRaw);
  if (!Number.isInteger(bits) || !net.isIPv4(ip) || !net.isIPv4(base)) return false;
  if (bits < 0 || bits > 32) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return ((ipv4ToInt(ip) & mask) >>> 0) === ((ipv4ToInt(base) & mask) >>> 0);
}

/** Host-only match. Paths are checked by urlMatches(). */
function hostMatches(entry, host) {
  const h = normHost(host);
  if (!h || !entry || !entry.scannable) return false;
  switch (entry.type) {
    case 'URL':
    case 'DOMAIN':
      return h === entry.host;
    case 'WILDCARD':
      if (entry.glob) return globToRegex(entry.glob, { hostMode: true }).test(h);
      return h === entry.host || h.endsWith(`.${entry.host}`);
    case 'IP_ADDRESS':
      return h === entry.host;
    case 'CIDR':
      return net.isIPv4(h) ? cidrContains(h, entry.host) : false;
    default:
      return false;
  }
}

function pathUnder(target, prefix, pathGlob = '') {
  const p = String(target || '/').replace(/\/+$/, '') || '/';
  /* A bare host ("https://1win.com", path "/") is the operator naming the
     asset, not asking to scan only the site root. Treating "/" as a path that
     must be under "/betting" rejected the host entirely and made every scoped
     URL entry unusable from the scan form, which submits a bare host. The
     narrowest matching entry still wins, so a scan of "/betting" is still
     reported against that asset. */
  if (p === '/' || p === '') return true;
  if (pathGlob) {
    if (globToRegex(pathGlob).test(p)) return true;
  }
  if (!prefix) return !pathGlob;
  return p === prefix || p.startsWith(prefix.endsWith('/') ? prefix : `${prefix}/`);
}

/** Full match: host, plus the path prefix when the asset is a URL. */
function urlMatches(entry, url) {
  const parsed = typeof url === 'string' ? new URL(url) : url;
  if (!hostMatches(entry, parsed.hostname)) return false;
  if (entry.type === 'URL') return pathUnder(parsed.pathname, entry.path, entry.pathGlob || '');
  return true;
}

/**
 * Best match wins so the finding/report can cite the narrowest asset:
 * a URL row beats a wildcard, and a longer URL path beats a shorter one.
 */
function match(entries, target) {
  const list = Array.isArray(entries) ? entries : [];
  let parsed;
  try {
    parsed = typeof target === 'string' && /^https?:\/\//i.test(target) ? new URL(target) : null;
  } catch (_) { parsed = null; }
  const host = parsed ? parsed.hostname : String(target || '');

  let best = null;
  let bestScore = -1;
  for (const entry of list) {
    if (!entry.scannable) continue;
    const hit = parsed ? urlMatches(entry, parsed) : hostMatches(entry, host);
    if (!hit) continue;
    const score = entry.type === 'URL' ? 1000 + entry.path.length : entry.type === 'WILDCARD' ? 500 : entry.type === 'DOMAIN' ? 400 : 100;
    if (score > bestScore) { best = entry; bestScore = score; }
  }
  return best;
}

/* -------------------------------------------------------------- document */

function emptyDoc() {
  return { schema: 1, source: null, importedAt: null, enforced: false, entries: [] };
}

function readDoc() {
  try {
    const raw = JSON.parse(fs.readFileSync(FILE, 'utf8'));
    if (!raw || !Array.isArray(raw.entries)) return emptyDoc();
    return {
      schema: 1,
      source: raw.source || null,
      importedAt: raw.importedAt || null,
      enforced: Boolean(raw.enforced),
      entries: raw.entries.filter((entry) => entry && entry.type && entry.host),
    };
  } catch (_) {
    return emptyDoc();
  }
}

function writeDoc(doc) {
  const payload = {
    schema: 1,
    source: doc.source || null,
    importedAt: doc.importedAt || null,
    enforced: Boolean(doc.enforced),
    entries: doc.entries || [],
  };
  fs.mkdirSync(path.dirname(FILE), { recursive: true });
  const tmp = `${FILE}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(payload, null, 1)}\n`, 'utf8');
  fs.renameSync(tmp, FILE);
  return payload;
}

/**
 * Parse a CSV and, unless `dryRun`, persist it as the active imported scope.
 * `enforced` defaults to true: importing a program's list and then scanning
 * outside it is exactly the mistake this feature exists to prevent.
 */
function importCsv(text, { source = null, enforced = true, replace = true, dryRun = false } = {}) {
  const rows = parseCsv(text);
  if (!rows.length) return { ok: false, error: 'EMPTY_CSV', detail: 'no rows found' };

  const header = rows[0].map((cell) => String(cell).trim().toLowerCase());
  const hasHeader = header.includes('identifier') || header.includes('asset_type');
  const columns = hasHeader
    ? {
        identifier: header.indexOf('identifier'),
        assetType: header.indexOf('asset_type'),
        instruction: header.indexOf('instruction'),
        bounty: header.indexOf('eligible_for_bounty'),
        severity: header.indexOf('max_severity'),
      }
    : { identifier: 0, assetType: 1, instruction: 2, bounty: 3, severity: 4 };

  const entries = [];
  const rejected = [];
  const seen = new Set();

  for (const row of (hasHeader ? rows.slice(1) : rows)) {
    const cell = (index) => (index >= 0 ? String(row[index] ?? '').trim() : '');
    const identifier = cell(columns.identifier);
    if (!identifier) continue;
    const result = classify(identifier, cell(columns.assetType));
    if (!result.ok) {
      rejected.push({ identifier, reason: result.reason });
      continue;
    }
    const entry = result.entry;
    const key = `${entry.type}|${entry.host}|${entry.path}|${entry.glob || ''}|${entry.pathGlob || ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    entry.bounty = /^true$/i.test(cell(columns.bounty));
    entry.severity = cell(columns.severity) || null;
    entry.instruction = (cell(columns.instruction) || '').slice(0, 500);
    entries.push(entry);
  }

  const scannable = entries.filter((entry) => entry.scannable);
  const summary = {
    rows: rows.length - (hasHeader ? 1 : 0),
    entries: entries.length,
    scannable: scannable.length,
    unscannable: entries.length - scannable.length,
    rejected: rejected.length,
    byType: entries.reduce((acc, entry) => {
      acc[entry.type] = (acc[entry.type] || 0) + 1;
      return acc;
    }, {}),
  };

  if (!scannable.length) {
    return { ok: false, error: 'NO_SCANNABLE_ASSET', detail: 'every row is a store listing, source repo or other non-HTTP asset', summary, rejected };
  }

  const doc = dryRun
    ? { schema: 1, source, importedAt: null, enforced: Boolean(enforced), entries: replace ? entries : [...readDoc().entries, ...entries] }
    : writeDoc({
      source,
      importedAt: new Date().toISOString(),
      enforced: Boolean(enforced),
      entries: replace ? entries : [...readDoc().entries, ...entries],
    });

  return { ok: true, doc, summary, rejected };
}

/** Would this host/URL be allowed by the imported list? */
function allows(target) {
  const doc = readDoc();
  if (!doc.enforced) return { ok: true, enforced: false, entry: null };
  if (!doc.entries.some((entry) => entry.scannable)) return { ok: true, enforced: false, entry: null };
  const entry = match(doc.entries, target);
  return {
    ok: Boolean(entry),
    enforced: true,
    entry: entry || null,
    reason: entry ? null : `${target} is not in the imported scope list`,
  };
}

/**
 * Host-level gate for discovery. `allows()` is URL-shaped and enforces a URL
 * entry's path, which is correct at request time but wrong for "may this host be
 * probed at all": a DOMAIN entry must not admit its subdomains, and a URL entry
 * still admits its own host before a path is chosen. Path scope is re-applied by
 * `allows()` on every URL. Fails closed when enforcement is on.
 */
function allowsHost(host) {
  const doc = readDoc();
  const entries = doc.entries.filter((entry) => entry.scannable);
  if (!doc.enforced || !entries.length) return { ok: true, enforced: false, entry: null };
  const h = normHost(host);
  const hit = entries.some((entry) => hostMatches(entry, h));
  return {
    ok: hit,
    enforced: true,
    reason: hit ? null : `${host} is not in the imported scope list`,
  };
}

function enforced() {
  const doc = readDoc();
  return doc.enforced && doc.entries.some((entry) => entry.scannable);
}

module.exports = {
  parseCsv,
  classify,
  importCsv,
  readDoc,
  writeDoc,
  match,
  hostMatches,
  urlMatches,
  allowsHost,
  allows,
  enforced,
  clear: () => writeDoc(emptyDoc()),
  FILE,
};