'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX LLM-Assisted Program Intake (YesWeHack & general)
 * ---------------------------------------------------------------------------
 * Turns a dropped YesWeHack program URL (or pasted program scope/policy text)
 * into a safe, reviewable configuration for both the Nexus scanner and ARTEX:
 *
 *   1. Safely fetches public YesWeHack program metadata (trying the public
 *      YesWeHack API first, then falling back to the public HTTPS page) with
 *      strict SSRF protections (HTTPS-only, public host validation on every
 *      redirect hop, bounded body size). Never bypasses login or CAPTCHA gates:
 *      if a program is private or challenge-gated, returns a clear error so
 *      the operator can paste the scope text directly into the chat.
 *   2. Computes a conservative deterministic baseline from lib/program-policy
 *      + structured YesWeHack in-scope / out-of-scope assets.
 *   3. Sends the sanitized summary + operator message to an ARTEX LLM
 *      conversation (POST /api/conversations + /messages) using the user's
 *      selected ARTEX Claude profile, polls until the turn finishes, and
 *      hydrates the full assistant reply.
 *   4. Merges the LLM's structured JSON recommendation onto the deterministic
 *      baseline while enforcing hard guardrails (rate caps, out-of-scope
 *      union so explicit exclusions are never dropped, valid ARTEX focus/timeout).
 *   5. Applies approved settings cleanly:
 *        - In-scope assets -> config/scope-targets.json (enforced)
 *        - Out-of-scope hosts/wildcards -> config/scope.json outOfScope
 *          (preserving built-in defaults, blockedCidrs & privateAllowlist)
 *        - Program profile -> config/programs/<slug>.json
 *        - Returns scanFormPatch & artexPatch for the UI.
 */

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');

const programPolicy = require('./program-policy');
const redactor = require('./redact');
const { DEFAULT_TEMPLATES: LIBRARY_TEMPLATES } = require('./library-stage');
const scriptRegistry = require('./scripts/registry');
const cveCatalog = require('./cve-catalog');
const hunt = require('./hunt');

const VALID_LIBRARY_CATEGORIES = new Map(
  (scriptRegistry.categories() || []).map((c) => [String(c.name).toLowerCase(), String(c.name)]),
);
const ALL_SCRIPT_TEMPLATES = scriptRegistry.list() || [];
const VALID_SCRIPT_IDS = new Set(ALL_SCRIPT_TEMPLATES.map((t) => t.id));
const VALID_CVE_FAMILIES = new Set((hunt.families() || []).map((f) => String(f.id || f).toLowerCase()));

/* Maps excluded vulnerability class IDs (and common LLM synonym slugs) to the
   exact library template IDs and CVE family IDs they must filter out. */
const EXCLUSION_FILTER_RULES = [
  { re: /clickjack/i, scripts: ['clickjacking'], cveFamilies: [] },
  { re: /\bcsrf\b|cross[_-]?site[_-]?request/i, scripts: ['csrf-token-absent'], cveFamilies: [] },
  { re: /\bcors\b/i, scripts: ['cors-misconfig', 'family-cors'], cveFamilies: ['cors'] },
  { re: /open[_-]?redirect/i, scripts: ['open-redirect', 'open-redirect-param-scan', 'oauth-redirect', 'family-open-redirect'], cveFamilies: ['open_redirect'] },
  { re: /security[_-]?header|missing[_-]?header|\bcsp\b|content[_-]?security|sri/i, scripts: ['security-headers', 'csp-weakness-audit', 'sri-missing'], cveFamilies: [] },
  { re: /cookie[_-]?flag|httponly|secure[_-]?flag|cookie[_-]?attrib/i, scripts: ['cookie-attribute-audit', 'security-headers'], cveFamilies: [] },
  { re: /\btls\b|\bssl\b|mixed[_-]?content/i, scripts: ['tls-certificate-audit', 'security-headers'], cveFamilies: [] },
  { re: /version[_-]?disclos|banner|stack[_-]?trace|path[_-]?disclos|directory[_-]?list|verbose[_-]?error|outdated[_-]?version/i, scripts: ['directory-listing', 'api-verbose-errors', 'security-headers'], cveFamilies: [] },
  { re: /host[_-]?header/i, scripts: ['host-header-injection', 'host-header-routing', 'reset-poisoning', 'family-host-header'], cveFamilies: ['host_header'] },
  { re: /\bdos\b|\bddos\b|denial[_-]?of[_-]?service|availability/i, scripts: ['race-condition', 'race-single-packet', 'request-smuggling', 'cache-poisoning', 'cache-key-poisoning-detect'], cveFamilies: [] },
  { re: /rate[_-]?limit/i, scripts: ['rate-limit-login'], cveFamilies: [] },
  { re: /brute[_-]?force|credential[_-]?stuff/i, scripts: ['default-creds', 'rate-limit-login'], cveFamilies: [] },
  { re: /shell|backdoor|file[_-]?upload/i, scripts: ['upload-stored-xss'], cveFamilies: [] },
  { re: /\bself[_-]?xss\b/i, scripts: [], cveFamilies: [] },
  { re: /\bxss\b(?!.*self)/i, scripts: ['xss-reflect', 'stored-xss-review', 'upload-stored-xss', 'family-xss'], cveFamilies: ['xss'] },
  { re: /\bcrlf\b/i, scripts: ['crlf-injection', 'family-crlf'], cveFamilies: ['crlf'] },
  { re: /graphql/i, scripts: ['graphql-introspection', 'graphql-suggestions', 'graphql-field-suggestions', 'graphql-bola', 'family-graphql'], cveFamilies: ['graphql'] },
];

const SAFE_AUTH_API_SCRIPTS = [
  '403-bypass',
  'api-auth-missing',
  'bfla-method-version',
  'idor-numeric',
  'mass-assignment',
  'jwt-none',
  'jwt-alg-confusion',
];

const DEFAULT_KEV_CVE_FAMILIES = [
  'sqli', 'ssrf', 'lfi', 'cmdi', 'deser', 'xxe', 'ssti', 'jndi',
  'bypass_403', 'jwt', 'graphql', 'xss', 'nosqli', 'proto', 'crlf', 'cors', 'cloud_meta',
];

const ROOT = path.join(__dirname, '..');
const DEFAULT_SCOPE_FILE = path.join(ROOT, 'config', 'scope.json');

const MAX_FETCH_BYTES = 512 * 1024;
const DEFAULT_FETCH_TIMEOUT_MS = 12_000;
const MAX_REDIRECTS = 3;
const VALID_ARTEX_FOCUSES = new Set(['gaps', 'business-logic', 'auth-bola', 'verify-candidates']);

const PLATFORM_HOSTS = new Set([
  'yeswehack.com',
  'www.yeswehack.com',
  'api.yeswehack.com',
  'hackerone.com',
  'www.hackerone.com',
  'bugcrowd.com',
  'www.bugcrowd.com',
  'intigriti.com',
  'app.intigriti.com',
  'apps.apple.com',
  'play.google.com',
  'github.com',
  'gitlab.com',
]);

const DEFAULT_PROTECTED_OUT_OF_SCOPE = [
  '*.gov',
  '*.mil',
  'example.com',
  'example.net',
  'example.org',
  'localhost',
];

/* --------------------------------------------------------------- helpers */

const unique = (list) => [...new Set((Array.isArray(list) ? list : []).filter(Boolean))];

function clampInt(val, fallback, min, max) {
  const n = Math.trunc(Number(val));
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

function normHost(raw) {
  let s = String(raw || '').trim().toLowerCase();
  if (!s) return '';
  s = s.replace(/^https?:\/\//, '');
  s = s.split(/[/?#\s]/)[0];
  s = s.replace(/:\d+$/, '');
  s = s.replace(/\.$/, '');
  return s;
}

function isValidHostOrWildcard(raw) {
  const s = String(raw || '').trim().toLowerCase().replace(/\.$/, '');
  if (!s || s === '*' || s.length > 253) return false;
  if (s.startsWith('*.')) {
    const base = s.slice(2);
    return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(base);
  }
  if (net.isIP(s)) return true;
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(s);
}

function isValidCidr(raw) {
  const s = String(raw || '').trim();
  const parts = s.split('/');
  if (parts.length !== 2) return false;
  const [ip, bits] = parts;
  if (!net.isIP(ip) || !/^\d{1,3}$/.test(bits)) return false;
  const maxBits = net.isIPv6(ip) ? 128 : 32;
  const n = Number(bits);
  return Number.isInteger(n) && n >= 0 && n <= maxBits;
}

/** Does an out-of-scope rule (`*.dana.id` or `webdev.dana.id`) match `host`? */
function ruleMatchesHost(rule, rawHost) {
  const r = String(rule || '').trim().toLowerCase().replace(/\.$/, '');
  const h = normHost(rawHost);
  if (!r || !h) return false;
  if (r === '*') return true;
  if (r.startsWith('*.')) {
    const suffix = r.slice(2);
    return h === suffix || h.endsWith(`.${suffix}`);
  }
  return h === r || h.endsWith(`.${r}`);
}

/**
 * True when `rule` is a broad parent wildcard (`*.dana.id`) or bare apex
 * (`dana.id`) covering a specific named subdomain (`m.dana.id`).
 * In bug-bounty policies, listing `m.dana.id` in-scope and `*.dana.id` out-of-scope
 * means "ONLY m.dana.id is in scope; all OTHER subdomains are out of scope".
 */
function isParentWildcardOfHost(rule, rawHost) {
  const r = String(rule || '').trim().toLowerCase().replace(/\.$/, '');
  const h = normHost(rawHost);
  if (!r || !h) return false;
  const suffix = r.startsWith('*.') ? r.slice(2) : r;
  return h !== suffix && h.endsWith(`.${suffix}`);
}

/**
 * Resolve precedence between in-scope assets and out-of-scope hosts/wildcards:
 *  - Specific named in-scope hosts (e.g. `m.dana.id`) beat a broader parent
 *    wildcard exclusion (`*.dana.id`).
 *  - Any parent wildcard shadowing an explicit in-scope host is moved into
 *    `shadowedWildcards` (NOT written to `config/scope.json`, where it would
 *    block `m.dana.id`), and forces `exactHostOnly = true` so `scope-targets.json`
 *    enforces the allowlist and blocks all other `*.dana.id` subdomains safely.
 *  - Exact out-of-scope host matches (e.g. `staging.dana.id`) still exclude.
 */
function resolveScopePrecedence(inScopeAssets = [], outOfScopeHosts = []) {
  const cleanOut = unique(
    (Array.isArray(outOfScopeHosts) ? outOfScopeHosts : [])
      .map((h) => String(h || '').trim().toLowerCase().replace(/\.$/, ''))
      .filter((h) => isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h.replace(/^\*\./, ''))),
  );

  const explicitInHosts = unique(
    (Array.isArray(inScopeAssets) ? inScopeAssets : [])
      .filter((a) => a && (a.type === 'DOMAIN' || a.type === 'URL') && !String(a.identifier || '').startsWith('*.'))
      .map((a) => normHost(a.identifier))
      .filter((h) => h && !PLATFORM_HOSTS.has(h)),
  );

  const shadowedWildcards = [];
  const effectiveOutHosts = [];
  for (const rule of cleanOut) {
    /* Exact match on an explicit in-scope host stays excluded only if NOT a broader parent wildcard */
    const shadowsExplicit = explicitInHosts.some((inHost) => isParentWildcardOfHost(rule, inHost));
    if (shadowsExplicit) {
      shadowedWildcards.push(rule);
    } else {
      effectiveOutHosts.push(rule);
    }
  }

  const hostIsExcluded = (raw) => {
    const h = normHost(raw);
    if (!h) return true;
    if (PLATFORM_HOSTS.has(h.replace(/^\*\./, ''))) return true;
    for (const rule of effectiveOutHosts) {
      if (ruleMatchesHost(rule, h)) return true;
    }
    return false;
  };

  const keptAssets = (Array.isArray(inScopeAssets) ? inScopeAssets : [])
    .filter((a) => {
      if (!a || !a.identifier) return false;
      /* Non-HTTP assets (mobile apps, repos) are kept as metadata; HTTP/host assets are checked */
      if (!['URL', 'WILDCARD', 'DOMAIN', 'IP_ADDRESS', 'CIDR'].includes(a.type)) return true;
      return !hostIsExcluded(a.identifier);
    });

  return {
    keptAssets,
    effectiveOutHosts,
    shadowedWildcards,
    forceExactHostOnly: shadowedWildcards.length > 0,
    hostIsExcluded,
  };
}

/**
 * Filter library scripts, vulnerability classes, and CVE/KEV settings based on
 * the program's exclusions, prohibitions, focus, and optional LLM overrides.
 */
function filterScriptsAndCve({
  outOfScopeClasses = [],
  prohibitions = [],
  artexFocus = 'gaps',
  fullText = '',
  scanPatch = {},
  baseScan = {},
} = {}) {
  const blockedScripts = new Set();
  const blockedCveFamilies = new Set();

  const allExclusionTokens = unique([
    ...(Array.isArray(outOfScopeClasses) ? outOfScopeClasses : []),
    ...(Array.isArray(prohibitions) ? prohibitions.map((p) => (typeof p === 'string' ? p : p.id || p.label || '')) : []),
  ]);

  for (const token of allExclusionTokens) {
    const str = String(token || '').trim();
    if (!str) continue;
    for (const rule of EXCLUSION_FILTER_RULES) {
      if (rule.re.test(str)) {
        for (const s of rule.scripts) blockedScripts.add(s);
        for (const f of rule.cveFamilies) blockedCveFamilies.add(f);
      }
    }
  }

  /* Explicit excludeScripts from LLM or operator */
  const extraExcluded = Array.isArray(scanPatch.excludeScripts)
    ? scanPatch.excludeScripts
    : typeof scanPatch.excludeScripts === 'string'
      ? scanPatch.excludeScripts.split(',')
      : [];
  for (const rawId of extraExcluded) {
    const id = String(rawId || '').trim().toLowerCase();
    if (id && VALID_SCRIPT_IDS.has(id)) blockedScripts.add(id);
  }

  /* Build candidate libraryScripts */
  const llmScripts = Array.isArray(scanPatch.libraryScripts)
    ? scanPatch.libraryScripts
    : typeof scanPatch.libraryScripts === 'string'
      ? scanPatch.libraryScripts.split(',')
      : null;

  let candidateScripts = llmScripts && llmScripts.length
    ? llmScripts.map((s) => String(s || '').trim().toLowerCase()).filter((id) => VALID_SCRIPT_IDS.has(id))
    : unique([
      ...LIBRARY_TEMPLATES,
      ...(artexFocus === 'auth-bola' ? SAFE_AUTH_API_SCRIPTS : []),
      'cve-inventory',
    ]);

  /* Strictly remove every blocked script (and intrusive scripts unless opted in) */
  const allowIntrusive = scanPatch.libraryIntrusive === true || baseScan.libraryIntrusive === true;
  const templateById = new Map(ALL_SCRIPT_TEMPLATES.map((t) => [t.id, t]));
  candidateScripts = unique(candidateScripts).filter((id) => {
    if (blockedScripts.has(id)) return false;
    const meta = templateById.get(id);
    if (!meta) return false;
    if (meta.intrusive && !allowIntrusive) return false;
    return true;
  });
  if (!candidateScripts.length) candidateScripts = ['exposed-files'];

  /* Compute clean libraryClasses: NEVER include a category that contains blocked
     templates (because library-stage unions libraryClasses with libraryScripts!). */
  const categoriesWithBlocked = new Set();
  for (const bid of blockedScripts) {
    const meta = templateById.get(bid);
    if (meta && meta.category) categoriesWithBlocked.add(String(meta.category).toLowerCase());
  }

  let libraryClasses = [];
  if (Array.isArray(scanPatch.libraryClasses)) {
    libraryClasses = unique(
      scanPatch.libraryClasses
        .map((c) => VALID_LIBRARY_CATEGORIES.get(String(c || '').trim().toLowerCase()))
        .filter((name) => name && !categoriesWithBlocked.has(name.toLowerCase())),
    );
  } else if (Array.isArray(baseScan.libraryClasses) && baseScan.libraryClasses.length) {
    libraryClasses = unique(
      baseScan.libraryClasses
        .map((c) => VALID_LIBRARY_CATEGORIES.get(String(c || '').trim().toLowerCase()))
        .filter((name) => name && !categoriesWithBlocked.has(name.toLowerCase())),
    );
  } else {
    const desired = ['Access control', 'API', 'Injection'];
    if (!allExclusionTokens.some((t) => /outdated[_-]?version|0-?day|zero[_-]?day/i.test(String(t)))) {
      desired.push('CVE library');
    }
    libraryClasses = desired.filter((name) => VALID_LIBRARY_CATEGORIES.has(name.toLowerCase()) && !categoriesWithBlocked.has(name.toLowerCase()));
  }

  /* CVE & KEV settings */
  let cveYears = baseScan.cveYears !== undefined ? String(baseScan.cveYears) : '>=2021';
  if (scanPatch.cveYears !== undefined && scanPatch.cveYears !== null) {
    const rawY = String(scanPatch.cveYears).trim();
    if (rawY === '' || rawY === 'off' || rawY === 'none') {
      cveYears = '';
    } else if (cveCatalog.parseYears(rawY).ok) {
      cveYears = rawY.slice(0, 40);
    }
  }
  const cveKevOnly = typeof scanPatch.cveKevOnly === 'boolean'
    ? scanPatch.cveKevOnly
    : (baseScan.cveKevOnly !== undefined ? Boolean(baseScan.cveKevOnly) : true);

  const cveMaxFamilies = clampInt(
    scanPatch.cveMaxFamilies !== undefined ? scanPatch.cveMaxFamilies : baseScan.cveMaxFamilies,
    6,
    1,
    19,
  );

  const rawCveFam = scanPatch.cveFamily !== undefined
    ? (Array.isArray(scanPatch.cveFamily) ? scanPatch.cveFamily : String(scanPatch.cveFamily || '').split(','))
    : (baseScan.cveFamily ? String(baseScan.cveFamily).split(',') : DEFAULT_KEV_CVE_FAMILIES);
  const filteredCveFamilies = unique(
    rawCveFam
      .map((f) => String(f || '').trim().toLowerCase())
      .filter((f) => VALID_CVE_FAMILIES.has(f) && !blockedCveFamilies.has(f)),
  );

  /* Also filter out outdated-version/0-day noise if program explicitly excludes it */
  const cveNote = /recently\s+disclosed\s+0-?day|outdated\s+version/i.test(fullText)
    ? 'KEV-only confirmed CVEs selected (skipping unverified version-banner reports).'
    : '';

  return {
    libraryScripts: candidateScripts,
    blockedScripts: [...blockedScripts].sort(),
    libraryClasses,
    cveYears,
    cveKevOnly,
    cveFamily: filteredCveFamilies.join(','),
    cveMaxFamilies,
    cveNote,
  };
}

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

function extractUrlFromText(text) {
  const s = String(text || '');
  const ywh = s.match(/https:\/\/(?:(?:www|api)\.)?yeswehack\.com\/programs\/[a-z0-9][a-z0-9._-]{1,100}(?:\/[^\s"'<>)]*)?/i);
  if (ywh) return ywh[0].replace(/[.,;!?]+$/, '');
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

/* ----------------------------------------------------- safe URL fetching */

function looksLikeChallengeOrLogin(status, contentType, bodyText) {
  if (status === 401 || status === 403 || status === 429) {
    return { blocked: true, reason: `HTTP ${status} (private program, authentication required, or rate limited)` };
  }
  const sample = String(bodyText || '').slice(0, 4000).toLowerCase();
  if (/cf-browser-verification|just a moment\.\.\.|turnstile|recaptcha|hcaptcha|verify you are human|attention required!\s*\|\s*cloudflare/i.test(sample)) {
    return { blocked: true, reason: 'Anti-bot / CAPTCHA challenge detected' };
  }
  if (contentType.includes('text/html') && /<input[^>]+type=["']password["']/i.test(sample) && !/in\s*scope|out\s*of\s*scope/i.test(sample)) {
    return { blocked: true, reason: 'Login wall detected (private program)' };
  }
  return { blocked: false, reason: null };
}

async function readBoundedText(res, maxBytes = MAX_FETCH_BYTES) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const t = await res.text();
    return t.slice(0, maxBytes);
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        chunks.push(value.subarray(0, Math.max(0, value.byteLength - (total - maxBytes))));
        try { await reader.cancel(); } catch (_) { /* best effort */ }
        break;
      }
      chunks.push(value);
    }
  } finally {
    try { reader.releaseLock(); } catch (_) { /* best effort */ }
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

async function safeHttpsGet(rawUrl, { assertPublicHost, fetchImpl = global.fetch, accept = 'application/json, text/html;q=0.9', timeoutMs = DEFAULT_FETCH_TIMEOUT_MS } = {}) {
  let current = String(rawUrl || '').trim();
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    let parsed;
    try { parsed = new URL(current); } catch (_) {
      return { ok: false, status: 400, error: 'INVALID_URL', detail: 'URL is malformed' };
    }
    if (parsed.protocol !== 'https:') {
      return { ok: false, status: 400, error: 'HTTPS_REQUIRED', detail: 'Only https:// URLs are allowed for program intake' };
    }
    if (parsed.username || parsed.password) {
      return { ok: false, status: 400, error: 'CREDENTIALS_FORBIDDEN', detail: 'URL must not contain embedded credentials' };
    }
    if (typeof assertPublicHost === 'function') {
      const check = await assertPublicHost(parsed.hostname);
      if (!check || !check.ok) {
        return {
          ok: false,
          status: 403,
          error: 'SSRF_BLOCKED',
          detail: (check && check.reason) || `Host ${parsed.hostname} is not a public host`,
        };
      }
    } else if (net.isIP(parsed.hostname) || parsed.hostname === 'localhost' || parsed.hostname.endsWith('.local')) {
      return { ok: false, status: 403, error: 'SSRF_BLOCKED', detail: `Host ${parsed.hostname} is not permitted` };
    }

    let res;
    try {
      res = await fetchImpl(parsed.toString(), {
        method: 'GET',
        redirect: 'manual',
        headers: {
          Accept: accept,
          'User-Agent': 'Nexus-Bounty-Agent/ProgramIntake (compliant-scope-reader)',
        },
        signal: AbortSignal.timeout(Math.max(2000, Math.min(30_000, Number(timeoutMs) || DEFAULT_FETCH_TIMEOUT_MS))),
      });
    } catch (err) {
      return {
        ok: false,
        status: 502,
        error: 'FETCH_FAILED',
        detail: redactor.scrub(err && err.message ? err.message : String(err)).slice(0, 300),
      };
    }

    if (res.status >= 300 && res.status < 400 && res.headers && res.headers.get('location')) {
      if (hop === MAX_REDIRECTS) {
        return { ok: false, status: 502, error: 'TOO_MANY_REDIRECTS', detail: 'Program URL exceeded redirect cap' };
      }
      current = new URL(res.headers.get('location'), parsed).toString();
      continue;
    }

    const contentType = String((res.headers && res.headers.get('content-type')) || '').toLowerCase();
    const bodyText = await readBoundedText(res, MAX_FETCH_BYTES);
    return { ok: res.ok, status: res.status, finalUrl: parsed.toString(), contentType, bodyText };
  }
  return { ok: false, status: 502, error: 'TOO_MANY_REDIRECTS', detail: 'Program URL exceeded redirect cap' };
}

/**
 * Fetch a YesWeHack (or general HTTPS) program URL safely.
 * Returns { ok, sourceUrl, platform, structured, policyText, fetchNote }
 * or { ok: false, error, detail, needsPaste: boolean }.
 */
async function fetchProgramUrl(rawUrl, { assertPublicHost, fetchImpl = global.fetch, timeoutMs = DEFAULT_FETCH_TIMEOUT_MS } = {}) {
  const url = String(rawUrl || '').trim();
  if (!url) return { ok: false, error: 'MISSING_URL', detail: 'Provide a program URL' };

  /* Validate the user-supplied URL strictly BEFORE rewriting YesWeHack URLs */
  let parsedOriginal;
  try { parsedOriginal = new URL(url); } catch (_) {
    return { ok: false, status: 400, error: 'INVALID_URL', detail: 'URL is malformed' };
  }
  if (parsedOriginal.protocol !== 'https:') {
    return { ok: false, status: 400, error: 'HTTPS_REQUIRED', detail: 'Only https:// URLs are allowed for program intake' };
  }
  if (parsedOriginal.username || parsedOriginal.password) {
    return { ok: false, status: 400, error: 'CREDENTIALS_FORBIDDEN', detail: 'URL must not contain embedded credentials' };
  }

  const ywh = parseYesWeHackUrl(url);
  if (ywh) {
    /* 1. Try YesWeHack's public JSON API first */
    const apiRes = await safeHttpsGet(ywh.apiUrl, {
      assertPublicHost,
      fetchImpl,
      accept: 'application/json',
      timeoutMs,
    });
    if (apiRes.error === 'SSRF_BLOCKED' || apiRes.error === 'HTTPS_REQUIRED' || apiRes.error === 'INVALID_URL') {
      return apiRes;
    }
    if (apiRes.ok && apiRes.bodyText) {
      try {
        const json = JSON.parse(apiRes.bodyText);
        const structured = parseYesWeHackProgramJson(json, ywh.webUrl);
        if (structured) {
          return {
            ok: true,
            platform: 'yeswehack',
            sourceUrl: ywh.webUrl,
            fetchedFrom: ywh.apiUrl,
            structured,
            policyText: structured.policyText,
            fetchNote: `Fetched YesWeHack public program JSON for "${structured.programName}" (${structured.inScopeAssets.length} in-scope, ${structured.outOfScope.hosts.length + structured.outOfScope.paths.length} out-of-scope target(s)).`,
          };
        }
      } catch (_) { /* fall through to web page */ }
    }
    const apiGate = looksLikeChallengeOrLogin(apiRes.status, apiRes.contentType || '', apiRes.bodyText || '');
    if (apiGate.blocked) {
      return {
        ok: false,
        error: 'AUTH_OR_CHALLENGE_REQUIRED',
        status: apiRes.status,
        needsPaste: true,
        detail: `YesWeHack returned ${apiGate.reason} for "${ywh.slug}". Private/authenticated programs cannot be fetched unauthenticated — copy the program scope & rules from your browser and paste them directly into this chat.`,
      };
    }

    /* 2. Fall back to the public YesWeHack HTML page */
    const webRes = await safeHttpsGet(ywh.webUrl, {
      assertPublicHost,
      fetchImpl,
      accept: 'text/html,application/xhtml+xml;q=0.9',
      timeoutMs,
    });
    if (!webRes.ok) {
      const gate = looksLikeChallengeOrLogin(webRes.status, webRes.contentType || '', webRes.bodyText || '');
      return {
        ok: false,
        error: gate.blocked ? 'AUTH_OR_CHALLENGE_REQUIRED' : (webRes.error || `HTTP_${webRes.status}`),
        status: webRes.status,
        needsPaste: true,
        detail: gate.blocked
          ? `YesWeHack page requires login or verification (${gate.reason}). Paste the program's scope & rules text directly into the chat.`
          : `Could not fetch YesWeHack program (${webRes.detail || `HTTP ${webRes.status}`}). Paste the scope & rules text directly into the chat.`,
      };
    }
    const webGate = looksLikeChallengeOrLogin(webRes.status, webRes.contentType || '', webRes.bodyText || '');
    if (webGate.blocked) {
      return {
        ok: false,
        error: 'AUTH_OR_CHALLENGE_REQUIRED',
        status: webRes.status,
        needsPaste: true,
        detail: `YesWeHack page showed ${webGate.reason}. Paste the program scope & rules text directly into the chat.`,
      };
    }
    const stripped = stripHtml(webRes.bodyText).slice(0, 60_000);
    if (stripped.length < 100) {
      return {
        ok: false,
        error: 'SPA_EMPTY_BODY',
        needsPaste: true,
        detail: 'YesWeHack returned a client-rendered shell with no readable scope text. Copy the scope & rules from your browser and paste them directly into the chat.',
      };
    }
    return {
      ok: true,
      platform: 'yeswehack',
      sourceUrl: ywh.webUrl,
      fetchedFrom: webRes.finalUrl || ywh.webUrl,
      structured: null,
      policyText: stripped,
      fetchNote: `Fetched YesWeHack public page (${stripped.length} chars).`,
    };
  }

  /* Non-YesWeHack public HTTPS policy URL */
  const res = await safeHttpsGet(url, { assertPublicHost, fetchImpl, timeoutMs });
  if (!res.ok) {
    return {
      ok: false,
      error: res.error || `HTTP_${res.status}`,
      status: res.status,
      needsPaste: res.error !== 'SSRF_BLOCKED' && res.error !== 'HTTPS_REQUIRED' && res.error !== 'INVALID_URL',
      detail: res.detail || `HTTP ${res.status}`,
    };
  }
  const gate = looksLikeChallengeOrLogin(res.status, res.contentType || '', res.bodyText || '');
  if (gate.blocked) {
    return {
      ok: false,
      error: 'AUTH_OR_CHALLENGE_REQUIRED',
      status: res.status,
      needsPaste: true,
      detail: `${gate.reason}. Copy the policy text and paste it into the chat instead.`,
    };
  }

  let policyText = '';
  let structured = null;
  if ((res.contentType || '').includes('application/json')) {
    try {
      const json = JSON.parse(res.bodyText);
      structured = parseYesWeHackProgramJson(json, res.finalUrl || url);
      policyText = structured ? structured.policyText : JSON.stringify(json, null, 2).slice(0, 60_000);
    } catch (_) {
      policyText = res.bodyText.slice(0, 60_000);
    }
  } else {
    policyText = stripHtml(res.bodyText).slice(0, 60_000);
  }

  return {
    ok: true,
    platform: structured ? structured.platform : 'custom',
    sourceUrl: res.finalUrl || url,
    fetchedFrom: res.finalUrl || url,
    structured,
    policyText,
    fetchNote: `Fetched policy from ${res.finalUrl || url} (${policyText.length} chars).`,
  };
}

/* ------------------------------------------- deterministic baseline parse */

function extractProseOutOfScopeHosts(text) {
  const src = String(text || '');
  const hosts = [];
  const paths = [];
  const cidrs = [];
  /* Find an "Out of Scope" / "Excluded" block */
  const sectionRe = /(?:out[\s-]*of[\s-]*scope|excluded\s+(?:assets?|domains?|hosts?|targets?)|non[-\s]*eligible\s+assets?)[:\s]*([\s\S]{10,2500}?)(?=\n\s*(?:in[\s-]*scope|qualifying|program\s+rules|rules\s+of\s+engagement|reporting|rewards?|bounty\s+table|$))/gi;
  for (const m of src.matchAll(sectionRe)) {
    const block = m[1];
    const extracted = extractHostsAndPathsFromItem(block);
    hosts.push(...extracted.hosts);
    paths.push(...extracted.paths);
    cidrs.push(...extracted.cidrs);
  }
  /* Also single-line explicit exclusions: "exclude foo.example.com" / "do not test bar.example.com" */
  const lineRe = /(?:exclude|do\s+not\s+test|out\s+of\s+scope|never\s+touch)\s+([^\r\n]{3,160})/gi;
  for (const m of src.matchAll(lineRe)) {
    const extracted = extractHostsAndPathsFromItem(m[1]);
    hosts.push(...extracted.hosts);
    paths.push(...extracted.paths);
    cidrs.push(...extracted.cidrs);
  }
  return { hosts: unique(hosts), paths: unique(paths), cidrs: unique(cidrs) };
}

function extractProseInScopeAssets(text) {
  const src = String(text || '');
  const assets = [];
  const seen = new Set();
  const add = (identifier, type) => {
    const key = `${type}|${identifier.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    assets.push({ identifier, type, bounty: true, instruction: '' });
  };

  /* Prefer explicit "In Scope" block when present, otherwise inspect lines before "Out of Scope" */
  const inSectionMatch = /(?:in[\s-]*scope(?:\s+(?:assets?|targets?|domains?))?)[:\s]*([\s\S]{5,4000}?)(?=\n\s*(?:out[\s-]*of[\s-]*scope|excluded|non[-\s]*qualifying|program\s+rules|rules\s+of\s+engagement|reporting|$))/i.exec(src);
  const block = inSectionMatch
    ? inSectionMatch[1]
    : src.split(/\n\s*(?:out[\s-]*of[\s-]*scope|excluded\s+(?:assets?|domains?|hosts?))/i)[0];

  const urlMatches = block.match(/https?:\/\/[^\s,;)"'`]+/gi) || [];
  for (const raw of urlMatches) {
    const clean = raw.replace(/[.,;]+$/, '');
    try {
      const u = new URL(clean);
      const h = u.hostname.toLowerCase();
      if (isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h)) {
        add(clean, 'URL');
      }
    } catch (_) { /* skip */ }
  }
  const wildcardRe = /(?:^|[\s,;("'`-])(\*\.[a-z0-9-]+(?:\.[a-z0-9-]+)+)/gi;
  for (const m of block.matchAll(wildcardRe)) {
    const h = m[1].toLowerCase();
    if (isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h.replace(/^\*\./, ''))) {
      add(h, 'WILDCARD');
    }
  }
  const hostRe = /\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b/gi;
  for (const m of block.matchAll(hostRe)) {
    const h = m[1].toLowerCase();
    if (seen.has(`WILDCARD|*.${h}`)) continue;
    if (assets.some((a) => a.type === 'URL' && normHost(a.identifier) === h)) continue;
    if (isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h)) {
      add(h, 'DOMAIN');
    }
  }
  return assets;
}

function extractProseCustomHeaders(text) {
  const found = [];
  const headerRe = /\b(X-(?:YesWeHack|Bug-?Bounty|BugCrowd|HackerOne|Intigriti|Researcher|Scanner|Security)[A-Za-z0-9-]{0,30})\s*:\s*([^\r\n,;]{1,80})/gi;
  for (const m of String(text || '').matchAll(headerRe)) {
    const val = m[2].trim().replace(/\s+on\s+all\s+requests?\.?$/i, '').replace(/\.$/, '').trim();
    if (val) found.push(`${m[1]}: ${val}`);
  }
  return unique(found).slice(0, 6);
}

function buildDeterministicRecommendation({ text = '', name = '', sourceUrl = '', platform = 'custom', structured = null } = {}) {
  const fullText = String(text || structured?.policyText || '').trim();
  const paddedText = fullText.length >= 120
    ? fullText
    : `${fullText}\nProgram Rules: Do not perform DoS, social engineering, or test out-of-scope assets. Follow responsible disclosure and report format.`.trim();

  const parsed = programPolicy.parse(paddedText, {
    name: name || structured?.programName || undefined,
    slug: structured?.slug || undefined,
  });
  const profile = parsed.ok ? parsed.profile : null;

  /* In-scope assets */
  const assets = [];
  if (structured && Array.isArray(structured.inScopeAssets) && structured.inScopeAssets.length) {
    for (const a of structured.inScopeAssets) {
      assets.push({
        identifier: a.identifier,
        type: a.type,
        bounty: a.bounty !== false,
        instruction: a.instruction || '',
      });
    }
  } else {
    const proseAssets = extractProseInScopeAssets(fullText);
    if (proseAssets.length) {
      assets.push(...proseAssets);
    } else if (profile && Array.isArray(profile.assets?.assets)) {
      for (const row of profile.assets.assets) {
        if (row && row.host && !PLATFORM_HOSTS.has(row.host)) {
          assets.push({ identifier: row.host, type: 'DOMAIN', bounty: true, instruction: '' });
        }
      }
    }
  }

  /* Out-of-scope hosts/paths/cidrs */
  const proseOut = extractProseOutOfScopeHosts(fullText);
  const outHosts = unique([
    ...(structured?.outOfScope?.hosts || []),
    ...proseOut.hosts,
  ]).filter(isValidHostOrWildcard);
  const outPaths = unique([
    ...(structured?.outOfScope?.paths || []),
    ...proseOut.paths,
  ]).slice(0, 50);
  const outCidrs = unique([
    ...(structured?.outOfScope?.cidrs || []),
    ...proseOut.cidrs,
  ]).filter(isValidCidr);
  const outNotes = unique([
    ...(structured?.outOfScope?.notes || []),
    ...(structured?.nonQualifying || []),
  ]).slice(0, 30);

  /* Resolve specific in-scope hosts vs parent wildcard exclusions (e.g. m.dana.id vs *.dana.id) */
  const resolvedScope = resolveScopePrecedence(assets, outHosts);
  const filteredAssets = resolvedScope.keptAssets;
  const effectiveOutHosts = resolvedScope.effectiveOutHosts;
  const shadowedWildcards = resolvedScope.shadowedWildcards;
  if (shadowedWildcards.length) {
    const inHostList = filteredAssets
      .filter((a) => ['DOMAIN', 'URL'].includes(a.type))
      .map((a) => normHost(a.identifier));
    outNotes.unshift(
      `${shadowedWildcards.join(', ')} excluded for all OTHER subdomains — only explicitly named in-scope hosts (${unique(inHostList).join(', ')}) are permitted via exact-host allowlist.`,
    );
  }

  const scannableAssets = filteredAssets.filter((a) => ['URL', 'WILDCARD', 'DOMAIN', 'IP_ADDRESS', 'CIDR'].includes(a.type));
  const leadingWildcardAsset = scannableAssets.find((a) => a.type === 'WILDCARD' && extractLeadingWildcardRoot(a.identifier));
  const hasWildcard = !resolvedScope.forceExactHostOnly && scannableAssets.some((a) => a.type === 'WILDCARD' || String(a.identifier).includes('*'));
  const concreteAsset = scannableAssets.find((a) => (a.type === 'DOMAIN' || a.type === 'URL') && isConcreteHostname(a.identifier));
  /* Prefer a broad leading wildcard (e.g. *.acme.com) when it covers concrete assets;
     never derive an unauthorized bare apex from a mid-label glob like swiss-backup*.infomaniak.com. */
  const coversConcrete = leadingWildcardAsset && concreteAsset
    && hostWithinScopeHost(concreteAsset.identifier, extractLeadingWildcardRoot(leadingWildcardAsset.identifier));
  const firstScannable = (!resolvedScope.forceExactHostOnly && coversConcrete && leadingWildcardAsset)
    || concreteAsset
    || (!resolvedScope.forceExactHostOnly && leadingWildcardAsset)
    || scannableAssets[0];

  let primaryTarget = '';
  if (firstScannable) {
    if (firstScannable.type === 'WILDCARD') {
      primaryTarget = extractLeadingWildcardRoot(firstScannable.identifier) || '';
    } else if (firstScannable.type === 'URL') {
      primaryTarget = toConcreteSeedUrl(firstScannable.identifier) || normHost(firstScannable.identifier);
    } else if (isConcreteHostname(firstScannable.identifier)) {
      primaryTarget = normHost(firstScannable.identifier);
    }
  } else if (profile?.assets?.primaryAsset && !resolvedScope.hostIsExcluded(profile.assets.primaryAsset) && isConcreteHostname(profile.assets.primaryAsset)) {
    primaryTarget = profile.assets.primaryAsset;
  }

  const aligned = alignTargetAndSeeds(primaryTarget, scannableAssets, [], {
    forceExactHostOnly: resolvedScope.forceExactHostOnly,
    hostIsExcluded: resolvedScope.hostIsExcluded,
  });
  primaryTarget = aligned.target || primaryTarget;
  const seedUrls = aligned.seedUrls.slice(0, 20);

  const scanOpts = profile?.config?.scanOptions || {};

  let rateLimit = clampInt(structured?.maxRequestsPerSecond || scanOpts.rateLimit || 10, 10, 1, 150);
  const reqRateMatch = /(?:max(?:imum)?|limit(?:\s+of)?|no\s+more\s+than)\s*(\d{1,3})\s*(?:req(?:uests?)?\/s|rps|requests?\s+per\s+second)/i.exec(fullText);
  if (reqRateMatch) {
    rateLimit = Math.min(rateLimit, clampInt(reqRateMatch[1], rateLimit, 1, 150));
  }

  const exactHostOnly = resolvedScope.forceExactHostOnly || (!hasWildcard && scannableAssets.length > 0 && scannableAssets.every((a) => a.type === 'DOMAIN' || a.type === 'URL'));
  const exclusionIds = (profile?.exclusions || []).map((e) => e.id);
  const prohibitionLabels = (profile?.prohibitions || []).map((p) => p.label);

  /* Pick ARTEX focus based on program emphasis */
  let artexFocus = 'gaps';
  if (/\b(?:idor|bola|bfla|access\s+control|privilege\s+escalation|multi-tenant|account\s+takeover|oauth|2fa|authentication)\b/i.test(fullText)) {
    artexFocus = 'auth-bola';
  } else if (/\b(?:business\s+logic|payment|checkout|race\s+condition|workflow|chain)\b/i.test(fullText) && !/business\s+logic\s+errors?\s+.*out\s+of\s+scope/i.test(fullText)) {
    artexFocus = 'business-logic';
  }

  const filteredScriptsCve = filterScriptsAndCve({
    outOfScopeClasses: exclusionIds,
    prohibitions: profile?.prohibitions || [],
    artexFocus,
    fullText,
  });

  const customHeaders = unique([
    ...(structured?.customHeaders || []),
    ...extractProseCustomHeaders(fullText),
  ]).slice(0, 6);

  const constraints = [];
  if (effectiveOutHosts.length) constraints.push(`STRICTLY OUT OF SCOPE HOSTS (NEVER TOUCH): ${effectiveOutHosts.join(', ')}`);
  if (shadowedWildcards.length) constraints.push(`EXACT-HOST-ONLY: ${shadowedWildcards.join(', ')} is out of scope EXCEPT explicitly named in-scope hosts (${seedUrls.join(', ')})`);
  if (outPaths.length) constraints.push(`STRICTLY OUT OF SCOPE PATHS (NEVER TOUCH): ${outPaths.join(', ')}`);
  if (outCidrs.length) constraints.push(`STRICTLY OUT OF SCOPE CIDRS: ${outCidrs.join(', ')}`);
  if (prohibitionLabels.length) constraints.push(`Program prohibitions: ${prohibitionLabels.join('; ')}`);
  if (exclusionIds.length) constraints.push(`Excluded vulnerability classes (do not report): ${exclusionIds.join(', ')}`);
  if (customHeaders.length) constraints.push(`Required program headers: ${customHeaders.join('; ')}`);
  constraints.push(`Rate ceiling: stay at or below ${rateLimit} req/s.`);

  const programName = name || structured?.programName || profile?.name || 'Program';
  const slug = programPolicy.slugify(structured?.slug || programName);

  const recommendation = {
    programName,
    slug,
    platform: structured?.platform || platform || 'custom',
    sourceUrl: sourceUrl || structured?.sourceUrl || '',
    inScope: {
      primaryTarget,
      wildcardScope: hasWildcard,
      exactHostOnly,
      assets: filteredAssets,
      seedUrls,
    },
    outOfScope: {
      hosts: effectiveOutHosts,
      shadowedWildcards,
      paths: outPaths,
      cidrs: outCidrs,
      classes: exclusionIds,
      notes: unique(outNotes).slice(0, 35),
    },
    scanSettings: {
      target: primaryTarget,
      wildcard: hasWildcard,
      scopeExact: exactHostOnly,
      seedUrls,
      rateLimit,
      maxEndpoints: clampInt(scanOpts.maxEndpoints, 60, 10, 500),
      timeoutMinutes: clampInt(scanOpts.timeoutMinutes, 45, 5, 180),
      depth: exactHostOnly ? 2 : 2,
      severity: 'critical,high',
      includeTags: String(scanOpts.includeTags || ''),
      excludeTags: String(scanOpts.excludeTags || 'intrusive,dos'),
      libraryStage: scanOpts.libraryStage !== false,
      libraryIntrusive: false,
      libraryBudget: clampInt(scanOpts.libraryBudget, 1200, 50, 5000),
      libraryScripts: filteredScriptsCve.libraryScripts,
      blockedScripts: filteredScriptsCve.blockedScripts,
      libraryClasses: filteredScriptsCve.libraryClasses,
      cveYears: filteredScriptsCve.cveYears,
      cveKevOnly: filteredScriptsCve.cveKevOnly,
      cveFamily: filteredScriptsCve.cveFamily,
      cveMaxFamilies: filteredScriptsCve.cveMaxFamilies,
      scriptStage: Boolean(scanOpts.scriptStage),
      scriptBudget: clampInt(scanOpts.scriptBudget, 400, 20, 5000),
      activeProbe: false,
      jsMine: true,
      customHeaders,
    },
    artexSettings: {
      focus: artexFocus,
      timeoutSeconds: 7200,
      constraints,
      goalAddendum: `Program: ${programName} (${structured?.platform || platform}). ${constraints.join(' | ')}`,
    },
  };

  if (profile) {
    profile.name = programName;
    profile.slug = slug;
    profile.platform = recommendation.platform;
    profile.sourceUrl = recommendation.sourceUrl;
    profile.outOfScope = recommendation.outOfScope;
    profile.artexSettings = recommendation.artexSettings;
    profile.config = profile.config || {};
    profile.config.libraryScripts = recommendation.scanSettings.libraryScripts;
    profile.config.libraryCount = recommendation.scanSettings.libraryScripts.length;
  }

  return { recommendation, profile };
}

/* ------------------------------------------- LLM prompt & JSON extraction */

function buildIntakePrompt({ message = '', url = '', fetched = null, baseline = null, previousRecommendation = null } = {}) {
  const sections = [
    'You are the Nexus-Bounty Program Condition & Scope Compliance Advisor running inside ARTEX.',
    'IMPORTANT RULES:',
    '- Do NOT execute any shell commands, network probes, or tools. Respond directly from the text below.',
    '- Your job is to analyze the bug bounty program (e.g. YesWeHack) and recommend safe, policy-compliant settings for BOTH the Nexus scanner (including script library filtering, vulnerability classes, and CVE/KEV band settings) and ARTEX follow-up investigation, with strict out-of-scope exclusions.',
    '- WILDCARD PRECEDENCE RULE: If a program lists specific in-scope hosts (e.g. m.dana.id) AND also lists a broad parent wildcard as out-of-scope (e.g. *.dana.id meaning "all other subdomains"), keep m.dana.id in inScope.assets, set exactHostOnly=true & scopeExact=true & wildcard=false, and put "*.dana.id" in outOfScope.notes — NEVER put a parent wildcard into outOfScope.hosts if it covers an in-scope host!',
    '- SCRIPT / CVE / KEV FILTERING: Filter out libraryScripts and cveFamily entries that match excluded vulnerability classes (e.g. drop clickjacking, security-headers, open-redirect, directory-listing, host-header-injection when excluded). Valid libraryClasses: Access control, API, Browser, Business logic, CVE library, Edge / WAF, Family probe, Injection, Logic, Recon. Valid cveFamily IDs: xss, sqli, ssrf, ssti, lfi, open_redirect, xxe, cmdi, crlf, nosqli, jwt, graphql, proto, cloud_meta, bypass_403, cors, host_header, deser, jndi. Prefer cveKevOnly=true and cveYears=">=2021" for high-signal KEV testing (or cveYears="" if CVE probing should be off).',
    '- Be conservative: never relax rate limits above what the program allows, never include explicitly out-of-scope hosts in inScope.',
    '',
    'Reply in TWO parts:',
    '1. A concise, friendly operator summary (4-6 bullet points: primary target, in-scope vs excluded out-of-scope assets, filtered scripts/classes & CVE/KEV settings, scan pacing/headers, and ARTEX focus/constraints).',
    '2. A single fenced ```json block with this exact schema (only include keys you want to set or refine):',
    '```json',
    JSON.stringify({
      programName: 'string',
      inScope: {
        primaryTarget: 'host or https://url',
        wildcardScope: false,
        exactHostOnly: false,
        assets: [{ identifier: 'm.example.com', type: 'DOMAIN', bounty: true, instruction: '' }],
        seedUrls: ['https://m.example.com'],
      },
      outOfScope: {
        hosts: ['staging.example.com', 'dev.example.com'],
        paths: ['/logout'],
        cidrs: [],
        classes: ['dos', 'clickjacking', 'rate_limit', 'open_redirect'],
        notes: ['short rule'],
      },
      scanSettings: {
        target: 'm.example.com',
        wildcard: false,
        scopeExact: true,
        rateLimit: 10,
        maxEndpoints: 60,
        timeoutMinutes: 45,
        depth: 2,
        severity: 'critical,high',
        includeTags: 'access-control,recon',
        excludeTags: 'intrusive,dos',
        libraryStage: true,
        libraryIntrusive: false,
        libraryBudget: 1200,
        libraryClasses: ['Access control', 'API', 'Injection', 'CVE library'],
        excludeScripts: ['clickjacking', 'security-headers', 'open-redirect'],
        cveYears: '>=2021',
        cveKevOnly: true,
        cveFamily: 'sqli,ssrf,lfi,cmdi,deser,xxe,ssti,jwt,graphql,bypass_403',
        cveMaxFamilies: 6,
        scriptStage: false,
        activeProbe: false,
        jsMine: true,
        customHeaders: [],
      },
      artexSettings: {
        focus: 'gaps | business-logic | auth-bola | verify-candidates',
        timeoutSeconds: 7200,
        constraints: ['STRICTLY OUT OF SCOPE: ...'],
        goalAddendum: 'Short instruction appended to ARTEX handoff goal',
      },
    }, null, 2),
    '```',
  ];

  if (url) sections.push('', `Dropped Program URL: ${url}`);
  if (fetched && fetched.fetchNote) sections.push(`Fetch Status: ${fetched.fetchNote}`);
  if (previousRecommendation) {
    sections.push('', 'Current active recommendation (refine based on operator follow-up):', JSON.stringify(previousRecommendation).slice(0, 6000));
  } else if (baseline) {
    sections.push('', 'Deterministic baseline parsed from program policy:', JSON.stringify(baseline).slice(0, 6000));
  }
  if (fetched && fetched.policyText) {
    sections.push('', '--- PROGRAM SCOPE & RULES TEXT (BEGIN) ---', fetched.policyText.slice(0, 14_000), '--- PROGRAM SCOPE & RULES TEXT (END) ---');
  }
  if (message) {
    sections.push('', `Operator request: ${String(message).slice(0, 4000)}`);
  }
  return sections.join('\n');
}

function extractJsonBlock(replyText) {
  const text = String(replyText || '');
  const fenced = [...text.matchAll(/```(?:json)?\s*([\s\S]*?)```/gi)];
  for (let i = fenced.length - 1; i >= 0; i -= 1) {
    const candidate = fenced[i][1].trim();
    if (!candidate.startsWith('{')) continue;
    try {
      const obj = JSON.parse(candidate);
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) return obj;
    } catch (_) { /* keep trying */ }
  }
  /* Fallback: look for last balanced top-level JSON object */
  const lastBrace = text.lastIndexOf('}');
  const firstBrace = text.indexOf('{');
  if (firstBrace >= 0 && lastBrace > firstBrace) {
    try {
      const obj = JSON.parse(text.slice(firstBrace, lastBrace + 1));
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) return obj;
    } catch (_) { /* none */ }
  }
  return null;
}

function stripJsonBlockForDisplay(replyText) {
  const cleaned = String(replyText || '').replace(/```(?:json)?\s*\{[\s\S]*?```/gi, '').trim();
  return cleaned || 'Updated the program configuration and out-of-scope guardrails based on the analysis.';
}

/**
 * Safely merge an LLM JSON recommendation patch onto the deterministic baseline.
 * Guardrails:
 *  - Out-of-scope hosts/paths/cidrs/classes are unioned (never weakened).
 *  - Explicit out-of-scope hosts are stripped from inScope assets & seedUrls.
 *  - Numeric scan/ARTEX settings are clamped to safe ranges.
 *  - `excludeTags` always keeps `intrusive,dos`.
 */
function mergeRecommendations(base, patch) {
  const merged = JSON.parse(JSON.stringify(base));
  if (!patch || typeof patch !== 'object') return merged;

  if (typeof patch.programName === 'string' && patch.programName.trim()) {
    merged.programName = patch.programName.trim().slice(0, 100);
    merged.slug = programPolicy.slugify(merged.programName);
  }

  /* 1. Merge Out-of-Scope FIRST (union, conservative) */
  if (patch.outOfScope && typeof patch.outOfScope === 'object') {
    const addHosts = (Array.isArray(patch.outOfScope.hosts) ? patch.outOfScope.hosts : [])
      .map((h) => String(h || '').trim().toLowerCase().replace(/^https?:\/\//, '').split(/[/?#\s]/)[0])
      .filter((h) => isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h.replace(/^\*\./, '')));
    const addPaths = (Array.isArray(patch.outOfScope.paths) ? patch.outOfScope.paths : [])
      .map((p) => String(p || '').trim().slice(0, 160))
      .filter(Boolean);
    const addCidrs = (Array.isArray(patch.outOfScope.cidrs) ? patch.outOfScope.cidrs : [])
      .map((c) => String(c || '').trim())
      .filter(isValidCidr);
    const addClasses = (Array.isArray(patch.outOfScope.classes) ? patch.outOfScope.classes : [])
      .map((c) => String(c || '').trim().toLowerCase().replace(/[^a-z0-9_-]/g, ''))
      .filter(Boolean);
    const addNotes = (Array.isArray(patch.outOfScope.notes) ? patch.outOfScope.notes : [])
      .map((n) => String(n || '').trim().slice(0, 240))
      .filter(Boolean);

    merged.outOfScope.hosts = unique([...merged.outOfScope.hosts, ...addHosts]);
    merged.outOfScope.paths = unique([...merged.outOfScope.paths, ...addPaths]).slice(0, 60);
    merged.outOfScope.cidrs = unique([...merged.outOfScope.cidrs, ...addCidrs]);
    merged.outOfScope.classes = unique([...merged.outOfScope.classes, ...addClasses]);
    merged.outOfScope.notes = unique([...merged.outOfScope.notes, ...addNotes]).slice(0, 40);
  }

  /* 2. Collect candidate In-Scope assets FIRST, then resolve wildcard precedence
     so specific named in-scope hosts (e.g. m.dana.id) are NEVER wiped out by a
     broader parent wildcard in outOfScope (e.g. *.dana.id). */
  let candidateAssets = Array.isArray(merged.inScope.assets) ? merged.inScope.assets.slice() : [];
  if (patch.inScope && typeof patch.inScope === 'object' && Array.isArray(patch.inScope.assets) && patch.inScope.assets.length) {
    const normalized = [];
    const seen = new Set();
    for (const a of [...candidateAssets, ...patch.inScope.assets]) {
      const identifier = typeof a === 'string' ? a.trim() : String(a?.identifier || '').trim();
      if (!identifier || PLATFORM_HOSTS.has(normHost(identifier))) continue;
      const type = mapYesWeHackScopeType(typeof a === 'object' ? a.type : '', identifier);
      const key = `${type}|${identifier.toLowerCase()}`;
      if (seen.has(key)) continue;
      seen.add(key);
      normalized.push({
        identifier,
        type,
        bounty: typeof a === 'object' ? a.bounty !== false : true,
        instruction: typeof a === 'object' ? String(a.instruction || '').slice(0, 300) : '',
      });
    }
    if (normalized.length) candidateAssets = normalized;
  }

  const resolvedScope = resolveScopePrecedence(candidateAssets, merged.outOfScope.hosts);
  const { hostIsExcluded } = resolvedScope;
  merged.outOfScope.hosts = resolvedScope.effectiveOutHosts;
  merged.outOfScope.shadowedWildcards = unique([
    ...(merged.outOfScope.shadowedWildcards || []),
    ...resolvedScope.shadowedWildcards,
  ]);
  if (resolvedScope.shadowedWildcards.length) {
    const inNames = resolvedScope.keptAssets
      .filter((a) => ['DOMAIN', 'URL'].includes(a.type))
      .map((a) => normHost(a.identifier));
    const note = `${resolvedScope.shadowedWildcards.join(', ')} excluded for all OTHER subdomains — only explicitly named in-scope hosts (${unique(inNames).join(', ')}) are permitted via exact-host allowlist.`;
    if (!merged.outOfScope.notes.includes(note)) merged.outOfScope.notes = [note, ...merged.outOfScope.notes].slice(0, 40);
  }

  merged.inScope.assets = resolvedScope.keptAssets;
  if (patch.inScope && typeof patch.inScope === 'object') {
    if (typeof patch.inScope.primaryTarget === 'string' && patch.inScope.primaryTarget.trim() && !hostIsExcluded(patch.inScope.primaryTarget)) {
      const cleanPt = patch.inScope.primaryTarget.trim().includes('*')
        ? extractLeadingWildcardRoot(patch.inScope.primaryTarget)
        : (toConcreteSeedUrl(patch.inScope.primaryTarget) ? patch.inScope.primaryTarget.trim() : '');
      if (cleanPt) merged.inScope.primaryTarget = cleanPt.slice(0, 200);
    }
    if (typeof patch.inScope.wildcardScope === 'boolean') merged.inScope.wildcardScope = patch.inScope.wildcardScope;
    if (typeof patch.inScope.exactHostOnly === 'boolean') merged.inScope.exactHostOnly = patch.inScope.exactHostOnly;
    if (Array.isArray(patch.inScope.seedUrls)) {
      const cleanSeeds = patch.inScope.seedUrls
        .map((u) => toConcreteSeedUrl(u))
        .filter((u) => u && !hostIsExcluded(u));
      if (cleanSeeds.length) merged.inScope.seedUrls = unique([...merged.inScope.seedUrls, ...cleanSeeds]).slice(0, 25);
    }
  }
  if (resolvedScope.forceExactHostOnly) {
    merged.inScope.exactHostOnly = true;
    merged.inScope.wildcardScope = false;
  }
  if (!merged.inScope.primaryTarget || hostIsExcluded(merged.inScope.primaryTarget) || merged.inScope.primaryTarget.includes('*')) {
    const replacement = merged.inScope.assets.find((a) => (a.type === 'DOMAIN' || a.type === 'URL') && isConcreteHostname(a.identifier))
      || merged.inScope.assets.find((a) => a.type === 'WILDCARD' && extractLeadingWildcardRoot(a.identifier));
    merged.inScope.primaryTarget = replacement
      ? (replacement.type === 'WILDCARD'
        ? extractLeadingWildcardRoot(replacement.identifier)
        : (replacement.type === 'URL' ? (toConcreteSeedUrl(replacement.identifier) || normHost(replacement.identifier)) : normHost(replacement.identifier)))
      : '';
  }

  /* 3. Merge Scan Settings (clamped) */
  const scanPatch = (patch.scanSettings && typeof patch.scanSettings === 'object') ? patch.scanSettings : {};
  if (patch.scanSettings && typeof patch.scanSettings === 'object') {
    const s = scanPatch;
    if (typeof s.target === 'string' && s.target.trim() && !hostIsExcluded(s.target)) {
      const cleanT = s.target.trim().includes('*')
        ? extractLeadingWildcardRoot(s.target)
        : (toConcreteSeedUrl(s.target) ? s.target.trim() : '');
      if (cleanT) merged.scanSettings.target = cleanT.slice(0, 200);
    }
    if (typeof s.wildcard === 'boolean') merged.scanSettings.wildcard = s.wildcard;
    if (typeof s.scopeExact === 'boolean') merged.scanSettings.scopeExact = s.scopeExact;
    if (s.rateLimit !== undefined) merged.scanSettings.rateLimit = clampInt(s.rateLimit, merged.scanSettings.rateLimit, 1, 150);
    if (s.maxEndpoints !== undefined) merged.scanSettings.maxEndpoints = clampInt(s.maxEndpoints, merged.scanSettings.maxEndpoints, 10, 500);
    if (s.timeoutMinutes !== undefined) merged.scanSettings.timeoutMinutes = clampInt(s.timeoutMinutes, merged.scanSettings.timeoutMinutes, 5, 180);
    if (s.depth !== undefined) merged.scanSettings.depth = clampInt(s.depth, merged.scanSettings.depth, 1, 3);
    if (typeof s.severity === 'string' && /^[a-z,\s]+$/i.test(s.severity)) {
      merged.scanSettings.severity = s.severity.toLowerCase().replace(/\s+/g, '').slice(0, 60);
    }
    if (typeof s.includeTags === 'string') {
      merged.scanSettings.includeTags = s.includeTags.toLowerCase().replace(/[^a-z0-9,_-]/g, '').slice(0, 200);
    }
    if (typeof s.excludeTags === 'string') {
      const tags = unique([
        'intrusive',
        'dos',
        ...s.excludeTags.toLowerCase().split(',').map((t) => t.replace(/[^a-z0-9_-]/g, '')).filter(Boolean),
      ]);
      merged.scanSettings.excludeTags = tags.join(',');
    }
    if (typeof s.libraryStage === 'boolean') merged.scanSettings.libraryStage = s.libraryStage;
    /* Keep libraryIntrusive & activeProbe conservative unless explicitly enabled */
    if (typeof s.libraryIntrusive === 'boolean') merged.scanSettings.libraryIntrusive = s.libraryIntrusive;
    if (s.libraryBudget !== undefined) merged.scanSettings.libraryBudget = clampInt(s.libraryBudget, merged.scanSettings.libraryBudget, 50, 5000);
    if (typeof s.scriptStage === 'boolean') merged.scanSettings.scriptStage = s.scriptStage;
    if (s.scriptBudget !== undefined) merged.scanSettings.scriptBudget = clampInt(s.scriptBudget, merged.scanSettings.scriptBudget, 20, 5000);
    if (typeof s.activeProbe === 'boolean') merged.scanSettings.activeProbe = s.activeProbe;
    if (typeof s.jsMine === 'boolean') merged.scanSettings.jsMine = s.jsMine;
    if (Array.isArray(s.customHeaders)) {
      const cleanHeaders = s.customHeaders
        .map((h) => String(h || '').replace(/[\r\n]+/g, ' ').trim().slice(0, 160))
        .filter((h) => /^[A-Za-z0-9-]{2,50}\s*:\s*.+$/.test(h));
      merged.scanSettings.customHeaders = unique([...merged.scanSettings.customHeaders, ...cleanHeaders]).slice(0, 6);
    }
  }
  if (resolvedScope.forceExactHostOnly) {
    merged.scanSettings.scopeExact = true;
    merged.scanSettings.wildcard = false;
  }
  if (!merged.scanSettings.target || hostIsExcluded(merged.scanSettings.target)) {
    merged.scanSettings.target = merged.inScope.primaryTarget;
  }
  /* Final strict alignment between scan target and seedUrls:
     - Promotes subdomain target -> leading wildcard root (e.g. *.acme.com -> acme.com)
       only when that bare wildcard is genuinely in scope and sibling seeds exist.
     - Filters seedUrls strictly to hosts under the final scanSettings.target so
       server.js validateDiscoveredHost(seedHost, targetHost) NEVER fails with SEED_OUT_OF_SCOPE. */
  const finalAligned = alignTargetAndSeeds(
    merged.scanSettings.target || merged.inScope.primaryTarget,
    merged.inScope.assets,
    merged.inScope.seedUrls,
    { forceExactHostOnly: resolvedScope.forceExactHostOnly, hostIsExcluded },
  );
  if (finalAligned.target) {
    merged.scanSettings.target = finalAligned.target;
    merged.inScope.primaryTarget = finalAligned.target;
  }
  if (finalAligned.promotedWildcard && !resolvedScope.forceExactHostOnly) {
    merged.scanSettings.wildcard = true;
    merged.scanSettings.scopeExact = false;
    merged.inScope.wildcardScope = true;
    merged.inScope.exactHostOnly = false;
  }
  merged.inScope.seedUrls = finalAligned.seedUrls;
  merged.scanSettings.seedUrls = finalAligned.seedUrls;

  /* 4. Merge ARTEX Settings */
  if (patch.artexSettings && typeof patch.artexSettings === 'object') {
    const a = patch.artexSettings;
    if (typeof a.focus === 'string' && VALID_ARTEX_FOCUSES.has(a.focus.trim())) {
      merged.artexSettings.focus = a.focus.trim();
    }
    if (a.timeoutSeconds !== undefined) {
      merged.artexSettings.timeoutSeconds = clampInt(a.timeoutSeconds, merged.artexSettings.timeoutSeconds, 1800, 21600);
    }
    if (Array.isArray(a.constraints)) {
      const clean = a.constraints.map((c) => redactor.scrub(String(c || '')).trim().slice(0, 260)).filter(Boolean);
      merged.artexSettings.constraints = unique([...merged.artexSettings.constraints, ...clean]).slice(0, 20);
    }
    if (typeof a.goalAddendum === 'string' && a.goalAddendum.trim()) {
      merged.artexSettings.goalAddendum = redactor.scrub(a.goalAddendum.trim()).slice(0, 1000);
    }
  }
  /* Re-filter library scripts, vulnerability classes, and CVE/KEV settings using the FULL merged exclusions */
  const filteredScriptsCve = filterScriptsAndCve({
    outOfScopeClasses: merged.outOfScope.classes,
    prohibitions: merged.artexSettings.constraints || [],
    artexFocus: merged.artexSettings.focus,
    scanPatch,
    baseScan: merged.scanSettings,
  });
  merged.scanSettings.libraryScripts = filteredScriptsCve.libraryScripts;
  merged.scanSettings.blockedScripts = filteredScriptsCve.blockedScripts;
  merged.scanSettings.libraryClasses = filteredScriptsCve.libraryClasses;
  merged.scanSettings.cveYears = filteredScriptsCve.cveYears;
  merged.scanSettings.cveKevOnly = filteredScriptsCve.cveKevOnly;
  merged.scanSettings.cveFamily = filteredScriptsCve.cveFamily;
  merged.scanSettings.cveMaxFamilies = filteredScriptsCve.cveMaxFamilies;
  /* Always guarantee out-of-scope hosts appear in ARTEX goalAddendum */
  if (merged.outOfScope.hosts.length && !merged.artexSettings.goalAddendum.includes(merged.outOfScope.hosts[0])) {
    merged.artexSettings.goalAddendum = `${merged.artexSettings.goalAddendum} | STRICT OUT OF SCOPE: ${merged.outOfScope.hosts.join(', ')}`.slice(0, 1200);
  }

  return merged;
}

/* ------------------------------------------- ARTEX LLM conversation turn */

async function resolveArtexAgentForProfile(artexUpstream, requestedProfileId) {
  const [profRes, agentsRes] = await Promise.all([
    typeof artexUpstream.listLlmProfiles === 'function' ? artexUpstream.listLlmProfiles() : Promise.resolve({ ok: false }),
    typeof artexUpstream.listAgents === 'function' ? artexUpstream.listAgents() : Promise.resolve({ ok: false }),
  ]);

  const profiles = (profRes.ok && Array.isArray(profRes.data?.profiles || profRes.data))
    ? (profRes.data.profiles || profRes.data)
    : [];
  const agents = (agentsRes.ok && Array.isArray(agentsRes.data?.agents || agentsRes.data))
    ? (agentsRes.data.agents || agentsRes.data)
    : [];

  const desiredId = Number(requestedProfileId) || null;
  const chosenProfile = (desiredId && profiles.find((p) => Number(p.id) === desiredId))
    || profiles.find((p) => p.is_default || p.is_active)
    || profiles[0]
    || null;
  const targetProfileId = chosenProfile ? Number(chosenProfile.id) : desiredId;

  /* ARTEX resolves agent.llm_profile_id before conversation.llm_profile_id.
     Exclude specialized single-purpose agents (retester, goals, reporter,
     worker, planner) because they refuse non-task prompts. Pick among
     general conversational agents (auto, pentest, mainagent, etc.) matching
     the user's chosen LLM profile. */
  const NON_CONVERSATIONAL_KEYS = new Set(['retester', 'goals', 'reporter', 'worker', 'planner']);
  const enabledAgents = agents.filter((a) => a && a.enabled !== false && a.key);
  const chatAgents = enabledAgents.filter((a) => !NON_CONVERSATIONAL_KEYS.has(String(a.key).toLowerCase()));
  const pool = chatAgents.length ? chatAgents : enabledAgents;

  const exactMatch = pool.find((a) => Number(a.llm_profile_id) === targetProfileId);
  const unbound = pool.find((a) => !a.llm_profile_id);
  const preferAuto = pool.find((a) => String(a.key).toLowerCase() === 'auto');
  const pickedAgent = exactMatch || unbound || preferAuto || pool[0] || { key: 'auto' };

  const effectiveProfileId = pickedAgent.llm_profile_id ? Number(pickedAgent.llm_profile_id) : targetProfileId;
  const effectiveProfile = profiles.find((p) => Number(p.id) === effectiveProfileId) || chosenProfile;

  return {
    agentKey: pickedAgent.key || 'auto',
    llmProfileId: effectiveProfileId,
    modelLabel: effectiveProfile ? (effectiveProfile.model || effectiveProfile.name || `profile #${effectiveProfile.id}`) : 'ARTEX LLM',
  };
}

async function runArtexConversationTurn({
  artexUpstream,
  conversationId = null,
  llmProfileId = null,
  title = 'Nexus Program Intake',
  prompt,
  pollIntervalMs = 600,
  pollTimeoutMs = 45_000,
}) {
  if (!artexUpstream || !artexUpstream.configured()) {
    return { ok: false, error: 'ARTEX_UNCONFIGURED', detail: 'ARTEX_URL / ARTEX_TOKEN not configured' };
  }
  if (typeof artexUpstream.createConversation !== 'function') {
    return { ok: false, error: 'ARTEX_CONVERSATION_UNSUPPORTED', detail: 'ARTEX client lacks conversation methods' };
  }

  const resolved = await resolveArtexAgentForProfile(artexUpstream, llmProfileId);
  let convId = conversationId ? String(conversationId).trim() : '';
  let cursor = 0;

  if (!convId) {
    const created = await artexUpstream.createConversation({
      agentKey: resolved.agentKey,
      title: String(title || 'Nexus Program Intake').slice(0, 160),
      llmProfileId: resolved.llmProfileId,
      targetGate: false,
    });
    if (!created.ok) {
      return { ok: false, error: created.error || 'CONV_CREATE_FAILED', detail: created.detail || 'Could not create ARTEX conversation' };
    }
    const obj = created.data && (created.data.conversation || created.data);
    convId = obj && obj.id ? String(obj.id) : '';
    if (!convId) {
      return { ok: false, error: 'CONV_NO_ID', detail: 'ARTEX conversation response had no id' };
    }
  } else {
    const existing = await artexUpstream.conversationMessages(convId, { limit: 10 });
    if (existing.ok && existing.data && Number.isFinite(Number(existing.data.cursor))) {
      cursor = Number(existing.data.cursor);
    } else if (!existing.ok && existing.status === 404) {
      /* Conversation was deleted on ARTEX; recreate transparently */
      return runArtexConversationTurn({
        artexUpstream,
        conversationId: null,
        llmProfileId,
        title,
        prompt,
        pollIntervalMs,
        pollTimeoutMs,
      });
    }
  }

  const sent = await artexUpstream.sendConversationMessage(convId, prompt);
  if (!sent.ok) {
    return { ok: false, error: sent.error || 'CONV_SEND_FAILED', detail: sent.detail || 'Could not send prompt to ARTEX', conversationId: convId };
  }

  /* Poll until the turn finishes running */
  const deadline = Date.now() + Math.max(5000, Math.min(120_000, Number(pollTimeoutMs) || 45_000));
  const collected = [];
  let sawAssistant = false;

  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, Math.max(150, Number(pollIntervalMs) || 600)));
    const polled = await artexUpstream.conversationMessages(convId, { since: cursor });
    if (!polled.ok) continue;
    const data = polled.data || {};
    const items = Array.isArray(data.items) ? data.items : [];
    for (const item of items) {
      collected.push(item);
      const kind = String(item.kind || '').toLowerCase();
      if (kind === 'text' || kind === 'result' || kind === 'assistant') sawAssistant = true;
    }
    if (Number.isFinite(Number(data.cursor)) && Number(data.cursor) > cursor) {
      cursor = Number(data.cursor);
    }
    if (data.running === false && (sawAssistant || collected.length > 0)) break;
  }

  /* Pick the last non-user assistant text/result item and hydrate its full detail */
  const assistantItems = collected.filter((it) => {
    const kind = String(it.kind || '').toLowerCase();
    return kind === 'text' || kind === 'result' || kind === 'assistant';
  });
  const lastErr = assistantItems.find((it) => it.is_error || it.isError);
  const best = [...assistantItems].reverse().find((it) => !it.is_error && !it.isError) || assistantItems[assistantItems.length - 1];

  if (!best) {
    return {
      ok: false,
      error: 'ARTEX_TIMEOUT',
      detail: 'ARTEX LLM did not return a reply before the timeout',
      conversationId: convId,
      model: resolved.modelLabel,
    };
  }

  let fullText = String(best.detail || best.content || best.summary || '').trim();
  const seq = best.seq ?? best.id;
  if (seq !== undefined && seq !== null && typeof artexUpstream.conversationMessageDetail === 'function') {
    const det = await artexUpstream.conversationMessageDetail(convId, seq);
    if (det.ok && det.data && typeof det.data.detail === 'string' && det.data.detail.trim()) {
      fullText = det.data.detail.trim();
    }
  }

  if (lastErr && !fullText) {
    return {
      ok: false,
      error: 'ARTEX_LLM_ERROR',
      detail: redactor.scrub(String(lastErr.detail || lastErr.summary || 'LLM error')).slice(0, 300),
      conversationId: convId,
      model: resolved.modelLabel,
    };
  }

  return {
    ok: true,
    conversationId: convId,
    agentKey: resolved.agentKey,
    llmProfileId: resolved.llmProfileId,
    model: resolved.modelLabel,
    replyRaw: redactor.scrub(fullText).slice(0, 24_000),
  };
}

/* ------------------------------------------- main chat orchestrator */

async function chatWithArtexIntake({
  artexUpstream = null,
  url = '',
  text = '',
  message = '',
  conversationId = null,
  llmProfileId = null,
  previousRecommendation = null,
  assertPublicHost = null,
  fetchImpl = global.fetch,
  pollIntervalMs = 600,
  pollTimeoutMs = 45_000,
} = {}) {
  const explicitUrl = String(url || '').trim();
  const rawMessage = String(message || '').trim();
  const rawText = String(text || '').trim();
  const detectedUrl = explicitUrl || extractUrlFromText(rawMessage);

  let fetched = null;
  let fetchError = null;
  if (detectedUrl) {
    const res = await fetchProgramUrl(detectedUrl, { assertPublicHost, fetchImpl });
    if (res.ok) {
      fetched = res;
    } else {
      fetchError = res;
      if (!rawText && !previousRecommendation && res.error === 'SSRF_BLOCKED') {
        return { ok: false, status: 403, error: res.error, detail: res.detail };
      }
      if (!rawText && !previousRecommendation && (res.error === 'HTTPS_REQUIRED' || res.error === 'INVALID_URL' || res.error === 'CREDENTIALS_FORBIDDEN')) {
        return { ok: false, status: 400, error: res.error, detail: res.detail };
      }
    }
  }

  const effectiveText = rawText || fetched?.policyText || '';

  /* If URL failed due to private program / CAPTCHA and operator gave no text yet,
     return a clear conversational prompt asking them to paste the scope text. */
  if (fetchError && !effectiveText && !previousRecommendation) {
    return {
      ok: true,
      mode: 'needs-paste',
      model: null,
      conversationId: conversationId || null,
      fetched: { ok: false, url: detectedUrl, error: fetchError.error, detail: fetchError.detail, needsPaste: Boolean(fetchError.needsPaste) },
      reply: fetchError.detail,
      recommendation: null,
      profile: null,
    };
  }

  if (!effectiveText && !previousRecommendation && !rawMessage) {
    return {
      ok: false,
      status: 400,
      error: 'INPUT_REQUIRED',
      detail: 'Drop a YesWeHack program URL, paste scope/policy text, or ask a question.',
    };
  }

  const { recommendation: baseline, profile } = previousRecommendation && !effectiveText
    ? { recommendation: previousRecommendation, profile: null }
    : buildDeterministicRecommendation({
      text: effectiveText || rawMessage,
      sourceUrl: fetched?.sourceUrl || detectedUrl || previousRecommendation?.sourceUrl || '',
      platform: fetched?.platform || (parseYesWeHackUrl(detectedUrl) ? 'yeswehack' : previousRecommendation?.platform || 'custom'),
      structured: fetched?.structured || null,
    });

  const prompt = buildIntakePrompt({
    message: rawMessage || (detectedUrl ? `Analyze this program scope from ${detectedUrl}, pick suitable Nexus scan & ARTEX settings, and ensure all out-of-scope assets/classes are excluded.` : 'Analyze this program policy and recommend Nexus scan & ARTEX settings with out-of-scope exclusions.'),
    url: detectedUrl,
    fetched,
    baseline,
    previousRecommendation: previousRecommendation && !effectiveText ? previousRecommendation : null,
  });

  const llmTurn = await runArtexConversationTurn({
    artexUpstream,
    conversationId,
    llmProfileId,
    title: `Intake: ${baseline.programName || 'Program'}`,
    prompt,
    pollIntervalMs,
    pollTimeoutMs,
  });

  let finalRec = baseline;
  let reply = '';
  let mode = 'fallback';
  let model = 'deterministic-parser';
  let activeConvId = conversationId || null;
  let llmNote = null;

  if (llmTurn.ok) {
    mode = 'artex-llm';
    model = llmTurn.model || 'ARTEX LLM';
    activeConvId = llmTurn.conversationId;
    const patch = extractJsonBlock(llmTurn.replyRaw);
    finalRec = mergeRecommendations(baseline, patch);
    reply = stripJsonBlockForDisplay(llmTurn.replyRaw);
  } else {
    llmNote = `${llmTurn.error}: ${llmTurn.detail}`;
    const inCount = finalRec.inScope.assets.length;
    const outCount = finalRec.outOfScope.hosts.length + finalRec.outOfScope.paths.length;
    reply = [
      `Parsed **${finalRec.programName}** (${finalRec.platform}) using Nexus deterministic parser (ARTEX LLM unavailable: ${llmTurn.detail}).`,
      `- Primary target: ${finalRec.scanSettings.target || '(none detected)'} · ${inCount} in-scope asset(s)`,
      `- Out-of-scope excluded: ${outCount} host/path rule(s)${finalRec.outOfScope.hosts.length ? ` (${finalRec.outOfScope.hosts.slice(0, 6).join(', ')})` : ''} · ${finalRec.outOfScope.classes.length} excluded class(es)`,
      `- Scan settings: ${finalRec.scanSettings.rateLimit} req/s · ${finalRec.scanSettings.maxEndpoints} max endpoints · ${finalRec.scanSettings.timeoutMinutes} min · exclude tags: ${finalRec.scanSettings.excludeTags}`,
      `- ARTEX settings: focus=${finalRec.artexSettings.focus} · timeout=${Math.round(finalRec.artexSettings.timeoutSeconds / 3600)}h`,
    ].join('\n');
  }

  /* Keep profile in sync with merged recommendation */
  const syncedProfile = profile || buildDeterministicRecommendation({
    text: effectiveText || finalRec.artexSettings.goalAddendum,
    name: finalRec.programName,
    sourceUrl: finalRec.sourceUrl,
    platform: finalRec.platform,
  }).profile;

  if (syncedProfile) {
    syncedProfile.name = finalRec.programName;
    syncedProfile.slug = finalRec.slug;
    syncedProfile.platform = finalRec.platform;
    syncedProfile.sourceUrl = finalRec.sourceUrl;
    syncedProfile.outOfScope = finalRec.outOfScope;
    syncedProfile.artexSettings = finalRec.artexSettings;
    syncedProfile.assets = syncedProfile.assets || { assets: [], references: [], primaryAsset: '' };
    syncedProfile.assets.primaryAsset = normHost(finalRec.scanSettings.target || finalRec.inScope.primaryTarget);
    syncedProfile.assets.assets = finalRec.inScope.assets.map((a) => ({ host: a.identifier, type: a.type }));
    syncedProfile.config = syncedProfile.config || {};
    syncedProfile.config.scanOptions = {
      ...(syncedProfile.config.scanOptions || {}),
      rateLimit: finalRec.scanSettings.rateLimit,
      maxEndpoints: finalRec.scanSettings.maxEndpoints,
      timeoutMinutes: finalRec.scanSettings.timeoutMinutes,
      includeTags: finalRec.scanSettings.includeTags,
      excludeTags: finalRec.scanSettings.excludeTags,
      libraryStage: finalRec.scanSettings.libraryStage,
      libraryIntrusive: finalRec.scanSettings.libraryIntrusive,
      libraryBudget: finalRec.scanSettings.libraryBudget,
      libraryClasses: finalRec.scanSettings.libraryClasses,
      cveYears: finalRec.scanSettings.cveYears,
      cveKevOnly: finalRec.scanSettings.cveKevOnly,
      cveFamily: finalRec.scanSettings.cveFamily,
      cveMaxFamilies: finalRec.scanSettings.cveMaxFamilies,
      scriptStage: finalRec.scanSettings.scriptStage,
      scriptBudget: finalRec.scanSettings.scriptBudget,
      activeProbe: finalRec.scanSettings.activeProbe,
      jsMine: finalRec.scanSettings.jsMine,
    };
    syncedProfile.config.libraryScripts = finalRec.scanSettings.libraryScripts;
    syncedProfile.config.blockedTemplates = finalRec.scanSettings.blockedScripts || [];
    syncedProfile.config.libraryCount = finalRec.scanSettings.libraryScripts.length;
  }

  return {
    ok: true,
    mode,
    model,
    llmNote,
    conversationId: activeConvId,
    fetched: fetched
      ? { ok: true, url: fetched.sourceUrl, fetchedFrom: fetched.fetchedFrom, platform: fetched.platform, note: fetched.fetchNote }
      : (fetchError ? { ok: false, url: detectedUrl, error: fetchError.error, detail: fetchError.detail, needsPaste: Boolean(fetchError.needsPaste) } : null),
    reply,
    recommendation: finalRec,
    profile: syncedProfile,
    policyText: effectiveText ? effectiveText.slice(0, 60_000) : '',
  };
}

/* ------------------------------------------- apply recommendation safely */

function persistOutOfScopeToScopeJson(hostsToAdd = [], scopeFilePath = DEFAULT_SCOPE_FILE, inScopeHosts = []) {
  const safeInHosts = unique(
    (Array.isArray(inScopeHosts) ? inScopeHosts : [])
      .map((h) => normHost(h))
      .filter((h) => h && !PLATFORM_HOSTS.has(h)),
  );
  const blocksInScope = (rule) => safeInHosts.some((inHost) => ruleMatchesHost(rule, inHost));
  const protectedSet = new Set(DEFAULT_PROTECTED_OUT_OF_SCOPE.map((x) => x.toLowerCase()));

  const cleanAdd = unique(
    (Array.isArray(hostsToAdd) ? hostsToAdd : [])
      .map((h) => String(h || '').trim().toLowerCase().replace(/\.$/, ''))
      .filter((h) => isValidHostOrWildcard(h) && !PLATFORM_HOSTS.has(h.replace(/^\*\./, '')) && !blocksInScope(h)),
  );

  let current = {
    _comment: "Authoritative scope policy. Edit before every engagement. '*.suffix' = suffix match, 'host' = host or subdomain, '*' = block everything (fail closed).",
    outOfScope: [...DEFAULT_PROTECTED_OUT_OF_SCOPE],
    blockedCidrs: [],
    privateAllowlist: [],
  };
  try {
    if (fs.existsSync(scopeFilePath)) {
      const parsed = JSON.parse(fs.readFileSync(scopeFilePath, 'utf8'));
      if (parsed && typeof parsed === 'object') {
        current = {
          ...parsed,
          outOfScope: Array.isArray(parsed.outOfScope) ? parsed.outOfScope : [...DEFAULT_PROTECTED_OUT_OF_SCOPE],
        };
      }
    }
  } catch (_) { /* keep safe defaults */ }

  /* Prune any non-default stale rule (e.g. a previously saved '*.dana.id') that
     would block an explicitly in-scope host of the active engagement. Built-in
     protected entries (*.gov, *.mil, localhost, etc.) are NEVER removed. */
  const pruned = [];
  if (safeInHosts.length) {
    current.outOfScope = current.outOfScope.filter((entry) => {
      const lower = String(entry || '').trim().toLowerCase();
      if (protectedSet.has(lower)) return true;
      if (blocksInScope(lower)) {
        pruned.push(entry);
        return false;
      }
      return true;
    });
  }

  const existingSet = new Set(current.outOfScope.map((x) => String(x).toLowerCase()));
  const added = [];
  for (const h of cleanAdd) {
    if (!existingSet.has(h)) {
      current.outOfScope.push(h);
      existingSet.add(h);
      added.push(h);
    }
  }

  if (added.length > 0 || pruned.length > 0) {
    fs.mkdirSync(path.dirname(scopeFilePath), { recursive: true });
    const tmp = `${scopeFilePath}.tmp`;
    fs.writeFileSync(tmp, `${JSON.stringify(current, null, 2)}\n`, 'utf8');
    fs.renameSync(tmp, scopeFilePath);
  }

  return {
    added,
    pruned,
    total: current.outOfScope.length,
    outOfScope: current.outOfScope,
  };
}

function applyProgramRecommendation({
  recommendation,
  profile = null,
  scopeTargets,
  programPolicyModule = programPolicy,
  scopeFilePath = DEFAULT_SCOPE_FILE,
  store = null,
  enforceImportedScope = true,
  persistOutOfScope = true,
  saveProgram = true,
} = {}) {
  if (!recommendation || typeof recommendation !== 'object') {
    return { ok: false, status: 400, error: 'MISSING_RECOMMENDATION', detail: 'No program recommendation to apply' };
  }

  const safeRec = mergeRecommendations(
    buildDeterministicRecommendation({
      name: recommendation.programName || 'Program',
      sourceUrl: recommendation.sourceUrl || '',
      platform: recommendation.platform || 'custom',
    }).recommendation,
    recommendation,
  );

  /* 1. Persist out-of-scope hosts/wildcards into config/scope.json (hot-reloaded by server.js!)
     Pass in-scope hosts so no shadowing wildcard (e.g. '*.dana.id' when 'm.dana.id' is in scope)
     is ever written to config/scope.json, and any stale shadowing rule is pruned. */
  const inScopeHostList = unique([
    safeRec.scanSettings.target,
    safeRec.inScope.primaryTarget,
    ...(safeRec.inScope.assets || [])
      .filter((a) => ['DOMAIN', 'URL', 'WILDCARD'].includes(a.type))
      .map((a) => String(a.identifier || '').replace(/^\*\./, '')),
  ].map(normHost).filter(Boolean));

  let oosResult = { added: [], pruned: [], total: 0, outOfScope: [] };
  if (persistOutOfScope && (safeRec.outOfScope.hosts.length || inScopeHostList.length)) {
    oosResult = persistOutOfScopeToScopeJson(safeRec.outOfScope.hosts, scopeFilePath, inScopeHostList);
  }

  /* 2. Persist in-scope assets into config/scope-targets.json and enforce */
  let scopeEnforced = false;
  let inScopeCount = 0;
  let importedEntries = [];
  if (enforceImportedScope && scopeTargets && Array.isArray(safeRec.inScope.assets) && safeRec.inScope.assets.length) {
    const entries = [];
    const seen = new Set();
    for (const a of safeRec.inScope.assets) {
      const res = scopeTargets.classify(a.identifier, a.type);
      if (!res.ok) continue;
      const entry = res.entry;
      const key = `${entry.type}|${entry.host}|${entry.path}|${entry.glob || ''}|${entry.pathGlob || ''}`;
      if (seen.has(key)) continue;
      seen.add(key);
      entry.bounty = a.bounty !== false;
      entry.severity = null;
      entry.instruction = String(a.instruction || '').slice(0, 500);
      entries.push(entry);
    }
    const scannable = entries.filter((e) => e.scannable);
    if (scannable.length) {
      const saved = scopeTargets.writeDoc({
        source: `${safeRec.platform}:${safeRec.slug}`,
        importedAt: new Date().toISOString(),
        enforced: true,
        entries,
      });
      scopeEnforced = Boolean(saved.enforced);
      inScopeCount = scannable.length;
      importedEntries = saved.entries;
    }
  }

  /* 3. Save program profile under config/programs/<slug>.json */
  let savedProgramSlug = safeRec.slug;
  if (saveProgram && programPolicyModule && typeof programPolicyModule.saveProfile === 'function') {
    const toSave = profile && typeof profile === 'object' ? { ...profile } : {
      version: 1,
      name: safeRec.programName,
      slug: safeRec.slug,
      generatedAt: new Date().toISOString(),
      assets: {
        assets: safeRec.inScope.assets.map((a) => ({ host: a.identifier, type: a.type })),
        references: [],
        primaryAsset: normHost(safeRec.scanSettings.target || safeRec.inScope.primaryTarget),
        testSite: null,
      },
      prohibitions: [],
      exclusions: safeRec.outOfScope.classes.map((id) => ({ id, label: id })),
      report: { sections: programPolicy.DEFAULT_SECTIONS.slice(), videoRequired: false, format: safeRec.platform },
      conflicts: [],
      warnings: [],
      plan: [],
      config: {
        scanOptions: safeRec.scanSettings,
        blockedTemplates: [],
        libraryScripts: safeRec.scanSettings.libraryScripts,
        libraryCount: safeRec.scanSettings.libraryScripts.length,
        reportGate: { excludedClasses: safeRec.outOfScope.classes, requirePoc: true, requireVideo: false, requiredSections: programPolicy.DEFAULT_SECTIONS.slice() },
        manualChecks: [],
      },
    };
    toSave.name = safeRec.programName;
    toSave.slug = safeRec.slug;
    toSave.platform = safeRec.platform;
    toSave.sourceUrl = safeRec.sourceUrl;
    toSave.outOfScope = safeRec.outOfScope;
    toSave.artexSettings = safeRec.artexSettings;
    const stored = programPolicyModule.saveProfile(toSave);
    if (stored && stored.ok) savedProgramSlug = stored.slug;
  }

  if (store && typeof store.audit === 'function') {
    try {
      store.audit('program.intake.applied', {
        slug: savedProgramSlug,
        platform: safeRec.platform,
        target: safeRec.scanSettings.target,
        inScopeCount,
        scopeEnforced,
        outOfScopeAdded: oosResult.added.length,
        artexFocus: safeRec.artexSettings.focus,
      });
    } catch (_) { /* best effort */ }
  }

  return {
    ok: true,
    applied: {
      programSlug: savedProgramSlug,
      programName: safeRec.programName,
      scopeEnforced,
      inScopeCount,
      importedEntries,
      outOfScopeAdded: oosResult.added,
      outOfScopePruned: oosResult.pruned || [],
      outOfScopeTotal: oosResult.total,
    },
    recommendation: safeRec,
    scanFormPatch: safeRec.scanSettings,
    artexPatch: {
      ...safeRec.artexSettings,
      programSlug: savedProgramSlug,
      programName: safeRec.programName,
      outOfScopeHosts: safeRec.outOfScope.hosts,
    },
  };
}

module.exports = {
  parseYesWeHackUrl,
  extractUrlFromText,
  parseYesWeHackProgramJson,
  fetchProgramUrl,
  buildDeterministicRecommendation,
  extractJsonBlock,
  mergeRecommendations,
  chatWithArtexIntake,
  persistOutOfScopeToScopeJson,
  applyProgramRecommendation,
  isValidHostOrWildcard,
  resolveScopePrecedence,
  filterScriptsAndCve,
};
