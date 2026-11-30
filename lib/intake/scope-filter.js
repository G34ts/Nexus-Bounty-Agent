'use strict';

/**
 * NEXUS-BOUNTY :: Program Intake — Scope Precedence & Script/CVE Filtering
 * Extracted from lib/program-intake-llm.js (Phase 3A).
 */

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');

const programPolicy = require('../program-policy');
const redactor = require('../redact');
const { DEFAULT_TEMPLATES: LIBRARY_TEMPLATES } = require('../library-stage');
const scriptRegistry = require('../scripts/registry');
const cveCatalog = require('../cve-catalog');
const hunt = require('../hunt');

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

const ROOT = path.join(__dirname, '..', '..');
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
  'api.hackerone.com',
  'bugcrowd.com',
  'www.bugcrowd.com',
  'intigriti.com',
  'www.intigriti.com',
  'app.intigriti.com',
  'api.intigriti.com',
  'immunefi.com',
  'www.immunefi.com',
  'federacy.com',
  'www.federacy.com',
  'app.federacy.com',
  'hackenproof.com',
  'www.hackenproof.com',
  'yogosha.com',
  'www.yogosha.com',
  'app.yogosha.com',
  'openbugbounty.org',
  'www.openbugbounty.org',
  'cantina.xyz',
  'www.cantina.xyz',
  'huntr.com',
  'www.huntr.com',
  'huntr.dev',
  'bugrap.io',
  'www.bugrap.io',
  'bugbase.ai',
  'www.bugbase.ai',
  'code4rena.com',
  'www.code4rena.com',
  'sherlock.xyz',
  'audits.sherlock.xyz',
  'patchstack.com',
  'www.patchstack.com',
  'synack.com',
  'platform.synack.com',
  'cobalt.io',
  'app.cobalt.io',
  'inspectiv.com',
  'app.inspectiv.com',
  'standoff365.com',
  'bugbounty.standoff365.com',
  'apps.apple.com',
  'play.google.com',
  'github.com',
  'raw.githubusercontent.com',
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

module.exports = {
  ROOT,
  DEFAULT_SCOPE_FILE,
  MAX_FETCH_BYTES,
  DEFAULT_FETCH_TIMEOUT_MS,
  MAX_REDIRECTS,
  VALID_ARTEX_FOCUSES,
  PLATFORM_HOSTS,
  DEFAULT_PROTECTED_OUT_OF_SCOPE,
  VALID_LIBRARY_CATEGORIES,
  ALL_SCRIPT_TEMPLATES,
  VALID_SCRIPT_IDS,
  VALID_CVE_FAMILIES,
  EXCLUSION_FILTER_RULES,
  SAFE_AUTH_API_SCRIPTS,
  DEFAULT_KEV_CVE_FAMILIES,
  LIBRARY_TEMPLATES,
  unique,
  clampInt,
  normHost,
  isValidHostOrWildcard,
  isValidCidr,
  ruleMatchesHost,
  isParentWildcardOfHost,
  resolveScopePrecedence,
  filterScriptsAndCve,
};
