'use strict';

/**
 * NEXUS-BOUNTY :: backend orchestrator
 * ---------------------------------------------------------------------------
 * Local-only bug bounty recon control plane. Three hard rules:
 *
 *   1. Scope firewall  - a target must pass a strict domain grammar, must not
 *                        match the out-of-scope list, and must not resolve to
 *                        a private / loopback / link-local / metadata address.
 *   2. No shell        - every child process is spawned with an argv array and
 *                        shell:false. Discovered hosts are re-validated against
 *                        a hostname grammar before they touch a command line.
 *   3. Redaction first - every byte that reaches SQLite, the log files, or the
 *                        WebSocket passes through the masking engine first.
 * ---------------------------------------------------------------------------
 */

const express = require('express');
const http = require('node:http');
const path = require('node:path');
const fs = require('node:fs');
const net = require('node:net');
const dns = require('node:dns').promises;
const crypto = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');
const { WebSocketServer, WebSocket } = require('ws');
const cors = require('cors');
const store = require('./database/db');
const hunt = require('./lib/hunt');
const checklist = require('./lib/checklist');
const waf = require('./lib/waf');
const browserSession = require('./lib/browser-session');
const browserLauncher = require('./lib/browser');
const netHarvest = require('./lib/net-harvest');
const nucleiIngest = require('./lib/nuclei-ingest');
const attackNames = require('./lib/attack-names');
const ranking = require('./lib/ranking');
const coverage = require('./lib/coverage');
const planner = require('./lib/planner');
const reportExport = require('./lib/report-export');
const { endpointHost } = require('./lib/endpoints');
const lifecycleModule = require('./lib/lifecycle');

const { familiesForTags, preflight: familyPreflight } = require('./lib/families');
const burpBridge = require('./lib/burp');
const { BurpMirror } = require('./lib/burp-mirror');
const rag = require('./lib/rag');
const writeups = require('./lib/writeups');
const programPolicy = require('./lib/program-policy');
const writeupExport = require('./lib/writeup-export');
const proofGate = require('./lib/proof-gate');
const evidenceSummary = require('./lib/evidence-summary');
const reasonCodes = require('./lib/reason-codes');
const { Budget } = require('./lib/budget');
const { DiscoveryCache } = require('./lib/js-cache');
const { HostPacer } = require('./lib/host-pacer');
const proofProvenance = require('./lib/proof-provenance');
const reproLib = require('./lib/repro');
const scanFailure = require('./lib/scan-failure');
const research = require('./lib/research');
const deviation = require('./lib/deviation');
const traits = require('./lib/traits');
const assetGraph = require('./lib/asset-graph');
const fpRules = require('./lib/fp-rules');
const preflight = require('./lib/preflight');
const challengeDetect = require('./lib/challenge-detect');
const browserEgress = require('./lib/browser-egress');
const nucleiControlMod = require('./lib/nuclei-control');
const nucleiWaf = require('./lib/nuclei-waf');
const authProfile = require('./lib/auth-profile');
const detectorPrecision = require('./lib/detector-precision');
const cveFeed = require('./lib/cve');
const kbIndex = require('./lib/kb-index');
const cveRef = require('./lib/cve-reference');
const proxyPool = require('./lib/proxy-pool');
const scopeTargets = require('./lib/scope-targets');
const scopePresets = require('./lib/scope-presets');
const cveCatalog = require('./lib/cve-catalog');
const { runProbe, FAMILIES: INJECT_FAMILIES, META: INJECT_META, SCRIPTS: FAMILY_SCRIPTS } = require('./lib/inject');
const { runProbeStage } = require('./lib/probe-stage');
const takeover = require('./lib/takeover');
const jsMine = require('./lib/js-mine');
const resume = require('./lib/resume');
const triage = require('./lib/triage');
const { runLibraryStage, DEFAULT_TEMPLATES: LIBRARY_TEMPLATES } = require('./lib/library-stage');
const reportTemplate = require('./lib/report-template');
const scriptRegistry = require('./lib/scripts/registry');
const scriptEngine = require('./lib/scripts/engine');
const scriptRoles = require('./lib/scripts/roles');

// Every audit write goes through the same masking engine as the terminal and
// the findings table - rejected input is exactly where credentials show up.
store.setSanitizer((text) => redact(text).text);

/* ========================================================================== *
 * 1. Configuration
 * ========================================================================== */

const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const LOG_DIR = process.env.NEXUS_LOG_DIR ? path.resolve(process.env.NEXUS_LOG_DIR) : path.join(ROOT, 'logs');
const DB_DIR = path.join(ROOT, 'database');

for (const dir of [PUBLIC_DIR, LOG_DIR, DB_DIR]) fs.mkdirSync(dir, { recursive: true });

const PORT = Number(process.env.PORT || process.env.NEXUS_PORT || 3000);
const BIND = process.env.NEXUS_BIND || '127.0.0.1';
const MAX_CONCURRENT_SCANS = Number(process.env.NEXUS_MAX_SCANS || 2);
/* Live-log cap per stage. This truncates the console tail and the events table,
   NOT the stage artifact: katana writes every URL to <scan>.katana.out and the
   endpoint funnel reads that file, so a crawl is complete even when the log
   stops at 20k lines. Raise NEXUS_MAX_LINES for a longer tail. */
const MAX_STAGE_LINES = Math.max(1000, Number(process.env.NEXUS_MAX_LINES || 20000));
const SCAN_TIMEOUT_MS = Number(process.env.NEXUS_SCAN_TIMEOUT_MS || 15 * 60 * 1000);
/* Safe-by-default nuclei posture: no DoS/intrusive templates, and no OAST
   callbacks to ProjectDiscovery's interactsh (that would leak target names). */
const NUCLEI_EXCLUDE_TAGS = process.env.NEXUS_NUCLEI_EXCLUDE_TAGS ?? 'intrusive,dos';
const NUCLEI_INTERACTSH = process.env.NEXUS_NUCLEI_INTERACTSH === '1';
/* nuclei's -c default of 25 cannot reach the configured rate on a slow target:
   measured against a 300 ms server it delivers ~76 rps, so a 40-endpoint scan
   of 3,393 templates needs 30 minutes and dies on the 20-minute budget. 50 gets
   ~135 rps at the same latency and keeps the rate limit reachable. */
const NUCLEI_CONCURRENCY = Number(process.env.NEXUS_NUCLEI_CONCURRENCY || 50);
/* Cloudflare (and most WAFs) block nuclei's default UA on sight. Measured on a
   real scan: `Nuclei - Open-source project` -> 403 on every request, a browser
   UA -> 200 on the same URL. That turned into 8278 "errors" out of 30603
   requests and a zero-finding report that read like a clean target.
   A browser-shaped UA is now sent to every stage; an operator-supplied
   User-Agent header still wins, because it is checked for below. */
const DEFAULT_USER_AGENT = process.env.NEXUS_USER_AGENT
  || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
/* How often a running stage reports progress (artifact line count + elapsed). */
const TICK_MS = Number(process.env.NEXUS_TICK_MS || 8000);
const RATE_LIMIT_PER_MIN = Number(process.env.NEXUS_RATE_LIMIT || 120);
const API_TOKEN = process.env.NEXUS_API_TOKEN || null;
/* ARTEX bridge: disabled unless the operator sets a dedicated token. The
   MCP surface is read-only and never starts a scan. */
const ARTEX_BRIDGE_TOKEN = process.env.ARTEX_BRIDGE_TOKEN || null;
const ARTEX_URL = process.env.ARTEX_URL || null;

/**
 * Out-of-scope guardrails.
 *
 * `*.suffix` performs a suffix match, `host` is exact-or-subdomain,
 * `*` alone blocks everything (fail closed).
 *
 * THIS LIST IS A TEMPLATE. Paste the programme's real exclusion list here
 * (and/or in config/scope.json) before pointing the agent at a target.
 */
const DEFAULT_OUT_OF_SCOPE = [
  '*.gov',
  '*.mil',
  'example.com',
  'example.net',
  'example.org',
  'localhost',
];

/** RFC1918 + loopback + link-local + CGNAT + multicast + IPv6 local ranges. */
const DEFAULT_BLOCKED_CIDRS = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '224.0.0.0/4',
  '240.0.0.0/4',
  '::1/128',
  'fc00::/7',
  'fe80::/10',
];

function loadScopeRules() {
  const rules = {
    outOfScope: [...DEFAULT_OUT_OF_SCOPE],
    blockedCidrs: [...DEFAULT_BLOCKED_CIDRS],
    /* Ranges the operator declares as their own lab. Empty by default: a
       private address is only reachable when it is named here, so the SSRF
       guard stays closed for everything else. */
    privateAllowlist: [],
  };
  const file = path.join(ROOT, 'config', 'scope.json');
  try {
    if (fs.existsSync(file)) {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (Array.isArray(parsed.outOfScope)) rules.outOfScope = parsed.outOfScope;
      if (Array.isArray(parsed.blockedCidrs)) rules.blockedCidrs = parsed.blockedCidrs;
      if (Array.isArray(parsed.privateAllowlist)) rules.privateAllowlist = parsed.privateAllowlist;
    }
  } catch (err) {
    console.warn(`[scope] config/scope.json is invalid, using defaults: ${err.message}`);
  }
  if (process.env.NEXUS_OUT_OF_SCOPE) {
    rules.outOfScope = process.env.NEXUS_OUT_OF_SCOPE.split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (process.env.NEXUS_PRIVATE_ALLOWLIST) {
    rules.privateAllowlist = process.env.NEXUS_PRIVATE_ALLOWLIST.split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return rules;
}

/**
 * Scope policy is read once at boot but re-checked against the file's mtime.
 * The 403 message tells the operator to edit config/scope.json; before this,
 * the edit was silently ignored until a restart, which is exactly the wrong
 * behaviour for a guard the operator is being asked to configure. A malformed
 * or unreadable file keeps the last good rules rather than opening up.
 */
let SCOPE = loadScopeRules();
let scopeMtime = 0;
try {
  const scopeFile = path.join(ROOT, 'config', 'scope.json');
  if (fs.existsSync(scopeFile)) scopeMtime = fs.statSync(scopeFile).mtimeMs;
} catch (_) { /* stat failure: keep the boot rules */ }

/** Re-read config/scope.json when its mtime moved. Cheap; called per check. */
function currentScope() {
  try {
    const scopeFile = path.join(ROOT, 'config', 'scope.json');
    if (!fs.existsSync(scopeFile)) return SCOPE;
    const mtime = fs.statSync(scopeFile).mtimeMs;
    if (mtime !== scopeMtime) {
      const next = loadScopeRules();
      /* Only adopt a change that yields a usable policy: a half-written file
         must not fail open. */
      if (next && Array.isArray(next.outOfScope) && Array.isArray(next.blockedCidrs)) {
        SCOPE = next;
        scopeMtime = mtime;
      }
    }
  } catch (_) { /* keep the last good policy */ }
  return SCOPE;
}

/* ========================================================================== *
 * 2. PII / credential masking engine
 * ========================================================================== */

const REDACTED = '[REDACTED]';

const REDACTION_RULES = [
  {
    name: 'authorization-header',
    re: /\b((?:proxy-)?authorization\b\s*:\s*)(?!\[REDACTED\])([^\r\n]+)/gi,
    to: '$1' + REDACTED,
  },
  {
    name: 'cookie-header',
    re: /\b((?:set-)?cookie\b\s*:\s*)(?!\[REDACTED\])([^\r\n]+)/gi,
    to: '$1' + REDACTED,
  },
  {
    name: 'bearer-token',
    re: /\b(bearer\s+)(?!\[REDACTED\])[A-Za-z0-9\-._~+/]{8,}=*/gi,
    to: '$1' + REDACTED,
  },
  {
    name: 'basic-auth',
    re: /\b(basic\s+)(?!\[REDACTED\])[A-Za-z0-9+/]{8,}=*/gi,
    to: '$1' + REDACTED,
  },
  {
    name: 'jwt',
    re: /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g,
    to: REDACTED,
  },
  {
    name: 'aws-access-key-id',
    re: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}\b/g,
    to: REDACTED,
  },
  {
    name: 'aws-secret-key',
    re: /\b(aws_secret_access_key|secret_access_key)\b(\s*[:=]\s*)["']?[A-Za-z0-9/+=]{32,}["']?/gi,
    to: '$1$2' + REDACTED,
  },
  {
    name: 'github-token',
    re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
    to: REDACTED,
  },
  {
    name: 'slack-token',
    re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g,
    to: REDACTED,
  },
  {
    name: 'url-userinfo',
    re: /\b([a-z][a-z0-9+.-]*:\/\/)[^/\s:@]+:[^/\s@]+@/gi,
    to: '$1' + REDACTED + '@',
  },
  {
    name: 'presigned-url',
    re: /\b(X-Amz-(?:Signature|Credential|Security-Token)|X-Goog-(?:Signature|Credential)|sig|signature)=([^&\s"'<>]{6,})/gi,
    to: '$1=' + REDACTED,
  },
  {
    name: 'secret-kv',
    re: /\b(api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|secret|password|passwd|pwd|session[_-]?id|session|csrf[_-]?token|jwt|token|sig|signature|auth|x-api-key|x-auth-token|x-amz-security-token)\b(\s*["']?\s*[:=]\s*["']?|%3D)(?!\[REDACTED\])[^&\s"'<>,;]{3,}/gi,
    to: '$1$2' + REDACTED,
  },
  {
    name: 'private-key-block',
    re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    to: '[REDACTED PRIVATE KEY]',
  },
  {
    name: 'credit-card',
    re: /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b/g,
    to: '[REDACTED-PAN]',
  },
];

/**
 * Mask credentials in an arbitrary string.
 * @param {unknown} input
 * @returns {{ text: string, hits: string[] }}
 */
function redact(input) {
  if (input === null || input === undefined) return { text: '', hits: [] };
  let text = typeof input === 'string' ? input : String(input);
  const hits = [];
  for (const rule of REDACTION_RULES) {
    let matched = false;
    text = text.replace(rule.re, (...args) => {
      matched = true;
      // String.replace with a function: rebuild using the $n template.
      const captures = args.slice(0, -2);
      return rule.to.replace(/\$(\d)/g, (_, n) => captures[Number(n)] ?? '');
    });
    if (matched) hits.push(rule.name);
  }
  return { text, hits };
}

/** Convenience: redact and keep only the text. */
const clean = (s) => redact(s).text;

/**
 * Parse a `?limit=` query value.
 *
 * Anything non-numeric becomes the fallback instead of reaching SQLite: binding
 * NaN throws "datatype mismatch" and turns a malformed client request into a
 * 500. Negative and oversized values clamp to [1, max] so a query can never
 * ask for an unbounded result set by accident.
 */
function queryLimit(value, fallback, max = 1000) {
  const n = Number.parseInt(String(value ?? ''), 10);
  if (!Number.isFinite(n) || n < 1) return fallback;
  return Math.min(n, max);
}

/* Express params and query values arrive as strings. `Number('abc')` is NaN and
   `Number('1.5')` is a float; both used to reach SQLite, producing a 404 (or a
   datatype mismatch) instead of a validation error. */
function parsePositiveInt(value) {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : null;
}

/* ========================================================================== *
 * 3. Scope firewall
 * ========================================================================== */

const DOMAIN_RE = /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^[a-z]{2,63}$/;
const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/**
 * Strict target grammar. Rejects anything that could be mistaken for a shell
 * token, flag, URL, or path: `; | & $ ` ( ) < > space \n ' " *` and friends
 * simply cannot appear in a valid label.
 */
function validateDomain(raw) {
  if (typeof raw !== 'string') return { ok: false, reason: 'target must be a string' };
  const input = raw.trim().toLowerCase();

  if (input.length === 0) return { ok: false, reason: 'target is empty' };
  if (input.length > 253) return { ok: false, reason: 'target exceeds 253 characters' };
  if (input.includes('..')) return { ok: false, reason: 'target contains an empty label' };
  if (input.startsWith('*') || input.includes('*')) {
    return { ok: false, reason: 'wildcards are not accepted - submit the apex domain' };
  }
  if (/[/\\:@?#%\s]/.test(input)) {
    return { ok: false, reason: 'target must be a bare hostname (no scheme, port, path or spaces)' };
  }
  /* A bare IPv4 literal is a valid target for a lab host (DVWA on the LAN).
       The SSRF guard still decides whether it may actually be scanned. */
    if (net.isIPv4(input)) {
      return { ok: true, domain: input, isIp: true };
    }

    if (!DOMAIN_RE.test(input)) {
      return { ok: false, reason: 'target fails domain regex ^[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}$' };
    }

  const labels = input.split('.');
  for (const label of labels) {
    if (!LABEL_RE.test(label)) {
      return { ok: false, reason: `invalid label "${label}" (RFC1035)` };
    }
  }
  const tld = labels[labels.length - 1];
  if (!TLD_RE.test(tld)) return { ok: false, reason: 'invalid top level domain' };
  if (labels.length < 2) return { ok: false, reason: 'target must be a fully qualified domain' };

  return { ok: true, domain: input };
}

/**
 * Scan targets are richer than scope targets.
 *
 *   client.example                     host
 *   client.example:8443                host + port
 *   https://client.example:8443/admin  scheme + host + port + path
 *
 * The scope unit stays the hostname (that is what subfinder enumerates and
 * what the allow-list vets), while port/path become seeds so httpx and katana
 * actually probe the service the operator named. Anything that is not plain
 * host/host:port/http(s) URL is rejected with a reason the UI can show.
 */
function parseScanTarget(raw) {
  if (typeof raw !== 'string') return { ok: false, reason: 'target must be a string' };
  let input = raw.trim();
  if (!input) return { ok: false, reason: 'target is empty' };
  if (input.length > 2048) return { ok: false, reason: 'target exceeds 2048 characters' };
  if (/[\s\\'"]/.test(input)) return { ok: false, reason: 'target contains whitespace or quotes' };
  if (input.includes('*')) return { ok: false, reason: 'wildcards are not accepted - submit the apex domain' };
  if (input.includes('@')) return { ok: false, reason: 'credentials in a URL are not accepted' };

  let scheme = '';
  let rest = input;

  const schemeMatch = rest.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (schemeMatch) {
    scheme = schemeMatch[1].toLowerCase();
    if (scheme !== 'http' && scheme !== 'https') {
      return { ok: false, reason: `scheme "${scheme}" is not supported - use http or https` };
    }
    rest = rest.slice(schemeMatch[0].length);
  }

  const hashAt = rest.indexOf('#');
  if (hashAt >= 0) rest = rest.slice(0, hashAt);

  let authority = rest;
  let pathPart = '';
  const slashAt = rest.indexOf('/');
  if (slashAt >= 0) {
    authority = rest.slice(0, slashAt);
    pathPart = rest.slice(slashAt);
  }

  let host = authority;
  let port = '';
  const portMatch = authority.match(/^(.+):(\d{1,5})$/);
  if (portMatch) {
    host = portMatch[1];
    port = portMatch[2];
  } else if (authority.includes(':')) {
    return { ok: false, reason: 'target must be a host, host:port or an http(s) URL' };
  }

  const grammar = validateDomain(host);
  if (!grammar.ok) return { ok: false, reason: grammar.reason };

  if (port) {
    const numeric = Number(port);
    if (!Number.isInteger(numeric) || numeric < 1 || numeric > 65535) {
      return { ok: false, reason: 'port must be a number between 1 and 65535' };
    }
    port = String(numeric);
  }

  if (pathPart && (pathPart.includes('..') || /[\u0000-\u001f]/.test(pathPart))) {
    return { ok: false, reason: 'path contains a traversal sequence or control character' };
  }

  const authorityOut = port ? `${grammar.domain}:${port}` : grammar.domain;
  const seeds = [];
  if (scheme) {
    seeds.push(`${scheme}://${authorityOut}${pathPart}`);
  } else {
    seeds.push(`https://${authorityOut}${pathPart}`);
    seeds.push(`http://${authorityOut}${pathPart}`);
  }

  return {
    ok: true,
    host: grammar.domain,
    port: port || '',
    scheme: scheme || null,
    path: pathPart || '',
    seeds: [...new Set(seeds)],
  };
}

/** Is `host` inside `apex` (apex itself or a subdomain)? */
function inApexScope(host, apex) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  const a = String(apex || '').toLowerCase();
  return h === a || h.endsWith(`.${a}`);
}

/** Match a host against the out-of-scope list. */
function isOutOfScope(domain, list = currentScope().outOfScope) {
  const d = String(domain || '').toLowerCase();
  for (const rawEntry of list) {
    const entry = String(rawEntry || '').trim().toLowerCase();
    if (!entry) continue;
    if (entry === '*') return true;
    if (entry.startsWith('*.')) {
      const suffix = entry.slice(2);
      if (d === suffix || d.endsWith(`.${suffix}`)) return true;
    } else if (d === entry || d.endsWith(`.${entry}`)) {
      return true;
    }
  }
  return false;
}

function ipv4ToInt(ip) {
  return ip.split('.').reduce((acc, octet) => ((acc << 8) + Number(octet)) >>> 0, 0);
}

function cidrContains(ip, cidr) {
  const [base, bitsRaw] = String(cidr).split('/');
  const bits = Number(bitsRaw);
  if (!Number.isInteger(bits)) return false;

  if (net.isIPv4(ip) && net.isIPv4(base)) {
    if (bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return ((ipv4ToInt(ip) & mask) >>> 0) === ((ipv4ToInt(base) & mask) >>> 0);
  }

  if (net.isIPv6(ip) && net.isIPv6(base)) {
    // No BigInt-free prefix compare for v6: normalise through a 128-bit buffer.
    const toBuf = (addr) => {
      const sections = addr.split('::');
      const head = sections[0] ? sections[0].split(':') : [];
      const tail = sections[1] ? sections[1].split(':') : [];
      const fill = 8 - head.length - tail.length;
      const groups = [...head, ...Array(Math.max(fill, 0)).fill('0'), ...tail];
      const buf = Buffer.alloc(16);
      groups.forEach((g, i) => buf.writeUInt16BE(parseInt(g || '0', 16) & 0xffff, i * 2));
      return buf;
    };
    try {
      const a = toBuf(ip);
      const b = toBuf(base);
      const full = Math.floor(bits / 8);
      const rem = bits % 8;
      if (a.subarray(0, full).compare(b.subarray(0, full)) !== 0) return false;
      if (rem === 0) return true;
      const mask = 0xff << (8 - rem);
      return (a[full] & mask) === (b[full] & mask);
    } catch (_) {
      return false;
    }
  }

  return false;
}

function isBlockedAddress(address) {
  if (!address) return true;
  if (net.isIPv4(address)) return currentScope().blockedCidrs.some((c) => cidrContains(address, c));
  if (net.isIPv6(address)) {
    const lower = address.toLowerCase();
    const mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isBlockedAddress(mapped[1]);
    return currentScope().blockedCidrs.some((c) => cidrContains(lower, c));
  }
  return true;
}

/**
 * Resolve a hostname and fail closed if *any* answer is a non-public address.
 * NXDOMAIN is not fatal (there is simply nothing to scan) but private answers
 * are a hard stop: that is an SSRF attempt against the operator's own network.
 */
async function assertPublicHost(host, extraCidrs = []) {
  const addresses = [];
  try {
    const records = await dns.lookup(host, { all: true, verbatim: true });
    for (const r of records) addresses.push(r.address);
  } catch (err) {
    return {
      ok: true,
      resolved: false,
      addresses,
      warning: `DNS resolution failed (${err.code || err.message}) - proceeding, host may not exist`,
    };
  }

  const inPrivateAllowlist = (address) =>
    (currentScope().privateAllowlist || []).some((cidr) => cidrContains(address, cidr));

  for (const address of addresses) {
    /* An operator-declared lab range is the one exception to the SSRF guard. */
    if (inPrivateAllowlist(address)) continue;
    if (isBlockedAddress(address)) {
      return {
        ok: false,
        resolved: true,
        addresses,
        reason: `target resolves to non-public address ${address} (SSRF guard)`,
      };
    }
    for (const cidr of extraCidrs) {
      if (cidrContains(address, cidr)) {
        return {
          ok: false,
          resolved: true,
          addresses,
          reason: `target resolves into target blacklist CIDR ${cidr}`,
        };
      }
    }
  }

  return { ok: true, resolved: true, addresses };
}

/**
 * Full pre-flight for a target submission: grammar -> policy -> DNS.
 * Returns a normalised record or a machine-readable rejection.
 */
async function vetTarget(rawTarget, opts = {}) {
  const grammar = validateDomain(rawTarget);
  if (!grammar.ok) return { ok: false, code: 'INVALID_TARGET', reason: grammar.reason };

  const domain = grammar.domain;

  /* A private IP literal is only scannable when the operator named its range in
     config/scope.json -> privateAllowlist. Everything else keeps the SSRF guard. */
  if (grammar.isIp) {
    const allowed = (currentScope().privateAllowlist || []).some((cidr) => cidrContains(domain, cidr));
    if (!allowed && isBlockedAddress(domain)) {
      return {
        ok: false,
        code: 'PRIVATE_IP_NOT_ALLOWED',
        reason: `${domain} is a private address. Add the range to privateAllowlist in config/scope.json to scan your own lab.`,
      };
    }
  }

  if (isOutOfScope(domain)) {
    return { ok: false, code: 'OUT_OF_SCOPE', reason: `${domain} matches the out-of-scope list` };
  }

  /* An imported program list is authoritative when enforcement is on: a target
     that is not on it is rejected here, before any tool starts. */
  const imported = scopeTargets.allows(opts.url || domain);
  if (!imported.ok) {
    return { ok: false, code: 'NOT_IN_IMPORTED_SCOPE', reason: `${imported.reason} (config/scope-targets.json)` };
  }

  const stored = opts.targetRecord || store.getTargetByDomain(domain);
  const extraCidrs = [];
  if (stored?.blacklist_cidrs) {
    try {
      const parsed = JSON.parse(stored.blacklist_cidrs);
      if (Array.isArray(parsed)) extraCidrs.push(...parsed.filter((c) => typeof c === 'string'));
    } catch (_) {
      /* malformed row: ignore */
    }
  }

  const dnsCheck = await assertPublicHost(domain, extraCidrs);
  if (!dnsCheck.ok) {
    return { ok: false, code: 'BLOCKED_ADDRESS', reason: dnsCheck.reason, addresses: dnsCheck.addresses };
  }

  return {
    ok: true,
    domain,
    target: stored || null,
    addresses: dnsCheck.addresses,
    warning: dnsCheck.warning || null,
  };
}

/** Re-validate a discovered host before it is handed to the next tool. */
/**
 * Lab apps often emit absolute links pointing at localhost (DVWA bakes its
 * BASE_URL in). When the target is an IP on the allowlist, those links are the
 * same service under a different name — rewrite to the target so the crawl can
 * continue, then let the normal scope check decide.
 */
function rewriteLabAlias(url, apex) {
  if (!net.isIPv4(String(apex || ''))) return url;
  return String(url).replace(/\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?=[:/]|$)/i, `//${apex}`);
}

function validateDiscoveredHost(host, apex, exactHost = null) {
  const h = String(host || '').trim().toLowerCase();
  /* Exact mode: one host, nothing else. Checked before the apex rule so the
     rejection says why instead of "escapes apex scope". */
  if (exactHost && h !== String(exactHost).toLowerCase()) {
    return { ok: false, reason: `host is outside exact scope ${exactHost}` };
  }
  const apexIsIp = net.isIPv4(String(apex || ''));
  if (net.isIPv4(h) || apexIsIp) {
    if (h !== String(apex || '').toLowerCase()) {
      return { ok: false, reason: `host escapes apex scope ${apex}` };
    }
    if (isOutOfScope(h)) return { ok: false, reason: 'host matches out-of-scope list' };
    return { ok: true, host: h };
  }
  if (!HOST_RE.test(h)) return { ok: false, reason: 'host fails hostname grammar' };
  if (!inApexScope(h, apex)) return { ok: false, reason: `host escapes apex scope ${apex}` };
  if (isOutOfScope(h)) return { ok: false, reason: 'host matches out-of-scope list' };
  return { ok: true, host: h };
}

/**
 * Regex for katana's `-cs` (crawl scope), derived from the same apex the JS
 * validator uses so the two can never disagree about what is in scope.
 *
 * Anchored on the start of the authority so `evil-nmap.org` and
 * `nmap.org.attacker.tld` do not match, and it is escaped because an apex is
 * operator input. Matches the apex itself or any subdomain.
 */
function katanaScopeRegex(apex) {
  const host = String(apex || '').trim().toLowerCase();
  if (!host) return '^$';
  /* Only '.' is regex-significant: validateTarget already guarantees the apex
     is [a-z0-9.-], so no other metacharacter can reach this pattern. */
  const dotted = host.split('.').join('\.');
  /* IPv4 targets are crawled by literal address - matching only that address
     keeps the crawler from wandering onto the rest of the /24. */
  if (net.isIPv4(host)) return '^https?://' + dotted + '(?::[0-9]+)?(?:/|$)';
  return '^https?://([a-z0-9-]+\\.)*' + dotted + '(?::[0-9]+)?(?:/|$)';
}

/* ========================================================================== *
 * 4. Child-process manager + emergency kill switch
 * ========================================================================== */

/** scanId -> { child, pid, stage, startedAt, status, killed, lines, buffers } */
const activeScans = new Map();
const toolCache = new Map();
let toolsConfigCache = null;

/**
 * config/tools.json lets you pin absolute binaries without editing PATH:
 *   { "subfinder": "C:/tools/subfinder.exe", "httpx": "...", "nuclei": "..." }
 * Precedence: NEXUS_BIN_* env var > config/tools.json > PATH lookup.
 */
function toolConfig() {
  if (toolsConfigCache) return toolsConfigCache;
  toolsConfigCache = {};
  try {
    const file = path.join(ROOT, 'config', 'tools.json');
    if (fs.existsSync(file)) {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (parsed && typeof parsed === 'object') toolsConfigCache = parsed;
    }
  } catch (err) {
    console.warn(`[tools] config/tools.json is invalid: ${err.message}`);
  }
  return toolsConfigCache;
}

function resolveTool(name) {
  if (toolCache.has(name)) return toolCache.get(name);
  const result = discoverTool(name);
  toolCache.set(name, result);
  return result;
}

function discoverTool(name) {
  const envKey = `NEXUS_BIN_${name.toUpperCase()}`;
  const fromEnv = process.env[envKey];
  const configured = typeof fromEnv === 'string' && fromEnv ? fromEnv : toolConfig()[name];
  const source = fromEnv ? envKey : 'config/tools.json';

  if (configured !== undefined && configured !== null && configured !== '') {
    if (typeof configured !== 'string') {
      return { ok: false, reason: `${source} entry for ${name} must be a string` };
    }
    const resolved = path.isAbsolute(configured) ? configured : path.join(ROOT, configured);
    if (!fs.existsSync(resolved)) {
      return { ok: false, reason: `${source} points at a missing file: ${resolved}` };
    }
    const inMocks = resolved.replace(/\\/g, '/').includes('/tests/mocks/');
    if (inMocks && process.env.NEXUS_ALLOW_MOCK_TOOLS !== '1') {
      return { ok: false, reason: 'mock tool refused: set NEXUS_ALLOW_MOCK_TOOLS=1 for local tests only' };
    }
    const isJs = /\.(c|m)?js$/i.test(resolved);
    const spec = {
      ok: true,
      cmd: isJs ? process.execPath : resolved,
      baseArgs: isJs ? [resolved] : [],
      label: name,
      version: null,
      source,
    };
    if (inMocks) return spec;
    const identity = toolIdentity(spec.cmd, name);
    return identity.ok ? { ...spec, version: identity.version } : { ok: false, reason: identity.detail };
  }

  const probe = spawnSync(process.platform === 'win32' ? 'where' : 'which', [name], {
    encoding: 'utf8',
    windowsHide: true,
  });
  if (probe.status === 0 && String(probe.stdout || '').trim()) {
    const binary = String(probe.stdout).split(/\r?\n/)[0].trim();
    const identity = toolIdentity(binary, name);
    return identity.ok
      ? { ok: true, cmd: binary, baseArgs: [], label: name, version: identity.version, source: 'PATH' }
      : { ok: false, reason: identity.detail };
  }
  return { ok: false, reason: `${name} is not installed or not on PATH` };
}

/**
 * `httpx` is also the name of a popular Python HTTP client, so a bare PATH hit
 * is not proof that we found ProjectDiscovery's scanner. Every binary must
 * answer `-version` with a version banner and must not print usage text.
 * Set NEXUS_SKIP_TOOL_IDENTITY=1 only if you know why you need to.
 */
function toolIdentity(binary, name) {
  if (process.env.NEXUS_SKIP_TOOL_IDENTITY === '1') return { ok: true, version: null };

  const probe = spawnSync(binary, ['-version'], {
    encoding: 'utf8',
    timeout: 10000,
    windowsHide: true,
  });
  if (probe.error) {
    return { ok: false, detail: `${name}: could not run -version (${probe.error.code || probe.error.message})` };
  }
  const text = `${probe.stdout || ''}\n${probe.stderr || ''}`;

  // argparse-style CLIs (the Python httpx) answer with a usage dump, not a version.
  if (/^\s*usage:/im.test(text) || /no such option/i.test(text)) {
    return { ok: false, detail: `${binary} is not a ${name} CLI (prints usage, not a version banner)` };
  }

  const match =
    text.match(/(?:current|engine)?\s*version[:\s]+v?(\d+\.\d+(?:\.\d+)?)/i) ||
    text.match(/\bv(\d+\.\d+\.\d+)\b/);

  if (!match) {
    const first = text.split(/\r?\n/).map((l) => l.trim()).find(Boolean) || 'no output';
    return {
      ok: false,
      detail: `${binary} is not ProjectDiscovery ${name} (reports: "${first.slice(0, 90)}")`,
    };
  }
  return { ok: true, version: `v${match[1]}` };
}

const TOOLCHAIN = [
  { name: 'subfinder', role: 'subdomain enumeration' },
  { name: 'dnsx', role: 'DNS resolution filter' },
  { name: 'httpx', role: 'live HTTP probe' },
  { name: 'katana', role: 'crawl / endpoint discovery' },
  { name: 'nuclei', role: 'template scanning' },
];

function toolReport() {
  return TOOLCHAIN.map((entry) => {
    const r = resolveTool(entry.name);
    return {
      tool: entry.name,
      role: entry.role,
      available: r.ok,
      version: r.version || null,
      detail: r.ok ? `${r.cmd}${r.version ? ` (${r.version})` : ''}` : r.reason,
    };
  });
}

/**
 * Kill a process *tree*.
 * POSIX: children are spawned detached => own process group => kill(-pid).
 * Windows: taskkill /T /F is the only reliable way to reap grandchildren.
 */
function killTree(pid, signal = 'SIGKILL') {
  if (!pid || pid <= 0) return false;
  try {
    if (process.platform === 'win32') {
      const res = spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], {
        windowsHide: true,
        encoding: 'utf8',
      });
      return res.status === 0;
    }
    try {
      process.kill(-pid, signal);
      return true;
    } catch (_) {
      process.kill(pid, signal);
      return true;
    }
  } catch (err) {
    console.error(`[proc] failed to kill pid ${pid}: ${err.message}`);
    return false;
  }
}

/* ========================================================================== *
 * 5. WebSocket hub ( /ws/terminal )
 * ========================================================================== */

const server = http.createServer();
const app = express();
server.on('request', app);

/**
 * A bare "port already in use" is useless when the usual cause is a previous
 * `npm start` still running on this same host. Ask the listener who it is:
 * if it answers our health endpoint it is a NEXUS instance the operator can
 * simply use, and the fix is to open it or stop that exact PID - not to pick
 * a random port and end up with two databases and two scan queues.
 */
function explainPortConflict(port) {
  const lines = [];
  let pid = null;
  try {
    const netstat = spawnSync('netstat', ['-ano'], { encoding: 'utf8', windowsHide: true });
    const row = String(netstat.stdout || '').split(/\r?\n/)
      .find((l) => new RegExp(`:${port}\\s+.*LISTENING`, 'i').test(l));
    if (row) pid = (row.trim().split(/\s+/) || []).pop() || null;
  } catch (_) {}

  if (pid) {
    let image = 'unknown process';
    try {
      const tl = spawnSync('tasklist', ['/FI', `PID eq ${pid}`, '/FO', 'CSV', '/NH'], {
        encoding: 'utf8',
        windowsHide: true,
      });
      const m = String(tl.stdout || '').match(/^"([^"]+)"/);
      if (m) image = m[1];
    } catch (_) {}
    lines.push(`[fatal] port ${port} is held by PID ${pid} (${image})`);
    lines.push(`        stop it:  taskkill -PID ${pid} -F`);
  } else {
    lines.push(`[fatal] port ${port} is already in use (holder not resolvable without elevation)`);
    lines.push(`        find it:  netstat -ano | findstr :${port}`);
  }

  /* An existing NEXUS on the port is the common case and it is not an error
     condition - it is the app the operator wanted. Say so instead of making
     them guess, and never suggest a second port: two ports means two
     databases and two scan queues. */
  try {
      /* Three outcomes matter and they must not be conflated: nothing listening
         (NONE), an HTTP server that is not us (HTTP), or our own instance
         (NEXUS). A foreign server can answer 200 with a non-JSON body, so the
         verdict keys off "did we get a response", never off parse success. */
      const probeScript =
        "const h=require('http');const r=h.get({host:'127.0.0.1',port:" +
        JSON.stringify(String(port)) +
        ",path:'/api/health',timeout:1500},(s)=>{let b='';s.on('data',d=>b+=d);s.on('end',()=>{let j=null;try{j=JSON.parse(b)}catch(_){}process.stdout.write(j&&j.service==='nexus-bounty-agent'?'NEXUS':'HTTP')})});r.on('error',()=>process.stdout.write('NONE'));r.on('timeout',()=>{r.destroy();process.stdout.write('NONE')})";
      const probe = spawnSync(process.execPath, ['-e', probeScript], {
        encoding: 'utf8',
        timeout: 5000,
        windowsHide: true,
      });
      const verdict = String(probe.stdout || '').trim();
      if (verdict === 'NEXUS') {
        lines.push('');
        lines.push(`        that listener IS this app: http://localhost:${port}`);
        lines.push('        it is already serving - nothing to fix, just use it.');
        lines.push(`        restart it only if you changed code:  taskkill -PID ${pid} -F`);
      } else if (verdict === 'HTTP') {
        lines.push('');
        lines.push('        that listener answers HTTP but is not NEXUS - a different service owns the port.');
        lines.push(`        move this app instead:  PORT=${port + 1} npm start`);
      }
    } catch (_) {}

  return lines.join('\n');
}

const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });

// A listen error is emitted on the WebSocketServer instance as well; without a
// listener Node treats it as an unhandled 'error' event and hard-crashes.
wss.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error(explainPortConflict(PORT));
    process.exit(1);
  }
  console.error(`[ws] ${err.message}`);
});

/**
 * WebSocket upgrades are invisible to Express middleware, so CORS and the token
 * gate never ran on them. Both are enforced here instead:
 *   - browsers must come from the console's exact origin (no other localhost port)
 *   - when NEXUS_API_TOKEN is set, the client must present ?token=...
 *   - non-browser clients without an Origin header are allowed (they are not CSRF-able)
 *   - nothing is subscribed until the client explicitly asks
 */
const ALLOWED_ORIGIN_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

function originAllowed(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    const url = new URL(origin);
    const hostOk = ALLOWED_ORIGIN_HOSTS.has(url.hostname) || url.hostname === BIND;
    return hostOk && url.protocol === 'http:' && (url.port || '80') === String(PORT);
  } catch (_) {
    return false;
  }
}

function rejectUpgrade(socket, code, message) {
  const body = JSON.stringify({ ok: false, error: message });
  socket.write(
    `HTTP/1.1 ${code} ${message}\r\n` +
      'Connection: close\r\n' +
      'Content-Type: application/json\r\n' +
      `Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`
  );
  socket.destroy();
}

server.on('upgrade', (req, socket, head) => {
  let url;
  try {
    url = new URL(req.url, 'http://localhost');
  } catch (_) {
    return rejectUpgrade(socket, 400, 'Bad Request');
  }
  if (url.pathname !== '/ws/terminal') return rejectUpgrade(socket, 404, 'Not Found');
  if (!originAllowed(req)) return rejectUpgrade(socket, 403, 'Forbidden');

  if (API_TOKEN) {
    const supplied = url.searchParams.get('token') || '';
    const a = Buffer.from(supplied);
    const b = Buffer.from(API_TOKEN);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return rejectUpgrade(socket, 401, 'Unauthorized');
    }
  }

  wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
});

/** client -> Set of scanIds it subscribes to ('*' = firehose) */
const subscriptions = new WeakMap();

function broadcast(scanId, payload) {
  const frame = JSON.stringify(payload);
  for (const client of wss.clients) {
    if (client.readyState !== WebSocket.OPEN) continue;
    const subs = subscriptions.get(client);
    if (!subs) continue;
    if (subs.has('*') || subs.has(scanId)) client.send(frame);
  }
}

/**
 * One frame per tool state change. The console needs a row per binary from the
 * first second of a scan, not just whatever nuclei happens to report, so the
 * runner announces pending/running/done/skipped/failed for every stage.
 */
const STAGE_ORDER = ['subfinder', 'dnsx', 'httpx', 'katana', 'script', 'nuclei'];

function stageState(scanId, stage, state, extra = {}) {
  broadcast(scanId, {
    type: 'stage-state',
    scanId,
    stage,
    data: { stage, state, ...extra },
    ts: new Date().toISOString(),
  });
}

wss.on('connection', (socket, req) => {
  subscriptions.set(socket, new Set());
  socket.isAlive = true;
  socket.on('pong', () => {
    socket.isAlive = true;
  });

  socket.send(
    JSON.stringify({
      type: 'hello',
      data: 'NEXUS-BOUNTY terminal channel online',
      scans: [...activeScans.keys()],
      ts: new Date().toISOString(),
    })
  );

  socket.on('message', (raw) => {
    let msg;
    try {
      msg = JSON.parse(String(raw));
    } catch (_) {
      return socket.send(JSON.stringify({ type: 'error', data: 'malformed frame' }));
    }
    if (msg.type === 'subscribe' && typeof msg.scanId === 'string') {
      const subs = subscriptions.get(socket);
      if (msg.scanId === '*') subs.add('*');
      else subs.add(msg.scanId.slice(0, 64));
      socket.send(JSON.stringify({ type: 'subscribed', scanId: msg.scanId }));
      /* "families" is broadcast once at scan start. A console opened mid-run
         never saw it, so hand the armed set to any late subscriber. */
      const running = activeScans.get(msg.scanId);
      if (running) {
        socket.send(JSON.stringify({
          type: 'families',
          scanId: msg.scanId,
          data: {
            armed: running.families || [],
            tags: String(running.options?.includeTags || '').split(',').map((t) => t.trim()).filter(Boolean),
          },
          ts: new Date().toISOString(),
        }));
      }
    }
    if (msg.type === 'unsubscribe' && typeof msg.scanId === 'string') {
      subscriptions.get(socket)?.delete(msg.scanId);
    }
    if (msg.type === 'ping') socket.send(JSON.stringify({ type: 'pong', ts: Date.now() }));
  });

  socket.on('error', () => {});
});

const heartbeat = setInterval(() => {
  for (const socket of wss.clients) {
    if (socket.isAlive === false) {
      socket.terminate();
      continue;
    }
    socket.isAlive = false;
    try {
      socket.ping();
    } catch (_) {}
  }
}, 30000);
heartbeat.unref();

/* ========================================================================== *
 * 6. Scan pipeline
 * ========================================================================== */

const SEVERITY_MAP = {
  critical: 'Critical',
  high: 'High',
  medium: 'Med',
  med: 'Med',
  low: 'Low',
  info: 'Low',
  informational: 'Low',
  unknown: 'Low',
};

function newScanId() {
  return `scan_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`;
}

function scanLogPath(scanId, name) {
  return path.join(LOG_DIR, `${scanId}.${name}.log`);
}

function attachLineReader(stream, onLine) {
  let buf = '';
  stream.setEncoding('utf8');
  stream.on('data', (chunk) => {
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx).replace(/\r$/, '');
      buf = buf.slice(idx + 1);
      onLine(line);
    }
    if (buf.length > 1_000_000) {
      onLine(buf.slice(0, 1000));
      buf = '';
    }
  });
  stream.on('end', () => {
    if (buf.trim()) onLine(buf.replace(/\r$/, ''));
    buf = '';
  });
}

/**
 * Run one CLI stage. Resolves with { code, killed, lines }.
 * Never uses a shell; argv comes from validated values only.
 */
function runStage(scan, stage, cmd, args, options = {}) {
  return new Promise((resolve) => {
    const logStream = fs.createWriteStream(scanLogPath(scan.id, stage), { flags: 'a' });
    const stageStartedAt = Date.now();
    const timeoutMs = options.timeoutMs || scan.timeoutMs || SCAN_TIMEOUT_MS;
    const stderrTail = [];
    let lineCount = 0;
    /* Set when this stage stopped on its own share of the budget rather than
       on a real scan-wide overrun; carried into the result for the diagnosis. */
    let stageShareExpired = false;

    const child = spawn(cmd, args, {
      cwd: ROOT,
      shell: false,
      windowsHide: true,
      detached: process.platform !== 'win32',
      env: {
        ...process.env,
        NO_COLOR: '1',
        // Keep tool output machine-parsable and stop tools from phoning home
        // with scan metadata beyond what the programme allows.
        SUBFINDER_CONFIG: process.env.SUBFINDER_CONFIG || '',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    scan.child = child;
    scan.pid = child.pid;
    scan.stage = stage;
    scan.startedAt = scan.startedAt || Date.now();

    const fwd = (value) => String(value).split('\\').join('/');
    const rootFwd = fwd(ROOT);
    const logFwd = fwd(LOG_DIR);
    const displayArgs = args.map((arg, index) => {
      let shown = fwd(arg);
      shown = shown.split(`${logFwd}/`).join('logs/');
      shown = shown.split(`${rootFwd}/`).join('');
      if (index > 0 && args[index - 1] === '-H') {
        const colon = shown.indexOf(':');
        shown = colon > 0 ? `${shown.slice(0, colon)}: [REDACTED]` : '[REDACTED]';
      }
      return shown;
    });
    const startFrame = {
      type: 'stage',
      scanId: scan.id,
      stage,
      data: `$ ${[path.basename(cmd).replace(/\.exe$/i, ''), ...displayArgs].join(' ')}`,
      ts: new Date().toISOString(),
    };
    broadcast(scan.id, startFrame);
    stageState(scan.id, stage, 'running', { startedAt: stageStartedAt, unit: options.unit || 'result(s)' });
    store.setScanStage(scan.id, stage);

    const pending = [];
    let flushTimer = null;
    const flush = () => {
      if (!pending.length) return;
      store.addEvents(scan.id, stage, pending.splice(0, pending.length));
    };
    flushTimer = setInterval(flush, 400);

    /* Last -stats-json frame: the only durable record of how far nuclei got. */
    let lastStats = null;

    const emit = (stream, rawLine) => {
      /* nuclei -stats-json is telemetry, not output: decode it into a live
         progress frame instead of letting it flood Raw, and keep it out of
         stderrTail so the diagnosis still sees the real error. */
      if (stream === 'stderr' && stage === 'nuclei') {
        const stats = parseNucleiStats(rawLine);
        if (stats) {
          lastStats = stats;
          broadcast(scan.id, {
            type: 'stage-progress',
            scanId: scan.id,
            stage,
            data: {
              ...stats,
              text: `[nexus] nuclei · ${stats.percent}% · ${stats.requests} request(s) · ${stats.rps}/s · ${stats.matched} matched · ${stats.errors} error(s)`,
            },
            ts: new Date().toISOString(),
          });
          return;
        }
      }

      if (lineCount >= MAX_STAGE_LINES) {
        if (lineCount === MAX_STAGE_LINES) {
          lineCount += 1;
          const notice = `[nexus] live log capped at ${MAX_STAGE_LINES} lines - the stage artifact on disk is complete (NEXUS_MAX_LINES raises the cap)`;
          broadcast(scan.id, { type: 'log', scanId: scan.id, stage, data: notice, ts: new Date().toISOString() });
          /* A reload must not lose the one line that explains why the live log
             stopped. Persist it like any other operator notice. */
          try { store.addEvents(scan.id, stage, [{ stream: 'operator', line: notice }]); } catch (_) { /* history best effort */ }
        }
        return;
      }
      lineCount += 1;

      const { text, hits } = redact(stripAnsi(rawLine));
      if (stream === 'stderr') {
        stderrTail.push(text);
        if (stderrTail.length > 8) stderrTail.shift();
      }
      logStream.write(`${text}\n`);
      pending.push({ stream, line: text.slice(0, 4000) });
      if (pending.length >= 100) flush();

      const frame = {
        type: 'log',
        scanId: scan.id,
        stage,
        stream,
        raw: !text.startsWith('[nexus]'),
        data: text.slice(0, 4000),
        ts: new Date().toISOString(),
      };
      if (hits.length) frame.redacted = [...new Set(hits)];
      broadcast(scan.id, frame);
      scan.onLine?.(stage, stream, text);
    };

    attachLineReader(child.stdout, (line) => emit('stdout', line));
    attachLineReader(child.stderr, (line) => emit('stderr', line));

    /* Liveness: a silent tool on a long scan is indistinguishable from a hang,
       so poll the stage artifact and report progress on the operator channel. */
    let lastTickCount = -1;
    let lastTickAt = Date.now();
    const tick = setInterval(() => {
      if (!options.progressFile) return;
      const elapsed = Math.round((Date.now() - stageStartedAt) / 1000);
      const count = readLines(options.progressFile).length;
      const now = Date.now();
      if (count === lastTickCount && now - lastTickAt < 30_000) return;
      lastTickCount = count;
      lastTickAt = now;
      broadcast(scan.id, {
        type: 'log',
        scanId: scan.id,
        stage,
        raw: false,
        data: `[nexus] ${stage} working · ${elapsed}s elapsed · ${count} ${options.unit || 'result(s)'} so far`,
        ts: new Date().toISOString(),
      });
      broadcast(scan.id, {
        type: 'stage-count',
        scanId: scan.id,
        stage,
        data: { count, elapsed, unit: options.unit || 'result(s)' },
        ts: new Date().toISOString(),
      });
    }, TICK_MS);
    tick.unref?.();

    const finish = (result) => {
      clearTimeout(timeout);
      clearInterval(flushTimer);
      clearInterval(tick);
      if (options.progressFile) result.artifactLines = readLines(options.progressFile).length;
      if (lastStats) result.stats = { ...lastStats };
      result.durationMs = Date.now() - stageStartedAt;
      result.stderrTail = [...stderrTail];
      logStream.end();
    };

    /* `scan.timedOut` means the operator's whole scan budget is gone and the UI
       must say so. A stage that spent only its own share of that budget is a
       different event: it stops on schedule, the pipeline continues, and the
       scan normally completes. Conflating the two turned a healthy 90s subfinder
       cap into a failed scan blamed on a 15 minute budget. */
    const timeout = setTimeout(() => {
      const shareNote = options.shareLimited ? ' (its share of the scan budget - the pipeline continues)' : '';
      emit('stderr', `[nexus] stage ${stage} exceeded ${Math.round(timeoutMs / 1000)}s${shareNote} - terminating`);
      stageShareExpired = Boolean(options.shareLimited);
      if (!options.shareLimited) scan.timedOut = true;
      killTree(child.pid);
    }, timeoutMs);

    child.on('error', (err) => {
      flush();
      emit('stderr', `[nexus] failed to start ${cmd}: ${err.message}`);
      scan.child = null;
      const result = { code: -1, killed: false, error: err.message, lines: lineCount };
      finish(result);
      stageState(scan.id, stage, 'failed', { reason: err.message, durationMs: result.durationMs });
      resolve(result);
    });

    child.on('close', (code, signal) => {
      setTimeout(flush, 0);
      emit('stderr', `[nexus] stage ${stage} exited code=${code} signal=${signal || 'none'}`);
      if (scan.child === child) scan.child = null;
      const result = { code, signal, killed: scan.killed || Boolean(signal), lines: lineCount, stageShareExpired };
      if (stage === 'nuclei' && lastStats) {
        const summary =
          `[nexus] nuclei finished · ${lastStats.requests} request(s) · ` +
          `${lastStats.matched} matched · ${lastStats.errors} error(s) · ${lastStats.percent}% of its request estimate`;
        try { store.addEvents(scan.id, stage, [{ stream: 'operator', line: summary }]); } catch (_) { /* best effort */ }
        broadcast(scan.id, { type: 'log', scanId: scan.id, stage, raw: false, data: summary, ts: new Date().toISOString() });
      }
      /* Persist the closing counters on the scan. The log line stays for humans;
         the coverage ledger and both exports read this object, so a zero-match
         result can always be shown next to the request and error counts that
         produced it. `requests` is null when nuclei never emitted stats - an
         unknown, not zero. */
      if (stage === 'nuclei') {
        try {
          store.setScanTelemetry(scan.id, {
            requests: lastStats ? lastStats.requests : null,
            matches: lastStats ? lastStats.matched : null,
            errors: lastStats ? lastStats.errors : null,
            percent: lastStats ? lastStats.percent : null,
            rps: lastStats ? lastStats.rps : null,
            duration: lastStats ? lastStats.duration : null,
            exitCode: code,
            interrupted: Boolean(signal) || scan.timedOut || result.stageShareExpired || code !== 0,
            stageShareExpired: Boolean(result.stageShareExpired),
            recordedAt: new Date().toISOString(),
          });
        } catch (_) { /* telemetry is not worth failing a finished stage */ }
      }
      finish(result);
      const outcome = code === 0 || result.stageShareExpired ? 'done' : scan.timedOut || signal ? 'killed' : 'failed';
      stageState(scan.id, stage, outcome, {
        count: result.artifactLines ?? lineCount,
        durationMs: result.durationMs,
        code,
        signal: signal || null,
      });
      resolve(result);
    });
  });
}

/** Colorized tools (dnsx -resp) emit ANSI even when piped; strip before parsing. */
function stripAnsi(text) {
  return String(text || '').replace(/\u001b\[[0-9;]*[A-Za-z]/g, '');
}

/**
 * dnsx output shapes, newest first:
 *   {"host":"a.com","a":["1.2.3.4"],...}          -> -json -a
 *   a.com [A] [1.2.3.4]                            -> -resp (ANSI-colored)
 *   a.com [1.2.3.4]                                -> plain
 * Anything else is dropped rather than guessed at.
 */
function parseDnsxRecord(line) {
  const raw = String(line || '').trim();
  if (!raw) return null;

  if (raw.startsWith('{')) {
    try {
      const rec = JSON.parse(raw);
      const host = String(rec.host || '').trim().toLowerCase();
      if (!host) return null;
      const ips = Array.isArray(rec.a) ? rec.a.map(String) : rec.a ? [String(rec.a)] : [];
      /* dnsx reports the chain under `cname` (an array). Carried through so the
         takeover detector can grade the provider without re-reading the file.
         Parsed inline rather than via lib/takeover: this function is exercised
         in isolation by the dnsx parser test, and a module reference here would
         make it depend on the whole server graph. */
      const rawCnames = rec.cname || rec.cnames || rec.CNAME || [];
      const cnames = (Array.isArray(rawCnames) ? rawCnames : String(rawCnames).split(/[,;\s]+/))
        .map((c) => String(c || '').trim().toLowerCase().replace(/\.$/, ''))
        .filter(Boolean);
      return { host, ip: ips[0] || '', ips, cname: cnames[0] || '', cnames };
    } catch (_) {
      return null;
    }
  }

  const plain = stripAnsi(raw).trim();
  const typed = plain.match(/^(\S+)\s+\[[A-Za-z0-9]+\]\s+\[([^\]]+)\]$/);
  if (typed) return { host: typed[1].toLowerCase(), ip: typed[2].trim(), ips: [typed[2].trim()] };

  const simple = plain.match(/^(\S+)\s+\[([^\]]+)\]$/);
  if (simple) return { host: simple[1].toLowerCase(), ip: simple[2].trim(), ips: [simple[2].trim()] };

  const bare = plain.match(/^([a-z0-9.-]+\.[a-z]{2,})$/i);
  if (bare) return { host: bare[1].toLowerCase(), ip: '', ips: [] };

  return null;
}

function readLines(file) {
  try {
    if (!fs.existsSync(file)) return [];
    return fs
      .readFileSync(file, 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
  } catch (_) {
    return [];
  }
}

/**
 * nuclei -stats-json emits one JSON object per -si seconds on stderr:
 *   {"duration":"0:00:04","errors":"0","hosts":"1","matched":"0",
 *    "percent":"61","requests":"676","rps":"158","templates":"1211","total":"1108"}
 * With -silent this is the only sign of life a long scan gives, so it is worth
 * decoding rather than dumping raw.
 */
function parseNucleiStats(line) {
  const text = stripAnsi(String(line || '')).trim();
  if (text[0] !== '{' || !text.includes('"percent"')) return null;
  try {
    const rec = JSON.parse(text);
    if (!rec || rec.percent === undefined || rec.requests === undefined) return null;
    const percent = Number(rec.percent);
    if (!Number.isFinite(percent)) return null;
    return {
      percent: Math.max(0, Math.min(100, Math.round(percent))),
      requests: Number(rec.requests) || 0,
      rps: Number(rec.rps) || 0,
      matched: Number(rec.matched) || 0,
      errors: Number(rec.errors) || 0,
      hosts: Number(rec.hosts) || 0,
      templates: Number(rec.templates) || 0,
      duration: String(rec.duration || ''),
    };
  } catch (_) {
    return null;
  }
}

/**
 * How much is this URL worth sending a template at?
 *
 * A query string with a real value is the only thing an injection-style
 * template can actually exercise, so it scores highest. Known-interesting path
 * segments (api, admin, login, upload, actuator, .git ...) are next. Depth adds
 * a little, because `/a/b` is a page while `/` is a redirect notice most of the
 * time. Static assets score negative: they are 10% of a typical crawl and no
 * template matches a .css file, but they used to consume slots.
 *
 * Regex literals live inside the function body on purpose - they are compiled
 * once per source location, not per call, and it keeps this helper
 * self-contained for the test harness that extracts it from this file.
 */
function endpointScore(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch (_) {
    return Number.NEGATIVE_INFINITY;
  }

  /* Anything with a file extension that a template cannot exercise. Broader
     than the usual asset list because a repo crawl hands back .lua/.h/.c/.py
     source files, and those scored as "interesting" purely because their path
     contained a word like config or auth. */
  const staticAsset = /\.(?:css|js|mjs|cjs|json|xml|xsl|txt|md|rst|rss|atom|png|jpe?g|gif|svg|ico|webp|avif|bmp|tiff?|woff2?|ttf|otf|eot|mp4|webm|ogg|mp3|wav|flac|pdf|ps|zip|gz|tgz|bz2|xz|rar|7z|exe|msi|dmg|iso|apk|jar|class|swf|map|lua|h|hh|hpp|c|cc|cpp|cxx|py|pyc|rb|pl|pm|sh|bash|zsh|go|rs|java|kt|cs|vb|sql|patch|diff|po|pot|mo|ini|conf|cfg|yaml|yml|toml|lock|sum|asc|sig|gpg|pem|crt|cer|key|csr)(?:$|[?#])/i;
  /* Path segments worth a template: parameters, auth, uploads, panels, source
     control, admin surfaces. Matched per segment so `proxy.lua` is not "proxy". */
  const hotSegment = /^(?:api|rest|graphql|gql|v\d+|admin|administrator|login|signin|signup|register|auth|oauth|sso|token|upload|uploads|file|files|download|export|import|redirect|proxy|fetch|debug|config|settings|backup|db|sql|swagger|openapi|actuator|console|dashboard|panel|account|user|users|profile|search|query|report|phpmyadmin|wp-admin|wp-json|cgi-bin|shell|exec|cmd|\.git|\.svn|\.env|\.hg|\.aws|\.ssh)$/i;
  const boring = /^(?:\.well-known|robots\.txt|sitemap[^/]*|favicon\.ico|ads\.txt)$/i;
  /* Cache-busting, analytics and image-sizing parameters prove nothing about
     input handling. On the real crawl, `?_gl=1` and `?w=200` scored the same
     +120 as `?id=1`, so half the parameterised slots went to analytics URLs. */
  const cacheBuster = /^(?:v|ver|version|_|t|ts|cb|cache|rev|build|nocache|timestamp|_gl|_ga|_gcl_au|gclid|fbclid|msclkid|utm_.*|ia_markup|ia_.*|w|h|width|height|dpr|quality|format|fit|crop|auto|amp|ref|referrer)$/i;

  const path = parsed.pathname || '/';
  const segments = path.split('/').filter(Boolean);
  let score = 0;

  /* A parameter with a real value is the strongest signal: templates append to
     it, and a reflected value is a finding. `?q=` still counts - templates fill
     empty parameters. A version/sort-only query is close to worthless. */
  let populated = 0;
  let meaningful = 0;
  for (const [key, value] of parsed.searchParams) {
    if (!key) continue;
    if (value !== '') populated += 1;
    if (!cacheBuster.test(key)) meaningful += 1;
  }
  if (meaningful > 0 && populated > 0) score += 120;
  else if (meaningful > 0) score += 50;
  else if (parsed.search.length > 1) score += 5;

  if (segments.some((segment) => hotSegment.test(segment))) score += 90;
  /* Media/CDN hosts are full of query strings that look parameterised but only
     resize an image. They stay available, just behind application endpoints. */
  if (/^(?:image|images|img|static|assets?|cdn|media)\./i.test(parsed.hostname)
    || /^\/(?:mes-image|images?|static|assets?|media)\//i.test(path)) score -= 70;
  score += Math.min(segments.length, 4) * 15;
  if (path === '/') score -= 10;
  if (boring.test(segments[segments.length - 1] || '')) score -= 30;
  /* Assets last, so no amount of path keywords can rescue them. */
  const lastSegment = segments[segments.length - 1] || '';
  if (staticAsset.test(lastSegment)) score = Math.min(score, -80);

  return score;
}

/**
 * Choose what nuclei actually scans.
 *
 * Two bugs lived here. The first: `[...liveRoots, ...crawledPaths].slice()` let
 * 30 homepages eat a 40-slot budget. The second, found on a real scan: hosts
 * were walked in discovery order and each got its root pushed unconditionally,
 * so a target with 352 live hosts filled all 40 slots with the alphabetically
 * first homepages - and 347 of those hosts had no crawled paths at all. The one
 * host that did (nmap.org, 2,733 URLs including every query string) was never
 * reached. Result: `endpoints.txt` contained homepages only, nuclei tested
 * nothing injectable, and the scan still reported "completed".
 *
 * Now every discovered URL is scored once and the list is filled by value:
 * query-bearing and known-interesting paths take ~70% of the budget, then one
 * homepage per uncovered host, then next-best paths, then the rest. A per-host
 * cap stops one noisy host from taking the whole list.
 */
/**
 * Normalise one URL before it can enter the endpoint pool.
 *
 * Katana emitted 2,159,770 URLs on a real apex. Most were the same path with a
 * different id, a fragment, a trailing slash, or a static asset. Normalising
 * here (lowercase host, no fragment, sorted query, no default port) is what
 * makes the template-level dedupe below possible.
 */
function normaliseEndpoint(url) {
  let parsed;
  try {
    parsed = new URL(String(url || '').trim());
  } catch (_) {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  parsed.hash = '';
  parsed.hostname = parsed.hostname.toLowerCase();
  if ((parsed.protocol === 'http:' && parsed.port === '80')
    || (parsed.protocol === 'https:' && parsed.port === '443')) parsed.port = '';
  parsed.pathname = parsed.pathname.replace(/\/{2,}/g, '/').replace(/\/+$/, '') || '/';
  parsed.searchParams.sort();
  return parsed.toString().replace(/\/$/, '');
}

/**
 * Collapse value-shaped path segments so `/api/order/1001` and
 * `/api/order/1002` are one attack surface, not two thousand. The parameter
 * names stay in the key because `?q=` and `?page=` are different injection
 * points even when the path is identical.
 */
function endpointTemplate(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch (_) {
    return '';
  }
  const segments = parsed.pathname.split('/').filter(Boolean).map((segment) => {
    const value = segment.toLowerCase();
    if (/^\d+$/.test(value)) return ':id';
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value)) return ':uuid';
    if (/^[0-9a-f]{16,}$/.test(value)) return ':hex';
    if (/^\d{4}-\d{2}-\d{2}$/.test(value)) return ':date';
    const trailing = value.match(/^(.{2,}?)(\d{1,8})$/);
    if (trailing) return `${trailing[1]}:n`;
    return value;
  });
  const keys = [...parsed.searchParams.keys()].sort().join(',');
  return `${parsed.host}|/${segments.join('/')}|${keys}`;
}

/** A URL a template can actually exercise, not a stylesheet or a font. */
function isStaticEndpoint(url) {
  return endpointScore(url) <= -80;
}

/**
 * Choose what nuclei actually scans.
 *
 * The previous selector filled 150 slots from a 2.15M-URL crawl and produced
 * 72 homepages, 78 paths and 29 query URLs. Half the budget was spent on `/`,
 * which no injection template can exercise. Selection now runs in three
 * sections with hard quotas:
 *
 *   1. parameterised paths (the only URLs an injection template can feed)
 *   2. non-root paths (panels, APIs, uploads, source control)
 *   3. one root per host (header/CORS/exposure templates)
 *
 * Template-level dedupe collapses value-shaped segments, so a host with 6,003
 * crawled URLs does not get 6,003 slots and a crawl with 2.15M URLs does not
 * make the selection quadratic. If a section is short, its slots flow to the
 * next section; roots never take more than 15% while real paths exist.
 */
function rankNucleiEndpoints(live, crawled, max, deviationScores = null) {
  const limit = Math.max(0, Number(max) || 0);
  if (!limit) return [];
  const noise = /(_Incapsula_Resource|\/cdn-cgi\/|challenge-platform|__cf_chl_)/i;
  const pool = new Map();

  const add = (raw) => {
    const url = normaliseEndpoint(raw);
    if (!url || noise.test(url)) return;
    const parsed = new URL(url);
    const root = parsed.pathname === '/';
    /* A deviation score is a PRIORITISATION, so it rides on top of the name
       score rather than replacing it: a URL named nothing but unusual among its
       siblings competes, and an ordinary URL keeps exactly the score it had
       before. Reweighting (rather than outweighing) is what keeps coverage:
       nothing is dropped, only reordered. */
    const dev = deviationScores && deviationScores.get ? deviationScores.get(url) : null;
    const deviationBoost = dev ? Math.min(Number(dev.deviation) || 0, 8) * 12 : 0;
    const score = endpointScore(url) + deviationBoost;
    const queryKeys = [...parsed.searchParams.keys()].filter(Boolean);
    const entry = { url, host: parsed.hostname.toLowerCase(), root, score, query: queryKeys.length, deviation: dev ? Number(dev.deviation) || 0 : 0, features: dev ? dev.features || [] : [] };
    const key = endpointTemplate(url);
    const previous = pool.get(key);
    if (!previous
      || entry.score > previous.score
      || (entry.score === previous.score && entry.query > previous.query)) {
      pool.set(key, entry);
    }
  };

  for (const url of live || []) add(url);
  for (const url of crawled || []) add(url);

  const all = [...pool.values()].sort((a, b) => b.score - a.score);
  /* Assets are dropped entirely when anything real exists. If the crawl only
     produced assets (the scanme.nmap.org case), keep them as a last resort so
     the operator still sees what was found. */
  const viable = all.filter((entry) => entry.score > -80);
  const candidates = viable.length ? viable : all;
  const param = candidates.filter((entry) => !entry.root && entry.query > 0);
  const paths = candidates.filter((entry) => !entry.root && entry.query === 0);
  const roots = candidates.filter((entry) => entry.root);

  const hostCount = new Set(candidates.map((entry) => entry.host)).size || 1;
  const hostCap = Math.max(2, Math.min(Math.ceil(limit * 0.25), Math.ceil(limit / hostCount)));
  const out = [];
  const taken = new Set();
  const perHost = new Map();
  const rootHosts = new Set();

  const push = (entry, cap) => {
    if (!entry || out.length >= limit || taken.has(entry.url)) return false;
    const used = perHost.get(entry.host) || 0;
    if (cap && used >= cap) return false;
    if (entry.root && rootHosts.has(entry.host)) return false;
    taken.add(entry.url);
    perHost.set(entry.host, used + 1);
    if (entry.root) rootHosts.add(entry.host);
    out.push(entry.url);
    return true;
  };

  /* Section 1: parameterised paths. 60% of the budget is reserved for them,
     but unused slots flow to paths automatically because section 2 targets
     `out.length + quota`, not an absolute index. */
  const paramQuota = Math.min(limit, Math.ceil(limit * 0.60));
  for (const entry of param) {
    if (out.length >= paramQuota) break;
    push(entry, hostCap);
  }
  /* If one host owns every parameterised URL, the strict cap starves the
     section; relax it to half the budget before moving on. */
  if (out.length < paramQuota) {
    const relaxed = Math.max(hostCap, Math.ceil(limit * 0.5));
    for (const entry of param) {
      if (out.length >= paramQuota) break;
      push(entry, relaxed);
    }
  }

  /* Section 2: non-root paths. */
  const pathQuota = Math.min(limit, Math.ceil(limit * 0.25));
  const pathTarget = Math.min(limit, out.length + pathQuota);
  for (const entry of paths) {
    if (out.length >= pathTarget) break;
    push(entry, hostCap);
  }
  if (out.length < pathTarget) {
    const relaxed = Math.max(hostCap, Math.ceil(limit * 0.35));
    for (const entry of paths) {
      if (out.length >= pathTarget) break;
      push(entry, relaxed);
    }
  }

  /* Section 3: one root per host, hard-capped at 15%. */
  const rootQuota = Math.min(limit, Math.ceil(limit * 0.15));
  const rootTarget = Math.min(limit, out.length + rootQuota);
  for (const entry of roots) {
    if (out.length >= rootTarget) break;
    push(entry, hostCap);
  }

  /* Fill whatever is left from the full pool, cap relaxed for the one host
     that actually holds the crawl. */
  if (out.length < limit) {
    const relaxed = Math.max(hostCap, Math.ceil(limit * 0.5));
    for (const entry of candidates) {
      if (out.length >= limit) break;
      push(entry, relaxed);
    }
  }
  if (out.length < limit) {
    for (const entry of candidates) {
      if (out.length >= limit) break;
      push(entry, limit);
    }
  }

  return out;
}

function endpointSelectionStats(urls, rawUrls) {
  const asset = /\.(?:css|js|mjs|json|png|jpe?g|gif|svg|ico|woff2?|ttf|map|txt|xml|pdf|zip|lua|h|c|go|rs|py|sh)$/i;
  const stats = { total: 0, query: 0, path: 0, root: 0, assets: 0, hosts: 0, templates: 0 };
  const hosts = new Set();
  for (const url of urls || []) {
    stats.total += 1;
    let parsed;
    try {
      parsed = new URL(url);
    } catch (_) {
      continue;
    }
    hosts.add(parsed.hostname.toLowerCase());
    const isRoot = (parsed.pathname || '/') === '/';
    if (isRoot) stats.root += 1;
    else stats.path += 1;
    if (parsed.searchParams.size && [...parsed.searchParams.keys()].some(Boolean)) stats.query += 1;
    if (asset.test(parsed.pathname || '')) stats.assets += 1;
  }
  stats.hosts = hosts.size;
  if (Array.isArray(rawUrls)) {
    const templates = new Set();
    for (const url of rawUrls) {
      const clean = normaliseEndpoint(url);
      if (clean) templates.add(endpointTemplate(clean));
    }
    stats.templates = templates.size;
  }
  return stats;
}

/**
 * How many templates match this filter? `nuclei -tl` answers in ~5 s and the
 * result is stable for the whole process, so cache it. Without this number the
 * scaffold cannot tell whether the chosen profile fits the time budget — which
 * is exactly how a 40-endpoint scan came to die at the 20-minute wall.
 */
const TEMPLATE_COUNT_CACHE = new Map();

function countNucleiTemplates(cmd, baseArgs, options, timeoutMs = 30_000) {
  const key = [cmd, options.severity, options.includeTags || '', options.excludeTags || ''].join('|');
  if (TEMPLATE_COUNT_CACHE.has(key)) return Promise.resolve(TEMPLATE_COUNT_CACHE.get(key));

  return new Promise((resolve) => {
    const args = [
      ...baseArgs,
      '-tl',
      '-severity', options.severity,
      ...(options.excludeTags ? ['-etags', options.excludeTags] : []),
      ...(options.includeTags ? ['-tags', options.includeTags] : []),
      ...(NUCLEI_INTERACTSH ? [] : ['-ni']),
    ];
    let out = '';
    let err = '';
    let settled = false;
    let child;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (child && child.exitCode === null) {
        try { killTree(child.pid); } catch (_) { /* already gone */ }
      }
      if (value === null) {
        console.warn(`[nexus] template count failed (${key}): ${err.trim().slice(-300) || 'no stderr'}`);
      } else {
        console.log(`[nexus] template count (${key}) = ${value}`);
      }
      if (value !== null) TEMPLATE_COUNT_CACHE.set(key, value);
      resolve(value);
    };
    const timer = setTimeout(() => finish(null), timeoutMs);

    try {
      child = spawn(cmd, args, { shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (_) {
      clearTimeout(timer);
      resolve(null);
      return;
    }
    child.stdout.on('data', (chunk) => { out += chunk.toString(); });
    child.stderr.on('data', (chunk) => { err += chunk.toString(); });
    child.on('error', () => finish(null));
    child.on('close', () => {
      const count = out.split(/\r?\n/).filter((line) => line.trim()).length;
      finish(count > 0 ? count : null);
    });
  });
}

/**
 * Fit the endpoint list to the time that is actually left. A scan that cannot
 * finish is not "more thorough", it is a scan whose last 30% is never sent.
 *
 * `requestsPerTemplate` matters: nuclei's own `total` is requests, and this
 * template profile averages ~2.3 requests per template per host (some templates
 * probe several paths). Planning on templates alone under-counted a real scan
 * by 2.3x — 40 endpoints looked like 134k requests when it was 314k, i.e. 26
 * minutes inside a 20-minute budget. 2.5 is the measured factor plus a margin.
 * The planning rate is 60% of the configured ceiling because WAF latency and
 * retries eat the rest.
 */
function fitEndpointsToBudget(templates, endpoints, rateLimit, remainingMs, requestsPerTemplate = 2.5) {
  const max = Math.max(0, Number(endpoints) || 0);
  const count = Math.max(0, Number(templates) || 0);
  const factor = Math.max(1, Number(requestsPerTemplate) || 2.5);
  const seconds = Math.max(1, Math.floor(Math.max(0, Number(remainingMs) || 0) / 1000));
  const rps = Math.max(1, Math.round((Number(rateLimit) || 150) * 0.6));
  const capacity = seconds * rps;
  const perEndpoint = Math.round(count * factor);
  const fit = perEndpoint ? Math.floor(capacity / perEndpoint) : max;
  const trimmed = Math.max(1, Math.min(max, fit));
  const requests = perEndpoint * trimmed;
  return {
    fit: trimmed,
    capacity,
    seconds,
    rps,
    perEndpoint,
    requests,
    minutes: Math.round((requests / rps / 60) * 10) / 10,
  };
}

/**
 * Per-stage share of the scan's wall-clock budget.
 *
 * `stageArgs()` used to return `deadline - Date.now()` for every stage, which
 * means each stage was entitled to the whole remaining budget. A slow katana
 * could therefore consume the window that nuclei was planned around: on a real
 * scan nuclei was killed at 64s while the UI still said 20 minutes, and the
 * budget fitter had already trimmed 40 endpoints to 1 on the assumption that a
 * full window existed. Enumeration stages are now capped at a nominal share so
 * no upstream stage can starve the template pass. Anything unlisted (nuclei,
 * the money stage) still gets everything that is left - which grows when the
 * earlier stages finish early, and that is the intended flow-forward.
 */
const STAGE_TIME_SHARE = { subfinder: 0.10, dnsx: 0.07, httpx: 0.13, katana: 0.25 };
const STAGE_MIN_MS = 20_000;

function planStageTimeout(stage, totalMs, remainingMs) {
  const remaining = Math.max(0, Number(remainingMs) || 0);
  const total = Math.max(0, Number(totalMs) || 0);
  const share = STAGE_TIME_SHARE[stage];
  /* No share = the terminal stage: take what is left. */
  if (!share) return Math.max(STAGE_MIN_MS, remaining);
  const nominal = Math.round(total * share);
  return Math.max(STAGE_MIN_MS, Math.min(remaining, nominal));
}
/**
 * Why a stage got the clock it got. `planStageTimeout` alone cannot answer the
 * question the timeout handler has to ask: did this stage exceed its
 * entitlement, or did it simply spend the share it was given?
 *
 *   shareLimited  - the stage used its own slice of the scan budget and stopped
 *                   on schedule. Normal. The next stage still runs and the scan
 *                   is NOT a failure.
 *   budgetStarved - the stage was handed less than its share because earlier
 *                   stages already ate the wall clock. That is a real overrun
 *                   and the operator should hear about it.
 *
 * Without this distinction a reconnaissance stage that politely used its 10%
 * set the scan-wide `timedOut` flag, the UI reported the whole scan as failed,
 * and the diagnosis blamed "its 15 minute budget" for a 90 second cap.
 */
/** `36 second` / `2 minute` - the diagnosis must not round 36s up to "1 minute". */
function humanDuration(ms) {
  const seconds = Math.round(Math.max(0, Number(ms) || 0) / 1000);
  return seconds >= 90 ? `${Math.round(seconds / 60)} minute` : `${seconds} second`;
}

function stageTimeInfo(stage, totalMs, remainingMs) {
  const total = Math.max(0, Number(totalMs) || 0);
  const remaining = Math.max(0, Number(remainingMs) || 0);
  const clockMs = planStageTimeout(stage, total, remaining);
  const share = STAGE_TIME_SHARE[stage];
  if (!share) {
    return { clockMs, nominalMs: null, shareLimited: false, budgetStarved: false };
  }
  const nominalMs = Math.round(total * share);
  return {
    clockMs,
    nominalMs,
    shareLimited: remaining >= nominalMs,
    budgetStarved: remaining < nominalMs,
  };
}

/**
 * Tool sidecar files (-o outputs) are raw by definition: httpx -json and
 * nuclei -jsonl happily echo request/response headers. Once we have parsed
 * what we need, the artifact is scrubbed in place so the logs/ directory never
 * holds a live credential. (The streaming .log files are masked on write.)
 */
function sanitizeFile(file, maxBytes = 32 * 1024 * 1024) {
  try {
    if (!fs.existsSync(file)) return { scrubbed: false };
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size === 0 || stat.size > maxBytes) return { scrubbed: false };
    const raw = fs.readFileSync(file, 'utf8');
    const { text, hits } = redact(raw);
    if (!hits.length) return { scrubbed: false };
    fs.writeFileSync(file, text, 'utf8');
    return { scrubbed: true, rules: [...new Set(hits)] };
  } catch (err) {
    console.warn(`[redact] could not scrub ${path.basename(file)}: ${err.message}`);
    return { scrubbed: false };
  }
}

/* ------------------------------------------------------------------ *
 * Scan options (all optional - "advanced" is opt-in, never required)
 * ------------------------------------------------------------------ */

const DEFAULT_SCAN_OPTIONS = {
    seedUrls: [],
    ports: '',
    headers: [],
    severity: 'critical,high',
    includeTags: 'cve,exposure,misconfig,default-login,takeover',
    excludeTags: NUCLEI_EXCLUDE_TAGS,
    rateLimit: 150,
    katanaDepth: 2,
    katanaMaxPages: Number(process.env.NEXUS_KATANA_MAX_PAGES || 3000),
    maxEndpoints: 40,
    skipStages: [],
    timeoutMinutes: 20,
    activeProbe: false,
    /* When the ranked list has no parameterised endpoint, a bounded discovery
       pass is the difference between 100 detectors over a root URL and 100
       detectors over an injectable one. Explicit paramMine is still the deeper
       pass; this is the cheap one. */
    paramMineAuto: true,
    /* Out-of-band listener. `oobDomain` is the public hostname a target can
       reach; without it the listener can only be proven via a path token on an
       address, which still proves the target fetched a URL we control but not
       that it resolved a name. Empty = derive from NEXUS_OOB_DOMAIN. */
    oob: true,
    oobDomain: process.env.NEXUS_OOB_DOMAIN || '',
    oobHost: process.env.NEXUS_OOB_HOST || '',
    oobPort: Number(process.env.NEXUS_OOB_PORT || 0),
        scriptStage: false,
        scriptBudget: 600,
        libraryStage: false,
        libraryScripts: [],
        libraryIntrusive: false,
        libraryBudget: 400,
    /* Library categories ("known vuln classes") to run in the stage. Empty =
       the default safe subset; a selection replaces it. */
    libraryClasses: [],
        cveYears: '',
        cveFamily: '',
        cveKevOnly: false,
        cveMaxFamilies: 6,
    /* 'apex' = apex plus discovered subdomains (the old behaviour);
       'exact' = only the host the operator submitted. */
    scopeMode: 'apex',
    /* Egress: 'off' direct, 'manual' one operator-supplied proxy, 'auto'
       scraped + verified public pool with rotation. Auto is opt-in per scan;
       the default stays direct so nothing changes for a scan that never asked. */
    proxyMode: process.env.NEXUS_PROXY ? 'manual' : 'off',
    proxyWant: 6,
    proxyRefresh: false,
    proxy: process.env.NEXUS_PROXY || '',
  };

/** One validation point for the egress proxy, shared by API and CLI. */
function normaliseProxy(value) {
  const raw = String(value ?? '').trim();
  if (!raw) return '';
  if (/\s/.test(raw)) return null;
  try {
    const url = new URL(raw);
    if (!['http:', 'https:', 'socks5:', 'socks5h:'].includes(url.protocol)) return null;
    if (!url.hostname || !url.port) return null;
    if (url.pathname && url.pathname !== '/') return null;
    return url.toString();
  } catch (_) {
    return null;
  }
}

/** Never print proxy credentials; the host:port is enough to identify it. */
function proxyLabel(value) {
  try {
    const url = new URL(value);
    return `${url.protocol}//${url.hostname}${url.port ? `:${url.port}` : ''}`;
  } catch (_) {
    return 'proxy';
  }
}

/**
 * Validate the advanced block. Anything the operator supplies here ends up in
 * an argv array, so every field is type-checked and bounded before use; header
 * values never touch the database or the operator channel.
 */
function normaliseScanOptions(raw) {
  const body = raw && typeof raw === 'object' ? raw : {};
  const errors = [];
  const options = { ...DEFAULT_SCAN_OPTIONS, seedUrls: [], headers: [], skipStages: [] };

  const asLines = (value) =>
    Array.isArray(value) ? value : typeof value === 'string' ? value.split(/\r?\n/) : [];

  /* seed URLs: extra in-scope starting points when passive enumeration is thin */
  for (const value of asLines(body.seedUrls).slice(0, 50)) {
    const candidate = String(value || '').trim();
    if (!candidate) continue;
    try {
      const parsed = new URL(/^https?:\/\//i.test(candidate) ? candidate : `https://${candidate}`);
      if (!/^https?:$/.test(parsed.protocol)) {
        errors.push(`seed "${candidate.slice(0, 60)}": only http/https URLs are accepted`);
        continue;
      }
      if (parsed.username || parsed.password) {
        errors.push(`seed "${candidate.slice(0, 60)}": credentials in a URL are not accepted`);
        continue;
      }
      /* Hostnames, plus an IPv4 literal when the range is declared in
               config/scope.json -> privateAllowlist. A private address that was not
               declared stays rejected here, before any tool sees it. */
            const seedHost = parsed.hostname;
            if (net.isIPv4(seedHost)) {
              const allowed = (currentScope().privateAllowlist || []).some((cidr) => cidrContains(seedHost, cidr));
              if (isBlockedAddress(seedHost) && !allowed) {
                errors.push(`seed "${candidate.slice(0, 60)}": ${seedHost} is private and not in privateAllowlist`);
                continue;
              }
            } else if (!HOST_RE.test(seedHost) || isOutOfScope(seedHost)) {
              errors.push(`seed "${candidate.slice(0, 60)}": host fails scope rules`);
              continue;
            }
      options.seedUrls.push(parsed.href.replace(/\/+$/, ''));
    } catch (_) {
      errors.push(`seed "${candidate.slice(0, 60)}": not a valid URL`);
    }
  }

  if (typeof body.ports === 'string' && body.ports.trim()) {
    const ports = body.ports.split(',').map((p) => p.trim()).filter(Boolean);
    const valid = ports.length <= 20 && ports.every((p) => /^\d{1,5}$/.test(p) && Number(p) >= 1 && Number(p) <= 65535);
    if (!valid) errors.push('ports: comma-separated port numbers 1-65535 (max 20)');
    else options.ports = [...new Set(ports)].join(',');
  }

  for (const value of asLines(body.headers).slice(0, 20)) {
    const line = String(value || '').trim();
    if (!line) continue;
    if (!/^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}: [^\r\n]+$/.test(line)) {
      errors.push(`header rejected (needs "Name: value" on one line): "${line.slice(0, 40)}"`);
      continue;
    }
    options.headers.push(line);
      }

      /* One User-Agent for every stage unless the operator set one. Without this,
         nuclei announces itself and a WAF answers 403 to all of its traffic while
         httpx and katana keep working - the scan then reports "no findings" on a
         host that simply refused to be scanned. */
      if (!options.headers.some((header) => /^user-agent\s*:/i.test(header))) {
        options.headers.push(`User-Agent: ${DEFAULT_USER_AGENT}`);
      }

      const severities = String(body.severity ?? DEFAULT_SCAN_OPTIONS.severity)
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
  const allowedSeverities = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
  if (!severities.length || severities.some((s) => !allowedSeverities.includes(s))) {
    errors.push(`severity: choose from ${allowedSeverities.join(', ')}`);
  } else {
    options.severity = [...new Set(severities)].join(',');
  }

  const tagRe = /^[a-z0-9_,-]*$/i;
  /* A tag selection is a comma list, not a sentence: allow the full library
     vocabulary (the 80-tag union is ~655 chars) without letting the request
     carry arbitrary text. 200 was the old cap and it rejected the union with a
     message about the character set, which sent the operator chasing a typo
     that was not there. */
  const MAX_TAG_STRING = 8000;
  for (const key of ['includeTags', 'excludeTags']) {
    const value = String(body[key] ?? DEFAULT_SCAN_OPTIONS[key] ?? '').trim();
    if (!tagRe.test(value)) errors.push(`${key}: only letters, digits, commas, dashes and underscores`);
    else if (value.length > MAX_TAG_STRING) errors.push(`${key}: max ${MAX_TAG_STRING} characters`);
    else options[key] = value;
  }

  const bounded = (value, fallback, min, max) => {
    const num = Number(value);
    if (value === undefined || value === null || value === '' || Number.isNaN(num)) return fallback;
    if (num < min || num > max) return null;
    return Math.round(num);
  };

  const rateLimit = bounded(body.rateLimit, DEFAULT_SCAN_OPTIONS.rateLimit, 1, 500);
  if (rateLimit === null) errors.push('rateLimit: 1-500 requests/second');
  else options.rateLimit = rateLimit;

  const katanaDepth = bounded(body.katanaDepth, DEFAULT_SCAN_OPTIONS.katanaDepth, 1, 3);
  if (katanaDepth === null) errors.push('katanaDepth: 1-3');
  else options.katanaDepth = katanaDepth;

  const katanaMaxPages = bounded(body.katanaMaxPages, DEFAULT_SCAN_OPTIONS.katanaMaxPages, 100, 20000);
  if (katanaMaxPages === null) errors.push('katanaMaxPages: 100-20000');
  else options.katanaMaxPages = katanaMaxPages;

  const maxEndpoints = bounded(body.maxEndpoints, DEFAULT_SCAN_OPTIONS.maxEndpoints, 10, 2000);
  if (maxEndpoints === null) errors.push('maxEndpoints: 10-2000');
  else options.maxEndpoints = maxEndpoints;

  const timeoutMinutes = bounded(body.timeoutMinutes, DEFAULT_SCAN_OPTIONS.timeoutMinutes, 2, 180);
  if (timeoutMinutes === null) errors.push('timeoutMinutes: 2-180');
  else options.timeoutMinutes = timeoutMinutes;

  const scriptBudget = bounded(body.scriptBudget, DEFAULT_SCAN_OPTIONS.scriptBudget, 20, 20000);
  if (scriptBudget === null) errors.push('scriptBudget: 20-20000 requests');
  else options.scriptBudget = scriptBudget;

  const proxy = normaliseProxy(body.proxy ?? DEFAULT_SCAN_OPTIONS.proxy);
  if (proxy === null) errors.push('proxy: http(s):// or socks5://host:port');
  else options.proxy = proxy;

  /* Egress mode. 'auto' is the scrape-and-verify pool; it is never silently
     downgraded to direct, because a scan that leaves from the operator's own
     address after the proxy pool empties is the failure the proxy exists to
     prevent. */
  const proxyMode = String(body.proxyMode ?? DEFAULT_SCAN_OPTIONS.proxyMode).toLowerCase();
  if (!['off', 'manual', 'auto'].includes(proxyMode)) errors.push('proxyMode: off, manual or auto');
  else options.proxyMode = proxyMode;
  if (proxyMode === 'manual' && !options.proxy) errors.push('proxyMode=manual needs proxy');
  options.proxyWant = bounded(body.proxyWant, DEFAULT_SCAN_OPTIONS.proxyWant, 1, 25) ?? DEFAULT_SCAN_OPTIONS.proxyWant;
  options.proxyRefresh = body.proxyRefresh === true;

  const allowedStages = ['subfinder', 'dnsx', 'katana', 'nuclei'];
  for (const value of Array.isArray(body.skipStages) ? body.skipStages : []) {
    const stage = String(value || '').toLowerCase();
    if (!allowedStages.includes(stage)) errors.push(`skipStages: "${stage}" is not a skippable stage`);
    else options.skipStages.push(stage);
  }

  /* Optional headless-browser pass: solves a JS challenge and reuses the cookies
     for httpx/katana/nuclei. Off by default; it costs a browser launch. */
  options.browserSession = body.browserSession === true;
  /* Browser egress: run probes from a real browser instead of Node's fetch.
     The only answer to a WAF that fingerprints the CLIENT (Cloudflare bot
     management, DataDome). Opt-in and bounded — it is slower than a socket and
     cannot send framing headers, so smuggling must never use it. */
  options.browserEgress = body.browserEgress === true;

  /* Optional payload-injector pass after nuclei. Off by default: it turns a
     passive recon run into an active one, and the operator should choose that. */
  options.activeProbe = body.activeProbe === true;

  /* The intake form has offered these three since the probe stage learned
     them, but this function never copied them into options: the scan route
     received xssProof / paramMine / jsMine, dropped them, and the probe ran
     with defaults. A checkbox that does nothing is worse than no checkbox. */
  options.xssProof = body.xssProof === true;
  options.paramMine = body.paramMine === true;
  options.paramMineAuto = body.paramMineAuto !== false;
  options.netHarvest = body.netHarvest === true;
  options.netHarvestAuto = body.netHarvestAuto !== false;
  options.jsMine = body.jsMine !== false;

  /* Out-of-band listener controls. A domain is validated as a bare hostname -
     a scheme or a path here would produce a callback URL the target cannot
     parse, and the failure would look like "the target never called back". */
  if (body.oob !== undefined) options.oob = body.oob !== false;
  if (body.oobDomain !== undefined) {
    const domain = String(body.oobDomain || '').trim().toLowerCase().replace(/^[a-z]+:\/\//, '').replace(/\/.*$/, '').replace(/\.$/, '');
    if (domain && !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(domain)) errors.push('oobDomain: a bare hostname, no scheme or path');
    else options.oobDomain = domain;
  }
  if (body.oobPort !== undefined) {
    const port = Number(body.oobPort);
    if (!Number.isInteger(port) || port < 0 || port > 65535) errors.push('oobPort: 0-65535');
    else options.oobPort = port;
  }

  /* Scope shape for this scan. 'exact' disables subdomain enumeration and
     rejects any discovered host that is not the one submitted, which is what a
     program that lists a single URL expects. */
  const scopeMode = String(body.scopeMode || 'apex').toLowerCase();
  if (!['apex', 'exact'].includes(scopeMode)) errors.push('scopeMode: apex or exact');
  else options.scopeMode = scopeMode;

  /* Optional family-script stage between katana and nuclei. It turns the
     passive endpoint list into an active one before the template scan, so a
     proven injection is persisted even if nuclei later times out or is
     skipped. Off by default: it sends attack payloads. */
  options.scriptStage = body.scriptStage === true;

  /* Script Library stage. The safe subset now runs by default: a scan that
     never exercises a verifier is not testing the library. Intrusive templates
     remain a separate opt-in because they change state on the target.
     `libraryScripts` is a comma list or an array of template ids. */
  options.libraryStage = body.libraryStage !== false;
  options.libraryIntrusive = body.libraryIntrusive === true;
  /* Bounded adaptation is opt-in: the ranking reorders family probes only, and
     only when the operator asks for it. Shadow mode stays the default. */
  options.adaptiveRanking = body.adaptiveRanking === true;
  options.includeDemoted = body.includeDemoted === true;
  options.libraryClasses = [];
  if (body.libraryClasses !== undefined) {
    const raw = Array.isArray(body.libraryClasses)
      ? body.libraryClasses
      : String(body.libraryClasses || '').split(',');
    const wanted = raw.map((value) => String(value || '').trim().toLowerCase()).filter(Boolean);
    const known = new Map(scriptRegistry.categories().map((row) => [String(row.name).toLowerCase(), row.name]));
    const bad = wanted.find((value) => !known.has(value));
    if (bad) errors.push(`libraryClasses: "${bad}" is not a library category`);
    else options.libraryClasses = [...new Set(wanted.map((value) => known.get(value)))].slice(0, 20);
  }
  if (body.libraryScripts !== undefined) {
    const raw = Array.isArray(body.libraryScripts)
      ? body.libraryScripts
      : String(body.libraryScripts || '').split(',');
    const ids = raw.map((value) => String(value || '').trim().toLowerCase()).filter(Boolean);
    if (ids.length > 80) errors.push('libraryScripts: max 80 ids');
    else if (ids.some((id) => !/^[a-z0-9][a-z0-9-]{1,63}$/.test(id))) {
      errors.push('libraryScripts: template ids are lowercase kebab-case');
    } else {
      options.libraryScripts = [...new Set(ids)];
    }
  }
  const libraryBudget = bounded(body.libraryBudget, DEFAULT_SCAN_OPTIONS.libraryBudget, 20, 5000);
  if (libraryBudget === null) errors.push('libraryBudget: 20-5000 requests');
  else options.libraryBudget = libraryBudget;

  /* Optional CVE band. Selecting a band is the operator saying "I want this
     corpus tested", but the family probes it adds are payload-sending
     templates and still need libraryIntrusive. The band only chooses which
     probes; it never bypasses the gate. */
  if (body.cveYears !== undefined && body.cveYears !== null && String(body.cveYears).trim() !== '') {
    const band = cveCatalog.parseYears(body.cveYears);
    if (!band.ok) errors.push(`cveYears: ${band.detail}`);
    else options.cveYears = String(body.cveYears).trim().slice(0, 40);
  }
  if (body.cveFamily !== undefined) {
    /* A family filter may name several families: the intake UI shows a
       checkbox list, and a policy that names three classes should select three
       probes, not silently pick one. Accept an array or a comma list. */
    const raw = Array.isArray(body.cveFamily) ? body.cveFamily.join(',') : String(body.cveFamily || '');
    const parts = raw.split(',').map((part) => part.trim().toLowerCase()).filter(Boolean);
    const bad = parts.find((part) => !/^[a-z0-9_]{2,24}$/.test(part));
    if (bad) errors.push(`cveFamily: "${bad}" is not a family id (open_redirect)`);
    else options.cveFamily = [...new Set(parts)].join(',').slice(0, 240);
  }
  options.cveKevOnly = body.cveKevOnly === true;
  const cveMaxFamilies = bounded(body.cveMaxFamilies, DEFAULT_SCAN_OPTIONS.cveMaxFamilies, 1, 19);
  if (cveMaxFamilies === null) errors.push('cveMaxFamilies: 1-19 probes');
  else options.cveMaxFamilies = cveMaxFamilies;
  if (options.cveYears) options.libraryStage = true;

  /* Login credentials. Held in memory for this scan only: they are handed to
       the browser, never written to the database or the log. */
    const creds = body.credentials || {};
    /* A saved auth profile supplies the credentials instead. The name is not a
       secret; the password stays in the gitignored profile file. */
    if (typeof body.authProfile === 'string' && body.authProfile.trim()) {
      options.authProfile = body.authProfile.trim().toLowerCase().slice(0, 32);
      options.browserSession = true;
    }
    if (creds && (creds.username || creds.password)) {
    const username = String(creds.username || '');
    const password = String(creds.password || '');
    if (!username || !password) {
      errors.push('credentials: both username and password are required');
    } else if (username.length > 200 || password.length > 400) {
      errors.push('credentials: username max 200 chars, password max 400 chars');
    } else {
      options.credentials = {
        username,
        password,
        loginUrl: typeof creds.loginUrl === 'string' ? creds.loginUrl.trim().slice(0, 2048) : '',
      };
      /* A form login needs the browser; enabling it implicitly is less
         surprising than silently ignoring the credentials. */
      options.browserSession = true;
    }
  }

  /* Named identities for the scan's access-control families. Same validation
     as /api/scripts/run: a malformed role file is a 400 here, not a throw
     halfway through a running scan. Values are held in memory for this run
     only and are never persisted, logged or echoed back. */
  if (body.roles !== undefined && body.roles !== null && body.roles !== '') {
    const bytes = Buffer.byteLength(typeof body.roles === 'string' ? body.roles : JSON.stringify(body.roles));
    if (bytes > 16 * 1024) {
      errors.push('roles: payload above 16 KB');
    } else {
      try {
        const parsed = scriptRoles.parseRoles(body.roles);
        if (!parsed.size) throw new Error('no identity found');
        options.roles = body.roles;
      } catch (err) {
        errors.push(`roles: ${String(err.message || err).slice(0, 200)}`);
      }
    }
  }

  return { options, errors };
}

/**
 * Turn a stage result into one actionable sentence. Exit codes alone are
 * useless to an operator: "code=1" hid a missing-templates problem for a
 * whole scan, and an empty artifact is usually not an error at all.
 */
function diagnoseStage(stage, result, ctx = {}) {
  const stderr = (result.stderrTail || []).join('\n');
  const reason = (re) => {
    const line = stderr.split('\n').map((l) => l.trim()).find((l) => l && re.test(l)) || '';
    return clean(line).slice(0, 160);
  };

  if (result.error && /ENOENT|not found|no such file/i.test(result.error)) {
    return `${stage} could not start: ${clean(result.error)}. Install it or pin its path in config/tools.json.`;
  }
  /* A stage that used only its own slice stopped on schedule. That is normal
     pipeline behaviour, not a fault, so it gets its own sentence and the
     operator is told the truth about which clock ran out. */
  if (ctx.stageShareExpired) {
    return `${stage} used its ${ctx.stageShareLabel || 'allocated'} share of the scan budget and was stopped on schedule; its results were kept and the scan continued to the next stage. Raise Budget under Advanced options if this stage needs a longer crawl.`;
  }
  if (ctx.timedOut) {
    return `${stage} ran out of its ${ctx.timeoutMinutes || 'scan'} minute budget and was stopped; whatever it had found was kept. Narrow severity/tags, lower Max endpoints, or raise Budget under Advanced options to finish the pass.`;
  }
  if (result.killed && ctx.wasKilled) return `${stage} was terminated by the operator (kill switch or watchdog).`;

  if (result.code !== 0) {
    if (/no templates|templates? (not found|missing)|could not find any templates|no template provided/i.test(stderr)) {
      return `${stage} has no templates installed. Run "nuclei -update-templates" (or clone the nuclei-templates repo) and scan again.`;
    }
    if (/dial tcp|no such host|connection refused|i\/o timeout|context deadline|TLS handshake/i.test(stderr)) {
      return `${stage} could not reach the target: ${reason(/dial tcp|no such host|connection refused|timeout|context deadline|TLS handshake/i)}. Network path, DNS or the target's firewall is the usual cause.`;
    }
    if (/x509|certificate has expired|certificate is not valid/i.test(stderr)) {
      return `${stage} hit a TLS certificate error: ${reason(/x509|certificate/i)}. The endpoint may be self-signed or expired.`;
    }
    if (/access is denied|permission denied|EACCES|EPERM/i.test(stderr)) {
      return `${stage} was blocked by the OS: ${reason(/access is denied|permission denied|EACCES|EPERM/i)}. Antivirus or file permissions are the usual cause.`;
    }
    const tail = stderr.split('\n').map((l) => l.trim()).filter(Boolean).pop();
    if (tail) return `${stage} exited with code ${result.code}: ${clean(tail).slice(0, 200)}`;
    return `${stage} exited with code ${result.code} and printed nothing. That usually means the process was killed from outside (antivirus, EDR, out of memory) or crashed inside the binary - re-run it and watch the Raw tab.`;
  }

  if (!result.artifactLines) {
    switch (stage) {
      case 'subfinder':
        return 'subfinder returned no names: the domain has little public footprint, or the sources rate-limited this IP. Add seed URLs under Advanced options to carry on anyway.';
      case 'dnsx':
        return 'dnsx resolved no hosts. The pipeline continued by probing every discovered name with httpx, which resolves DNS itself.';
      case 'httpx':
        return 'No host answered HTTP/HTTPS. Often the names are internal-only, a WAF is blocking non-browser clients, or the site listens on non-standard ports - set them under Advanced options.';
      case 'katana':
        return 'The crawl added no new endpoints (single-page or JS-rendered sites do this). nuclei scanned the root URLs instead.';
      case 'nuclei': {
        const stats = result.stats || {};
        const templates = ctx.templates || 0;
        const endpoints = ctx.endpoints || 0;
        const tags = ctx.tags || '';
        const severity = ctx.severity || 'configured severities';
        const challenged = ctx.challenge;
        const rejected = stats.requests ? stats.errors / stats.requests : 0;
        const coverage = `${templates ? `${templates} template(s)` : 'the template set'} × ${endpoints} endpoint(s)`;

        /* Only blame a CDN when a challenge was actually fingerprinted at probe
           time. The old text mentioned Cloudflare unconditionally, which made a
           clean zero look like a block and hid the real coverage numbers. */
        if (challenged && challenged.blocked) {
          return `0 matches on the endpoints nuclei could reach: ${challenged.blocked} of ${challenged.total} live URL(s) were challenge-protected (${challenged.vendors.join(', ')}) and were excluded before the scan. This result covers only the unprotected remainder — the challenged hosts were never tested.`;
        }
        if (rejected > 0.1) {
          return `${Math.round(rejected * 100)}% of nuclei's ${stats.requests} request(s) were rejected (403/timeout) across ${coverage}, and no bot-challenge page was fingerprinted — something is filtering the scanner. Verify the egress IP, then retry with a session cookie under Advanced options.`;
        }
        if (stats.requests > 0) {
          return `0 matches, clean run: ${coverage} · ${stats.requests} request(s) · no rejected requests and no challenge page. Severity ${severity}${tags ? ` · tags ${tags}` : ''}. The templates executed normally, so this is a real negative for that selection — widen severity or tags if you expected coverage.`;
        }
        return `nuclei produced no request at all (${coverage}); the template selection probably matched nothing installed. Check the tag/severity filter or run "nuclei -update-templates".`;
      }
      default:
        return `${stage} produced no output.`;
    }
  }

  return '';
}

/** Broadcast a diagnosis and keep it for the scan summary. */
function reportDiagnosis(scan, stage, result, ctx = {}) {
  const text = diagnoseStage(stage, result, ctx);
  if (!text) return '';
  scan.diagnoses = scan.diagnoses || [];
  scan.diagnoses.push({ stage, text, at: new Date().toISOString() });
  /* Persist it too: the in-memory copy dies with the scan registry, so after a
     reload or restart the operator saw "failed" with no explanation. */
  try {
    store.addEvents(scan.id, stage, [{ stream: 'operator', line: `[nexus] diagnosis · ${text}` }]);
  } catch (_) {
    /* history is best-effort */
  }
  broadcast(scan.id, {
    type: 'diagnosis',
    scanId: scan.id,
    stage,
    data: text,
    ts: new Date().toISOString(),
  });
  return text;
}

/**
 * CDN / WAF challenge fingerprint.
 *
 * A 403 from Cloudflare's managed challenge is not "nothing to find" - it is
 * "the scanner was never allowed to look". Distinguishing the two stops a scan
 * from reporting calm when it was actually locked out.
 */
/* Challenge / edge-denial detection lives in lib/challenge-detect.js so the
   pipeline and its tests share one definition. */

/**
 * subfinder -> dnsx -> httpx -> katana -> nuclei. Each stage is scope-gated on
 * the previous stage's output, reports progress while it runs, and explains
 * itself when it finishes with nothing.
 */
/**
 * Prove the egress proxy works before the first target packet.
 *
 * A proxy option that silently fails open is worse than no proxy: the operator
 * believes the scan is masked while every request leaves from the host IP. One
 * request to an IP echo service through the same dispatcher catches a dead
 * proxy, a wrong port, or a CONNECT-denying network before subfinder starts.
 */
async function checkEgress(proxy) {
  if (!proxy) return { ok: true, ip: null };
  if (process.env.NEXUS_PROXY_CHECK === '0') return { ok: true, ip: null, skipped: 'disabled' };
  const socks = require('./lib/socks5');
  const parsed = socks.parseProxy(proxy);
  if (!parsed) return { ok: false, error: 'proxy must be http(s):// or socks5://host:port' };
  const { fetch, ProxyAgent, Agent } = require('undici');
  /* SOCKS5 used to be skipped here, so a broken exit was only discovered by
     the stage that used it. The dialer makes the same check possible for both
     schemes: one request to an IP echo service through the real exit. */
  const dispatcher = parsed.isSocks
    ? new Agent({ connect: socks.socksConnector(parsed, { timeoutMs: 8000 }) })
    : new ProxyAgent(proxy);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await fetch('https://api.ipify.org?format=json', { dispatcher, signal: controller.signal });
    const text = await res.text().catch(() => '');
    /* A 429/5xx from the echo service is not a dead proxy: the request reached
       it through the exit. The scan needs proof that egress works; the exit IP
       is nice-to-have. See lib/egress.js for the policy. */
    return require('./lib/egress').interpretEcho(res.status, text);
  } catch (err) {
    return { ok: false, error: err.name === 'AbortError' ? 'timeout' : err.message };
  } finally {
    clearTimeout(timer);
    try { await dispatcher.close(); } catch (_) {}
  }
}

/**
 * Read the JavaScript a scan already fetched and pull routes out of it.
 *
 * Why this exists: `katana` returns linked URLs only, and a single-page app
 * links nothing. The routes live as string literals in the bundle, so the
 * endpoint list for a React/Vue app is one homepage and the probe stages have
 * nothing to inject into. This closes that gap without a second crawler.
 *
 * Bounded on purpose - at most MINE_MAX_SCRIPTS bundles and one map per
 * script. Mining is additive: it appends endpoints, it never removes the
 * crawler's, and every failure is a warning rather than a stage failure.
 */
async function mineJsEndpoints(scan, live, apex, exactHost, options, allowUrl, deadline = null) {
  const MINE_MAX_SCRIPTS = Math.max(1, Math.min(40, Number(options.jsMineScripts) || 12));
  const MAX_BODY_BYTES = 6_000_000;
  const result = { paths: [], scripts: 0, pages: 0, bundles: 0, maps: 0, cached: 0, bytes: 0, requests: 0 };

  /* No crawl values means nothing to fetch. Running anyway produced the
     misleading "no script fetched (ERR_INVALID_URL)" line - the error came from
     `new URL(undefined)` inside the stage, not from the target. Say what is
     actually true and issue zero requests. */
  const candidatesIn = (Array.isArray(live) ? live : []).map((e) => (typeof e === 'string' ? e : e && e.url)).filter(Boolean);
  if (!candidatesIn.length) {
    result.skipped = 'nothing to mine: the crawl returned no URL';
    return result;
  }

  /* The scope gate belongs to the scan, not to this stage. Fail closed when a
     caller forgets it: mining is additive, so yielding nothing is recoverable,
     while probing a URL the scan never authorised is not. */
  const scopeGate = typeof allowUrl === 'function' ? allowUrl : () => false;

  /* Requests, bytes and the scan deadline are enforced BEFORE a fetch, not
     counted after one. The cap covers pages, bundles and source maps together;
     the byte cap is per response and for the stage. */
  const budget = new Budget({
    requests: MINE_MAX_SCRIPTS + 6,
    bytes: 24_000_000,
    deadline,
    label: 'js-mine',
  });

  /* Discovery cache: URL + access scope + parser version. A cache failure is a
     miss, never a stage failure; cached routes are re-checked against the
     current scope before they enter the result. */
  const cache = options.jsMineCache === false ? null : new DiscoveryCache({
    dir: options.jsMineCacheDir || process.env.NEXUS_JS_CACHE_DIR || path.join(ROOT, 'config', '.cache', 'js-discovery'),
    version: `${require('./package.json').version}:js-mine/2`,
    scope: [apex, exactHost || '', options.seedPath || ''].join('|'),
  });

  /* Live rows arrive as `{ url }` objects from the crawl and as bare strings
     from the resume path. Normalise ONCE, so the page loop below reads a URL
     and never `entry.url` off a string. */
  const pageCandidates = [];
  for (const entry of Array.isArray(live) ? live : []) {
    if (pageCandidates.length >= MINE_MAX_SCRIPTS) break;
    const pageUrl = typeof entry === 'string' ? entry : entry && entry.url;
    if (!pageUrl) continue;
    /* Same-origin bundles only. A CDN script is a vendor library and its
       'routes' are not this application's surface. */
    try {
      const host = new URL(pageUrl).hostname.toLowerCase();
      if (host !== String(apex).toLowerCase() && !validateDiscoveredHost(host, apex, exactHost).ok) continue;
    } catch (_) { continue; }
    pageCandidates.push(pageUrl);
  }
  if (!pageCandidates.length) return result;

  const seenPaths = new Set();
  let lastError = '';

  /* Read at most `cap` bytes. `res.text()` has already consumed the body by the
     time a length check runs, so an oversized bundle is bounded while streaming
     and cancelled at the cap instead. */
  const readCapped = async (res, cap) => {
    if (cap <= 0) return { text: '', truncated: true };
    if (res.body && typeof res.body.getReader === 'function') {
      const reader = res.body.getReader();
      const chunks = [];
      let total = 0;
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.byteLength;
          if (total > cap) {
            try { await reader.cancel(); } catch (_) { /* already closed */ }
            return { text: '', truncated: true };
          }
          chunks.push(Buffer.from(value));
        }
      } finally {
        try { reader.releaseLock?.(); } catch (_) { /* released */ }
      }
      return { text: Buffer.concat(chunks).toString('utf8'), truncated: false };
    }
    const text = await res.text();
    return Buffer.byteLength(text) > cap
      ? { text: '', truncated: true }
      : { text, truncated: false };
  };

  /* Fetch with the scan's FULL URL policy, not just a host check, and follow
     redirects manually: a 302 from an in-scope host to an excluded path (or to
     another origin) must be refused before the destination is contacted. Each
     hop is a budgeted request. Conditional headers let an unchanged resource
     answer 304 and reuse its cached routes. */
  const MAX_REDIRECTS = 5;
  const fetchText = async (url) => {
    let current = String(url);
    for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
      if (!scopeGate(current)) {
        lastError = 'scope: refused before fetch';
        return { text: '', url: current };
      }
      if (budget.remainingBytes() <= 0) {
        budget.exhaust('bytes');
        lastError = 'budget: bytes';
        return { text: '', url: current };
      }
      const slot = budget.take();
      if (!slot.ok) {
        lastError = `budget: ${slot.reason}`;
        return { text: '', url: current };
      }
      const pacer = options.hostPacer;
      const host = (() => { try { return new URL(current).hostname; } catch (_) { return null; } })();
      if (pacer && host && typeof pacer.before === 'function') await pacer.before(host);
      let res;
      try {
        const headers = { 'User-Agent': DEFAULT_USER_AGENT };
        for (const line of Array.isArray(options.headers) ? options.headers : []) {
          const idx = String(line).indexOf(':');
          if (idx > 0) headers[String(line).slice(0, idx).trim()] = String(line).slice(idx + 1).trim();
        }
        if (cache) Object.assign(headers, cache.conditional(current));
        const fetchOpts = {
          redirect: 'manual',
          signal: AbortSignal.timeout(10000),
          headers,
        };
        if (options.proxy && !options.fetch && /^https?:/i.test(String(options.proxy))) {
          try {
            const { ProxyAgent } = require('undici');
            fetchOpts.dispatcher = new ProxyAgent(String(options.proxy));
          } catch (_) { /* undici optional */ }
        }
        res = await fetch(current, fetchOpts);
        if (fetchOpts.dispatcher && typeof fetchOpts.dispatcher.close === 'function') {
          fetchOpts.dispatcher.close().catch(() => {});
        }
      } catch (err) {
        lastError = String((err && (err.cause && err.cause.code)) || err.message || err).slice(0, 80);
        return { text: '', url: current };
      }
      if (pacer && host && typeof pacer.note === 'function') {
        pacer.note(host, { status: res.status, headers: res.headers });
      }
      if (Number(res.status) === 304) {
        if (cache) cache.touch(current);
        const entry = cache ? cache.get(current) : null;
        return {
          text: '',
          url: current,
          notModified: true,
          cachedRoutes: entry ? entry.routes : [],
          cachedScriptUrls: entry && Array.isArray(entry.scriptUrls) ? entry.scriptUrls : [],
        };
      }
      if ([301, 302, 303, 307, 308].includes(Number(res.status))) {
        const location = res.headers && typeof res.headers.get === 'function'
          ? res.headers.get('location')
          : null;
        if (!location) {
          lastError = `HTTP ${res.status} without a location`;
          return { text: '', url: current };
        }
        let next;
        try { next = new URL(location, current).toString(); } catch (_) {
          lastError = 'redirect: invalid location';
          return { text: '', url: current };
        }
        if (!/^https?:\/\//i.test(next)) {
          lastError = 'redirect: refused scheme';
          return { text: '', url: current };
        }
        current = next;
        continue;
      }
      if (!res.ok) {
        lastError = `HTTP ${res.status}`;
        return { text: '', url: current };
      }
      const cap = Math.min(MAX_BODY_BYTES, budget.remainingBytes() === Infinity ? MAX_BODY_BYTES : budget.remainingBytes());
      const { text, truncated } = await readCapped(res, cap);
      if (truncated) {
        lastError = `response above ${cap} byte(s)`;
        return { text: '', url: current };
      }
      const size = Buffer.byteLength(text);
      if (!budget.spendBytes(size)) {
        lastError = 'budget: bytes';
        return { text: '', url: current };
      }
      const etag = res.headers && typeof res.headers.get === 'function' ? res.headers.get('etag') : null;
      const lastModified = res.headers && typeof res.headers.get === 'function' ? res.headers.get('last-modified') : null;
      return { text, url: current, etag, lastModified };
    }
    lastError = `redirect: more than ${MAX_REDIRECTS} hop(s)`;
    return { text: '', url: current };
  };

  const acceptRoute = (absolute) => {
    let parsed;
    try { parsed = new URL(absolute); } catch (_) { return false; }
    if (!validateDiscoveredHost(parsed.hostname, apex, exactHost).ok) return false;
    if (!scopeGate(absolute)) return false;
    if (seenPaths.has(absolute)) return false;
    seenPaths.add(absolute);
    result.paths.push(absolute);
    return true;
  };

  const absorb = (text, baseUrl) => {
    result.bytes += text.length;
    const accepted = [];
    for (const route of jsMine.extractPaths(text, { limit: 400, preserveQuery: true, expandTemplates: true })) {
      let absolute;
      try { absolute = new URL(route, baseUrl).toString(); } catch (_) { continue; }
      if (acceptRoute(absolute)) accepted.push(absolute);
    }
    for (const rawUrl of jsMine.extractUrls(text)) {
      if (acceptRoute(rawUrl)) accepted.push(rawUrl);
    }
    return accepted;
  };

  const absorbCached = (routes, baseUrl) => {
    const accepted = [];
    for (const route of Array.isArray(routes) ? routes : []) {
      let absolute;
      try { absolute = new URL(String(route), baseUrl).toString(); } catch (_) { continue; }
      if (acceptRoute(absolute)) accepted.push(absolute);
    }
    return accepted;
  };

  /* The pages themselves first: inline scripts and a manifest live there. */
  for (const pageUrl of pageCandidates.slice(0, 6)) {
    if (result.scripts >= MINE_MAX_SCRIPTS) break;
    const page = await fetchText(pageUrl);
    let scriptsForPage = [];
    if (page.notModified) {
      result.cached += 1;
      absorbCached(page.cachedRoutes, page.url);
      if (options.revalidateBundles !== true) continue;
      scriptsForPage = Array.isArray(page.cachedScriptUrls) ? page.cachedScriptUrls : [];
    } else if (!page.text) {
      if (budget.exhausted) break;
      continue;
    } else {
      result.pages += 1;
      result.scripts += 1;
      const pageRoutes = absorb(page.text, page.url);
      const nextInfo = jsMine.nextManifestRoutes(page.text, page.url);
      for (const r of nextInfo.routes) {
        try {
          const abs = new URL(r, page.url).toString();
          if (acceptRoute(abs)) pageRoutes.push(abs);
        } catch (_) { /* ignore */ }
      }
      scriptsForPage = [...new Set([...nextInfo.manifests, ...jsMine.scriptUrls(page.text, page.url)])];
      if (cache) cache.save(page.url, {
        etag: page.etag,
        lastModified: page.lastModified,
        routes: pageRoutes,
        scriptUrls: scriptsForPage.slice(0, 20),
      });
    }
    for (const scriptUrl of scriptsForPage.slice(0, 10)) {
      /* Check the cap BEFORE fetching the next bundle. The old loop fetched
         first and checked after, so a 12-script cap could read 13 sources. */
      if (result.scripts >= MINE_MAX_SCRIPTS || budget.exhausted) break;
      let host;
      try { host = new URL(scriptUrl).hostname; } catch (_) { continue; }
      if (!validateDiscoveredHost(host, apex, exactHost).ok) continue;
      const bundle = await fetchText(scriptUrl);
      if (bundle.notModified) {
        result.cached += 1;
        absorbCached(bundle.cachedRoutes, bundle.url);
        continue;
      }
      if (!bundle.text) continue;
      result.bundles += 1;
      result.scripts += 1;
      let bundleRoutes = absorb(bundle.text, bundle.url);
      const manifestRoutes = jsMine.nextManifestRoutes(bundle.text, bundle.url).routes;
      for (const r of manifestRoutes) {
        try {
          const abs = new URL(r, bundle.url).toString();
          if (acceptRoute(abs)) bundleRoutes.push(abs);
        } catch (_) { /* ignore */ }
      }

      /* Source map: un-minified original, and the richest source of routes. */
      const mapUrl = jsMine.sourceMapFor(bundle.text, bundle.url);
      if (mapUrl && !budget.exhausted) {
        let mapHost;
        try { mapHost = new URL(mapUrl).hostname; } catch (_) { mapHost = null; }
        /* A map on a third-party CDN is that vendor's, not the target's. */
        if (mapHost && !validateDiscoveredHost(mapHost, apex, exactHost).ok) continue;
        const map = await fetchText(mapUrl);
        if (map.notModified) {
          result.cached += 1;
          bundleRoutes = bundleRoutes.concat(absorbCached(map.cachedRoutes, map.url));
        } else if (map.text && jsMine.looksLikeMap(map.text)) {
          result.maps += 1;
          const { contents } = jsMine.sourcesFromMap(map.text);
          const mapRoutes = absorb(contents.join('\n'), map.url);
          bundleRoutes = bundleRoutes.concat(mapRoutes);
          if (cache) cache.save(map.url, { etag: map.etag, lastModified: map.lastModified, routes: mapRoutes });
        }
      }
      if (cache) cache.save(bundle.url, {
        etag: bundle.etag,
        lastModified: bundle.lastModified,
        routes: bundleRoutes,
        mapUrl: mapUrl || null,
      });
    }
    if (budget.exhausted) break;
  }

  result.requests = budget.usedRequests;
  result.budget = budget.snapshot();
  result.errors = lastError || '';
  return result;
}

async function runPipeline(scan, target) {
  const apex = target.apex_domain;
  const wildcard = Boolean(target.wildcard_scope);
  const subsFile = path.join(LOG_DIR, `${scan.id}.subs.txt`);
  const hostsFile = path.join(LOG_DIR, `${scan.id}.hosts.txt`);
  const liveFile = path.join(LOG_DIR, `${scan.id}.live.txt`);
  const endpointFile = path.join(LOG_DIR, `${scan.id}.endpoints.txt`);

  /** Deduplicated per-scan asset registry: subdomains, hosts, URLs, endpoints. */
  const seen = { subdomain: new Set(), host: new Set(), url: new Set(), endpoint: new Set() };

  const emitAsset = (kind, value, meta = {}) => {
    const v = String(value || '').trim();
    if (!v || seen[kind].has(v)) return;
    seen[kind].add(v);
    /* Persist as well as broadcast. Assets used to exist only as WebSocket
       frames, so a second scan had nothing to diff against and continuous
       monitoring was impossible by construction, not by omission. */
    try {
      store.addAsset({ targetId: target.id, kind, value: v, scanId: scan.id, meta });
    } catch (_) { /* a full or locked DB must not kill the pipeline */ }
    scan.counts.subdomains = seen.subdomain.size;
    scan.counts.hosts = seen.host.size;
    scan.counts.urls = seen.url.size;
    scan.counts.endpoints = seen.endpoint.size;
    broadcast(scan.id, {
      type: 'asset',
      scanId: scan.id,
      stage: scan.stage,
      data: { kind, value: v.slice(0, 2048), ...meta },
      ts: new Date().toISOString(),
    });
  };

  const progress = (stage) => {
    broadcast(scan.id, {
      type: 'progress',
      scanId: scan.id,
      stage,
      data: { ...scan.counts },
      ts: new Date().toISOString(),
    });
  };

  const httpUrl = (value) => {
    try {
      const parsed = new URL(value);
      return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed : null;
    } catch (_) {
      return null;
    }
  };

  const options = scan.options || DEFAULT_SCAN_OPTIONS;
  /* Scope shape for this scan.
     exact   - one host, the one the operator named; subfinder never runs and
               any other host the tools return is dropped.
     imported- a HackerOne CSV was imported and enforcement is on, so every URL
               must match an entry (host, plus the listed path for URL rows). */
  const exactScope = options.scopeMode === 'exact';
  const exactHost = (() => {
    if (!exactScope) return null;
    try {
      return new URL(options.seedUrls[0]).hostname.toLowerCase();
    } catch (_) {
      return String(apex || '').toLowerCase();
    }
  })();
  const seedPath = (() => {
    if (!exactScope || !options.seedUrls || !options.seedUrls[0]) return '';
    try {
      const pathname = new URL(options.seedUrls[0]).pathname.replace(/\/+$/, '');
      return pathname === '' ? '' : pathname;
    } catch (_) { return ''; }
  })();
  const importedScope = scopeTargets.enforced() ? scopeTargets.readDoc() : null;

  /* Apex host for URL-level scope. A target may be stored as a URL, so take its
     hostname and compare host-to-host. */
  const apexHost = (() => {
    const raw = String(apex || '').trim().toLowerCase();
    if (!raw) return '';
    if (/^[a-z]+:\/\//i.test(raw)) {
      try { return new URL(raw).hostname.toLowerCase(); } catch (_) { return ''; }
    }
    return raw.replace(/\/.*$/, '');
  })();

  /** URL-level gate. Hosts are checked by validateDiscoveredHost; this adds the
      path prefix for a submitted URL and the imported list for everything. */
  const allowUrl = (rawUrl) => {
    let parsed;
    try { parsed = new URL(String(rawUrl)); } catch (_) { return false; }
    if (exactScope) {
      if (parsed.hostname.toLowerCase() !== exactHost) return false;
      if (seedPath) {
        const pathname = parsed.pathname.replace(/\/+$/, '') || '/';
        if (!(pathname === seedPath || pathname.startsWith(`${seedPath}/`))) return false;
      }
    }
    /* Apex discipline in EVERY mode, not only exact/imported.
       The crawler has had this since `-fs fqdn -cs <apex regex>`; the browser
       harvest did not, and it captures the page's THIRD-PARTY traffic. Measured
       on a live run: all 30 mined injection points were on global.ketchcdn.com,
       a consent-management CDN the target merely loads. With no imported program
       scope this gate returned true for every origin, so those points were one
       wiring change away from being probed. A page loading a third party does
       not authorise testing it. */
    if (!exactScope && apexHost && !inApexScope(parsed.hostname, apexHost)) return false;
    if (isOutOfScope(parsed.hostname)) return false;
    if (importedScope && !scopeTargets.match(importedScope.entries, parsed.href)) return false;
    return true;
  };

  if (exactScope) {
    broadcast(scan.id, {
      type: 'log',
      scanId: scan.id,
      stage: 'nexus',
      raw: false,
      data: `[nexus] exact scope · ${exactHost}${seedPath ? seedPath : ''} · subdomain enumeration disabled`,
      ts: new Date().toISOString(),
    });
  }

  const skip = new Set(options.skipStages);
  /* Budget is wall-clock for the whole scan, not per stage. The old code gave
     every stage the full timeout, so subfinder 15m + katana 15m + nuclei 15m
     could run for 45 minutes under a UI that promised 20. */
  const totalBudgetMs = scan.timeoutMs || SCAN_TIMEOUT_MS;
  const deadline = Date.now() + totalBudgetMs;
  /* Shared by the internal stages that can consult it: JS mining and the library
     verifier. External tools keep their own retry logic and are reported on
     their own counters, not paced from here. */
  const hostPacer = options.hostPacer && typeof options.hostPacer.note === 'function'
    ? options.hostPacer
    : new HostPacer();
  options.hostPacer = hostPacer;
  /* The diagnosis needs the same numbers the stage got, otherwise it can only
     say "timed out" without saying which clock. */
  const stageCtx = (stage, result, extra = {}) => {
    const timing = stageTimeInfo(stage, totalBudgetMs, deadline - Date.now());
    return {
      stageShareExpired: Boolean(result && result.stageShareExpired),
      stageShareLabel: humanDuration(timing.clockMs),
      totalBudgetMinutes: Math.round(totalBudgetMs / 60_000),
      timeoutMinutes: Math.round(totalBudgetMs / 60_000),
      ...extra,
    };
  };

  const stageArgs = (stage) => {
    const timing = stageTimeInfo(stage, totalBudgetMs, deadline - Date.now());
    return {
      timeoutMs: timing.clockMs,
      totalBudgetMs,
      shareLimited: timing.shareLimited,
    };
  };

  /* Every HTTP-speaking tool gets the same exit. Two exceptions:
     - subfinder's -proxy only documents HTTP, so a SOCKS URL is not passed
       there (it queries passive sources, not the target);
     - dnsx's -proxy accepts SOCKS5 ONLY. Handing it `http://…` makes the
       binary exit 1 with "unknown scheme: http", which is why the dnsx stage
       failed on every scan that used an HTTP proxy. */
  const proxyArgsFor = (tool) => {
    if (!options.proxy) return [];
    const socks = /^socks/i.test(options.proxy);
    if (tool === 'subfinder') return [];
    if (tool === 'dnsx' && !socks) return [];
    return ['-proxy', options.proxy];
  };

  if (options.proxyMode === 'auto') {
    /* Scrape + verify a public pool, then use its first proven exit as
       options.proxy. Everything downstream (proxyArgsFor, the probe stage, the
       library stage) already speaks one proxy string, so the pool resolves to
       one here and rotation happens per stage. An empty pool is a hard stop:
       continuing directly would leak the operator's address, which is the one
       thing the proxy was selected to prevent. */
    const egressPool = await proxyPool.resolveEgress({
      proxyMode: 'auto',
      proxyWant: options.proxyWant,
      proxyRefresh: options.proxyRefresh,
    });
    if (!egressPool.ok) {
      const message = `egress pool unavailable: ${egressPool.error} - ${egressPool.detail}`;
      broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'nexus', data: `[nexus] ${message}` });
      try { store.addEvents(scan.id, 'nexus', [{ stream: 'stderr', line: `[nexus] ${message}` }]); } catch (_) {}
      throw new Error(message);
    }
    const chosen = egressPool.pool.next();
    options.proxy = chosen.proxy;
    options.egressPool = egressPool;
    const line = `[nexus] egress pool · ${egressPool.size} proven exit(s) · using ${proxyLabel(chosen.proxy)}`
      + `${egressPool.note ? ` · ${egressPool.note}` : ''}`;
    broadcast(scan.id, { type: 'log', scanId: scan.id, stage: 'nexus', raw: false, data: line, ts: new Date().toISOString() });
    try { store.addEvents(scan.id, 'nexus', [{ stream: 'operator', line }]); } catch (_) {}
  }

  if (options.proxy) {
    const egress = await checkEgress(options.proxy);
    if (!egress.ok) {
      const message = `proxy egress check failed: ${egress.error} (${proxyLabel(options.proxy)})`;
      broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'nexus', data: `[nexus] ${message}` });
      try { store.addEvents(scan.id, 'nexus', [{ stream: 'stderr', line: `[nexus] ${message}` }]); } catch (_) {}
      throw new Error(message);
    }
    const line = egress.ip
      ? `[nexus] egress · ${egress.ip} via ${proxyLabel(options.proxy)}`
      : `[nexus] egress · ${proxyLabel(options.proxy)} (exit IP unknown${egress.status ? ` · echo HTTP ${egress.status}` : ''}${egress.skipped ? ` · ${egress.skipped}` : ''})`;
    broadcast(scan.id, { type: 'log', scanId: scan.id, stage: 'nexus', raw: false, data: line, ts: new Date().toISOString() });
    try { store.addEvents(scan.id, 'nexus', [{ stream: 'operator', line }]); } catch (_) {}
  }

  /* Counting matching templates costs 5-20 s because nuclei loads its index
     first. Kick it off now so it finishes while subfinder/dnsx/httpx/katana
     work, instead of delaying the nuclei stage (a 30 s inline timeout is what
     silently disabled the budget trim on a real scan). */
  const nucleiTool = resolveTool('nuclei');
  const templateCountPromise =
    nucleiTool.ok && !skip.has('nuclei')
      ? countNucleiTemplates(nucleiTool.cmd, nucleiTool.baseArgs, options, 120_000)
      : Promise.resolve(null);

  /* Optional operator-supplied seeds: the only start-of-pipeline input that
     does not come from a tool. Validated at request time, re-checked here. */
  const seedHosts = [];
  for (const seed of options.seedUrls) {
    try {
      const host = new URL(seed).hostname.toLowerCase();
      if (validateDiscoveredHost(host, apex).ok && scopeTargets.allowsHost(host).ok) seedHosts.push(host);
      else if (validateDiscoveredHost(host, apex).ok) {
        broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'scope-filter', data: `seed host ${host} is outside the imported program scope` });
      }
    } catch (_) {
      /* unreachable: normaliseScanOptions already validated the URL */
    }
  }
  if (options.seedUrls.length) {
    broadcast(scan.id, {
      type: 'log',
      scanId: scan.id,
      stage: 'nexus',
      raw: false,
      data: `[nexus] ${options.seedUrls.length} seed URL(s) queued: ${[...new Set(seedHosts)].join(', ').slice(0, 300)}`,
      ts: new Date().toISOString(),
    });
  }

  /* ---------------- 1. subfinder: subdomain enumeration ---------------- */
  const subfinder = resolveTool('subfinder');
  const accepted = wildcard ? [] : [apex];
  let rejected = 0;

  if (skip.has('subfinder') || exactScope) {
    broadcast(scan.id, {
      type: 'log',
      scanId: scan.id,
      stage: 'subfinder',
      raw: false,
      data: exactScope
        ? `[nexus] subfinder skipped · exact scope keeps only ${exactHost}`
        : `[nexus] subfinder skipped by scan options - starting from ${seedHosts.length} seed host(s)`,
      ts: new Date().toISOString(),
    });
    stageState(scan.id, 'subfinder', 'skipped', { reason: exactScope ? 'exact-scope' : 'skipStages' });
  } else if (!subfinder.ok) {
    broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'subfinder', data: subfinder.reason });
    stageState(scan.id, 'subfinder', 'failed', { reason: subfinder.reason });
    reportDiagnosis(scan, 'subfinder', { code: -1, error: subfinder.reason, stderrTail: [], artifactLines: 0 });
  } else {
    const out = path.join(LOG_DIR, `${scan.id}.subfinder.out`);
    const result = await runStage(
      scan,
      'subfinder',
      subfinder.cmd,
      [...subfinder.baseArgs, '-d', apex, '-silent', '-all', ...proxyArgsFor('subfinder'), '-o', out],
      { ...stageArgs('subfinder'), progressFile: out, unit: 'subdomain(s)' }
    );
    reportDiagnosis(scan, 'subfinder', result, stageCtx('subfinder', result));
    if (scan.killed) return 'killed';

    for (const host of readLines(out)) {
      const check = validateDiscoveredHost(host, apex, exactHost);
      /* Host-level imported-scope gate: a DOMAIN CSV row must not admit its
         subdomains into dnsx/httpx. Path scope is still enforced per URL. */
      if (check.ok && scopeTargets.allowsHost(check.host).ok) accepted.push(check.host);
      else rejected += 1;
    }
    sanitizeFile(out);
  }

  for (const host of seedHosts) accepted.push(host);

  if (rejected) {
    broadcast(scan.id, {
      type: 'warn',
      scanId: scan.id,
      stage: 'scope-filter',
      data: `${rejected} discovered host(s) dropped as out of scope`,
    });
  }

  {
    const unique = [...new Set(accepted)];
    fs.writeFileSync(subsFile, unique.join('\n') + (unique.length ? '\n' : ''), 'utf8');
    for (const host of unique) emitAsset('subdomain', host);
  }
  progress('subfinder');

  if (!fs.existsSync(subsFile) || !readLines(subsFile).length) {
    broadcast(scan.id, {
      type: 'log',
      scanId: scan.id,
      stage: 'nexus',
      data: '[nexus] no in-scope hosts found - stopping before probe stages',
      ts: new Date().toISOString(),
    });
    return 'completed';
  }

  /* ---------------- 2. dnsx: resolution filter ---------------- */
  const dnsx = resolveTool('dnsx');
  const dnsxInputs = readLines(subsFile);
  /* dnsx answers "which of these names resolve". An IP literal is already an
     answer and dnsx prints nothing for it, so a lab/IP target used to show a
     scary "resolved 0 hosts" warning for a non-event. */
  const literalOnly = dnsxInputs.length > 0 && dnsxInputs.every((h) => net.isIP(h));

  if (literalOnly) {
    broadcast(scan.id, {
      type: 'log',
      scanId: scan.id,
      stage: 'dnsx',
      raw: false,
      data: '[nexus] dnsx skipped · every in-scope host is an IP literal, nothing to resolve',
      ts: new Date().toISOString(),
    });
    stageState(scan.id, 'dnsx', 'skipped', { reason: 'ip-target' });
    fs.copyFileSync(subsFile, hostsFile);
    for (const host of dnsxInputs) emitAsset('host', host);
  } else if (dnsx.ok && !skip.has('dnsx')) {
    if (options.proxy && !/^socks/i.test(options.proxy)) {
      broadcast(scan.id, {
        type: 'warn',
        scanId: scan.id,
        stage: 'dnsx',
        data: 'dnsx runs without the proxy: its -proxy accepts socks5 only, so an http(s) proxy would make it exit 1. DNS queries leave from this host.',
      });
    }
    const out = path.join(LOG_DIR, `${scan.id}.dnsx.jsonl`);
    const result = await runStage(
      scan,
      'dnsx',
      dnsx.cmd,
      /* -cname alongside -a: a takeover needs the CNAME chain, and dnsx will
         not report one it was not asked for. Without this the detector has
         nothing to grade and every dangling record stays invisible. */
      [...dnsx.baseArgs, '-l', subsFile, '-silent', '-json', '-a', '-cname', ...proxyArgsFor('dnsx'), '-o', out],
      { ...stageArgs('dnsx'), progressFile: out, unit: 'resolving host(s)' }
    );
    reportDiagnosis(scan, 'dnsx', result, stageCtx('dnsx', result));
    if (scan.killed) return 'killed';

    const resolved = [];
    /* CNAME chain per host, collected here because this is the only place the
       DNS answer is read. A host that resolves through a provider is the whole
       takeover hypothesis; the HTTP response only grades it. */
    const cnameByHost = new Map();
    for (const line of readLines(out)) {
      const record = parseDnsxRecord(line);
      if (!record) continue;
      if (!validateDiscoveredHost(record.host, apex, exactHost).ok) continue;
      resolved.push(record.host);
      if (record.cname) cnameByHost.set(record.host, record.cname);
      emitAsset('host', record.host, record.ip ? { ip: record.ip } : {});
      if (record.cname) emitAsset('host', record.host, { cname: record.cname });
    }
    scan.cnameByHost = cnameByHost;
    if (resolved.length) {
      fs.writeFileSync(hostsFile, [...new Set(resolved)].join('\n') + '\n', 'utf8');
    } else {
      /* dnsx can legitimately return nothing (or misparse); httpx resolves DNS
         itself, so fall back to every in-scope name instead of aborting. */
      broadcast(scan.id, {
        type: 'warn',
        scanId: scan.id,
        stage: 'dnsx',
        data: `dnsx resolved 0 hosts - falling back to probing all ${readLines(subsFile).length} in-scope name(s)`,
      });
      fs.copyFileSync(subsFile, hostsFile);
      for (const host of readLines(subsFile)) emitAsset('host', host);
    }
    sanitizeFile(out);
  } else {
    const why = skip.has('dnsx') ? 'dnsx skipped by scan options' : dnsx.reason;
    broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'dnsx', data: why });
    stageState(scan.id, 'dnsx', skip.has('dnsx') ? 'skipped' : 'failed', { reason: why });
    fs.copyFileSync(subsFile, hostsFile);
    for (const host of readLines(subsFile)) emitAsset('host', host);
  }
  progress('dnsx');

  if (!readLines(hostsFile).length) {
    broadcast(scan.id, {
      type: 'log',
      scanId: scan.id,
      stage: 'dnsx',
      data: '[nexus] no hosts resolved - stopping before probe stages',
      ts: new Date().toISOString(),
    });
    return 'completed';
  }

  /* ---------------- 3. httpx: live HTTP probe ---------------- */
  const httpx = resolveTool('httpx');
  if (!httpx.ok) {
    broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'httpx', data: httpx.reason });
    stageState(scan.id, 'httpx', 'failed', { reason: httpx.reason });
    return 'completed';
  }

  /* ---------------- 3a. optional browser session (JS challenge) ---------- */
  if (options.browserSession) {
    const bootHost = `https://${apex}`;
    const say = (text, warn = false) => {
      broadcast(scan.id, {
        type: warn ? 'warn' : 'log', scanId: scan.id, stage: 'nexus', raw: false,
        data: `[nexus] ${text}`, ts: new Date().toISOString(),
      });
      try {
        store.addEvents(scan.id, 'nexus', [{ stream: warn ? 'stderr' : 'operator', line: `[nexus] ${text}` }]);
      } catch (_) { /* history is best effort */ }
    };

    let session;
        /* A saved profile supplies the credentials so an authenticated scan is a
           dropdown choice rather than a form to re-fill every run. Explicit
           options.credentials still wins — an operator overriding a profile for
           one run must not be silently ignored. */
        let credentials = options.credentials || null;
        let usedProfile = null;
        if (!credentials && options.authProfile) {
          const profile = authProfile.get(options.authProfile);
          if (!profile) {
            say(`auth profile "${options.authProfile}" not found — running anonymously`, true);
          } else {
            credentials = { loginUrl: profile.loginUrl, username: profile.username, password: profile.password };
            usedProfile = profile;
            say(`auth profile "${profile.name}" · ${profile.username} @ ${profile.host}`);
          }
        }
        if (credentials) {
          const loginUrl = credentials.loginUrl || `${bootHost}/login.php`;
          say(`login · POSTing the form at ${loginUrl} as ${credentials.username}`);
          const auth = await browserSession.login(loginUrl, credentials.username, credentials.password, { proxy: options.proxy });
          if (usedProfile) authProfile.noteUse(usedProfile.name, auth);
          if (auth.ok) {
        session = auth;
        say(`login ${auth.signedIn ? 'ok' : 'UNCERTAIN'} · ${(auth.cookies || []).length} cookie(s) · landed on ${auth.url}`);
        if (!auth.signedIn) {
          say('the form submitted but no session marker appeared — the scan will run with whatever cookies the site set', true);
        }
      } else {
        say(`login failed · ${auth.code || ''} ${auth.reason || ''}`, true);
        say('falling back to an anonymous session', true);
        session = await browserSession.harvest(bootHost, { proxy: options.proxy });
      }
    } else {
      say(`browser session · opening ${bootHost} to clear any JS challenge before probing`);
      session = await browserSession.harvest(bootHost, { proxy: options.proxy });
    }
    if (!session.ok) {
      say(`browser session unavailable · ${session.reason}`, true);
    } else {
      const extra = browserSession.scannerHeaders(session);
      let added = 0;
      for (const header of extra) {
        if (!options.headers.includes(header)) { options.headers.push(header); added += 1; }
      }
      scan.session = { host: session.host, cookies: (session.cookies || []).length, cleared: session.cleared };
      say(`session ready · ${(session.cookies || []).length} cookie(s) · challenge ${session.cleared ? 'cleared' : 'STILL PRESENT'} · ${session.ms}ms · ${added} header(s) injected`);
      if (!session.cleared) {
        say('the challenge did not clear in the browser — the site may need an interactive solve, a different egress IP, or a login', true);
      }
    }
  }

  const httpxOut = path.join(LOG_DIR, `${scan.id}.httpx.jsonl`);
  const httpxResult = await runStage(
    scan,
    'httpx',
    httpx.cmd,
    [
      ...httpx.baseArgs,
      '-l', hostsFile,
      '-silent',
      '-json',
      '-status-code',
      '-title',
      '-tech-detect',
      '-timeout', '10',
      ...proxyArgsFor('httpx'),
      ...(options.ports ? ['-ports', options.ports] : []),
      ...options.headers.flatMap((header) => ['-H', header]),
      '-o', httpxOut,
    ],
    { ...stageArgs('httpx'), progressFile: httpxOut, unit: 'live URL(s)' }
  );
  reportDiagnosis(scan, 'httpx', httpxResult, stageCtx('httpx', httpxResult));
  if (scan.killed) return 'killed';

  const live = [];
  for (const line of readLines(httpxOut)) {
    try {
      const rec = JSON.parse(line);
      const url = typeof rec.url === 'string' ? rec.url : '';
      const parsed = httpUrl(url);
      if (!parsed) continue;
      if (!validateDiscoveredHost(parsed.hostname, apex, exactHost).ok) continue;
      if (!allowUrl(url)) { rejected += 1; continue; }
      const status = rec.status_code ?? rec.status ?? null;
      const title = String(rec.title || '').slice(0, 120);
      const verdict = challengeDetect.detectChallenge(rec);
      const entry = { url, status, title, cdn: String(rec.cdn_name || rec.webserver || ''), blocked: verdict.blocked, kind: verdict.kind || null };
      live.push(entry);
      emitAsset('url', url, status ? { status } : {});
      if (verdict.blocked) emitAsset('url', url, { status, blocked: true });
    } catch (_) {
      /* non-JSON line */
    }
  }

  /* Exact mode means the submitted URL itself is the target. httpx normalises
     a URL to scheme://host, which would drop the path the operator was
     authorised for, so the seed is added back after the filter. */
  if (exactScope) {
    for (const seed of options.seedUrls) {
      if (!allowUrl(seed)) continue;
      if (live.some((entry) => entry.url === seed)) continue;
      live.push({ url: seed, status: null, title: '', cdn: '', blocked: false, kind: null, seeded: true });
      emitAsset('url', seed, { seeded: true });
    }
  }

  /* A challenge page is not "nothing to find". Split the list so katana and
     nuclei never spend the budget on a page that answers 403 to every request. */
  const blocked = live.filter((l) => l.blocked);
  const scannable = live.filter((l) => !l.blocked);
  scan.challenge = blocked.length
    ? {
        total: live.length,
        blocked: blocked.length,
        vendors: [...new Set(blocked.map((b) => b.cdn || b.kind || 'unknown'))],
        sample: blocked.slice(0, 6).map((b) => ({ url: b.url, status: b.status, title: b.title })),
      }
    : null;

  if (blocked.length) {
    const vendor = scan.challenge.vendors.join(', ');
    const text =
      `${blocked.length} of ${live.length} live URL(s) answered with a bot challenge (${vendor}) instead of content. ` +
      'Cloudflare/Akamai challenges reject every non-browser request, so katana and nuclei were pointed at the ' +
      `${scannable.length} URL(s) that still answer. To test the challenged hosts you need one of: the programme ` +
      'allowlisting your egress IP, an authenticated session cookie passed under Advanced options, or a headless ' +
      'browser session that solves the challenge first.';
    scan.diagnoses = scan.diagnoses || [];
    scan.diagnoses.push({ stage: 'httpx', text, at: new Date().toISOString() });
    try {
      store.addEvents(scan.id, 'httpx', [{ stream: 'operator', line: `[nexus] challenge · ${text}` }]);
    } catch (_) {}
    broadcast(scan.id, {
      type: 'challenge',
      scanId: scan.id,
      stage: 'httpx',
      data: { ...scan.challenge, text },
      ts: new Date().toISOString(),
    });
  }

  fs.writeFileSync(liveFile, scannable.map((l) => l.url).join('\n') + (scannable.length ? '\n' : ''), 'utf8');
  fs.writeFileSync(
    path.join(LOG_DIR, `${scan.id}.blocked.txt`),
    blocked.map((l) => `${l.status}\t${l.cdn}\t${l.url}`).join('\n') + (blocked.length ? '\n' : ''),
    'utf8'
  );
  sanitizeFile(httpxOut);
  progress('httpx');

  /* ---------------- 3b. subdomain takeover ---------------- *
   * Graded here because this is where both halves exist: the CNAME chain from
   * dnsx and the HTTP response from httpx. A takeover needs both, so a pass
   * that only has one of them cannot decide anything. */
  if (scan.cnameByHost && scan.cnameByHost.size) {
    const known = [...scan.cnameByHost.entries()].filter(([, cname]) => takeover.isKnownProvider(cname));
    if (known.length) {
      broadcast(scan.id, {
        type: 'log',
        scanId: scan.id,
        stage: 'takeover',
        raw: false,
        data: `[nexus] takeover · ${known.length} host(s) resolve through a known provider · grading their responses`,
        ts: new Date().toISOString(),
      });
      const byHostname = new Map();
      for (const entry of live) {
        try { byHostname.set(new URL(entry.url).hostname.toLowerCase(), entry); } catch (_) {}
      }
      let claimed = 0;
      for (const [host, cname] of known) {
        const entry = byHostname.get(String(host).toLowerCase());
        if (!entry) continue;
        const response = entry._body === undefined ? null : { status: entry.status, body: entry._body };
        /* httpx's -json does not carry the body unless asked, so fall back to a
           single direct GET. One request per provider-backed host is cheap and
           the alternative is grading a status code, which is not evidence. */
        let graded = response;
        /* One direct GET per provider-backed host, because httpx's -json does
           not carry the body and a status code alone is not evidence. Skipped
           under mock tools (the hosts are fixtures, and reaching the real
           network from a test run is exactly what the mock guard prevents) and
           when the operator turned the extra request off. */
        const canFetch = process.env.NEXUS_ALLOW_MOCK_TOOLS !== '1' && options.takeoverFetch !== false;
        if (!graded && canFetch) {
          try {
            const probe = await fetch(entry.url, {
              method: 'GET',
              redirect: 'follow',
              signal: AbortSignal.timeout(8000),
              headers: { 'User-Agent': DEFAULT_USER_AGENT },
            });
            graded = { status: probe.status, body: (await probe.text()).slice(0, 100000) };
          } catch (_) {
            graded = { status: entry.status || 0, body: '' };
          }
        }
        if (!graded) graded = { status: entry.status || 0, body: '' };
        const hit = takeover.detect({ host, cname, response: graded });
        if (!hit) continue;
        claimed += 1;
        try {
          store.addFinding({
            targetId: target.id,
            scanId: scan.id,
            severity: hit.severity,
            title: hit.title,
            endpoint: entry.url,
            rawProof: JSON.stringify({ source: 'takeover', ...hit }),
            templateId: 'takeover',
            tags: 'takeover,dns',
            matcher: hit.cname,
            confidence: hit.confidence,
          });
          scan.counts.findings = (scan.counts.findings || 0) + 1;
          broadcast(scan.id, {
            type: 'finding',
            scanId: scan.id,
            data: {
              severity: hit.severity,
              title: hit.title,
              endpoint: entry.url,
              templateId: 'takeover',
              families: ['takeover'],
            },
            ts: new Date().toISOString(),
          });
        } catch (err) {
          broadcast(scan.id, {
            type: 'warn',
            scanId: scan.id,
            stage: 'takeover',
            data: `takeover finding could not be stored · ${String(err.message || err).slice(0, 160)}`,
          });
        }
      }
      broadcast(scan.id, {
        type: 'log',
        scanId: scan.id,
        stage: 'takeover',
        raw: false,
        data: claimed
          ? `[nexus] takeover · ${claimed} dangling record(s) confirmed - the provider answered that the resource does not exist`
          : `[nexus] takeover · ${known.length} provider-backed host(s) checked, none dangling`,
        ts: new Date().toISOString(),
      });
    }
  }

  if (!live.length) return 'completed';

  if (!scannable.length) {
    try {
      store.addEvents(scan.id, 'httpx', [{ stream: 'operator', line: '[nexus] every live URL is challenge-protected - stopping before katana/nuclei' }]);
    } catch (_) {}
    broadcast(scan.id, {
      type: 'log',
      scanId: scan.id,
      stage: 'nexus',
      raw: false,
      data: '[nexus] every live URL is challenge-protected - stopping before katana/nuclei (see the challenge note above)',
      ts: new Date().toISOString(),
    });
    return 'completed';
  }

  /* ---------------- 4. katana: crawl for endpoints ---------------- */
  const katana = resolveTool('katana');
  let nucleiInput = liveFile;
  if (katana.ok && !skip.has('katana')) {
    const out = path.join(LOG_DIR, `${scan.id}.katana.out`);
    const katanaResult = await runStage(
      scan,
      'katana',
      katana.cmd,
      [
              ...katana.baseArgs,
              '-list', liveFile,
              '-silent',
              '-d', String(options.katanaDepth),
              '-jc',
              /* 2.15M URLs from one apex is a crawl that costs more to select
                 from than to run. -fsu collapses value-shaped siblings
                 (/order/1, /order/2, ...) at the source; -mdp caps one host's
                 page budget; -fr drops assets that no template can exercise. */
              '-fsu',
              '-fst', '8',
              '-mdp', String(options.katanaMaxPages),
              '-mrs', '2097152',
              '-fr', '[.](?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp4|webm|mp3|wav)(?:$|[?])',
              ...proxyArgsFor('katana'),
              '-rl', String(options.rateLimit),
              '-ct', '3m',
              '-timeout', '10',
              /* Keep the crawler inside the authorised apex. katana's default scope is
                 "rdn" (registrable domain), which still treats every off-domain link it
                 discovers as an in-scope leaf: on a real scan 34.5% of 96,642 crawled
                 URLs were github.com, debian.org, mitre.org and similar - fetched from
                 the target's pages but never authorised. `-fs fqdn` plus an explicit
                 `-cs` regex anchored on this target keeps crawl AND output on the apex;
                 the JS-side validateDiscoveredHost stays as the second line. */
              '-fs', 'fqdn',
              '-cs', katanaScopeRegex(apex),
              ...options.headers.flatMap((header) => ['-H', header]),
              '-o', out,
            ],
      { ...stageArgs('katana'), progressFile: out, unit: 'endpoint(s)' }
    );
    reportDiagnosis(scan, 'katana', katanaResult, stageCtx('katana', katanaResult));
    if (scan.killed) return 'killed';

    const endpoints = [];
    for (const line of readLines(out)) {
      const parsed = httpUrl(rewriteLabAlias(line, apex));
      if (!parsed) continue;
      if (!validateDiscoveredHost(parsed.hostname, apex, exactHost).ok) continue;
      if (!allowUrl(parsed.href)) { rejected += 1; continue; }
      endpoints.push(parsed.href);
      emitAsset('endpoint', parsed.href);
    }
    /* ---- JavaScript mining ----
     * A crawler only finds linked URLs. An SPA puts its routes in a bundle, so
     * a katana crawl of a React app returns the homepage and the API surface
     * stays invisible. Mine the bundles and source maps for paths, then feed
     * the plausible ones into the same endpoint pool the crawler writes to.
     *
     * Bounded: a handful of bundles, one map each, and a hard cap on requests -
     * this stage must never become the scan's whole budget. */
    if (options.jsMine !== false) {
      try {
        const mined = await mineJsEndpoints(scan, live, apex, exactHost, options, allowUrl, deadline);
        scan.jsMined = {
          paths: mined.paths,
          scripts: mined.scripts,
          pages: mined.pages,
          bundles: mined.bundles,
          maps: mined.maps,
          requests: mined.requests,
          bytes: mined.bytes,
          budget: mined.budget || null,
        };
        /* Persist the discovery summary so the ledger can compare extracted
           routes with the attempts that followed. The path list is capped: this
           is a coverage index, not an asset store. */
        try {
          store.setScanDiscovery(scan.id, {
            paths: (mined.paths || []).slice(0, 500),
            pages: mined.pages || 0,
            bundles: mined.bundles || 0,
            scripts: mined.scripts || 0,
            maps: mined.maps || 0,
            cached: mined.cached || 0,
            requests: mined.requests || 0,
            bytes: mined.bytes || 0,
            skipped: mined.skipped || null,
            errors: mined.errors || '',
            budget: mined.budget || null,
          });
        } catch (_) { /* discovery telemetry is not worth failing a scan */ }
        if (mined.paths.length) {
          for (const endpoint of mined.paths) {
            endpoints.push(endpoint);
            emitAsset('endpoint', endpoint);
          }
          const line =
            `[nexus] js mining · ${mined.pages} page(s), ${mined.bundles} bundle(s), ${mined.maps} source map(s) ` +
            `· ${mined.paths.length} new endpoint(s) from ${mined.bytes} byte(s) of JavaScript · ${mined.requests} request(s)`;
          broadcast(scan.id, { type: 'log', scanId: scan.id, stage: 'jsmine', raw: false, data: line, ts: new Date().toISOString() });
          try { store.addEvents(scan.id, 'jsmine', [{ stream: 'operator', line }]); } catch (_) {}
        } else {
          /* Say it ran even when it found nothing. Silence here is
             indistinguishable from the stage never running, and an operator
             cannot tell a blocked fetch from a clean page - which is exactly
             what happened on the first live run against a WAF-fronted site. */
          const line = mined.skipped
            ? `[nexus] js mining · skipped · ${mined.skipped}`
            : mined.scripts
              ? `[nexus] js mining · ${mined.scripts} script(s) read, no endpoint the crawler had missed`
              : `[nexus] js mining · no script fetched (${mined.errors || 'the pages did not answer a plain fetch'}) - the crawl list is unchanged`;
          broadcast(scan.id, { type: 'log', scanId: scan.id, stage: 'jsmine', raw: false, data: line, ts: new Date().toISOString() });
          try { store.addEvents(scan.id, 'jsmine', [{ stream: 'operator', line }]); } catch (_) {}
        }
      } catch (err) {
        /* Mining is additive: a failure must not remove the crawler's results. */
        broadcast(scan.id, {
          type: 'warn',
          scanId: scan.id,
          stage: 'jsmine',
          data: `js mining skipped · ${String(err.message || err).slice(0, 160)}`,
        });
      }
    }

    /* Headless network harvest: when the *injectable* surface is thin, open the
           live pages in a real browser and mine the XHR/fetch bodies, forms and
           GraphQL variables the HTML never links.

           The trigger counts PARAMETERISED endpoints, not raw ones. A crawl can
           return 3,329 URLs of which 4 take a parameter (measured), and an
           `endpoints.length < 5` test would call that plenty and skip the only
           stage that could find the rest. Bounded, scope-gated, and skipped under
           a proxy (the browser would need its own egress path). Additive: a failure
           never removes crawler results. */
        const parameterised = endpoints.filter((url) => {
          try { return [...new URL(url).searchParams.keys()].length > 0; } catch (_) { return false; }
        }).length;
        const harvestWanted = options.netHarvest === true
          || (options.netHarvestAuto !== false && (endpoints.length < 5 || parameterised < 5));
    let harvested = null;
    if (harvestWanted && live.length) {
      try {
        const headerMap = {};
        for (const line of options.headers || []) {
          const idx = String(line).indexOf(':');
          if (idx > 0) headerMap[String(line).slice(0, idx).trim()] = String(line).slice(idx + 1).trim();
        }
        harvested = await netHarvest.harvest({
          urls: live.slice(0, 3).map((row) => row.url),
          launch: () => browserLauncher.launch(options.proxy ? { proxy: options.proxy } : {}),
          allowUrl,
          maxPages: 3,
          maxRequests: 200,
          timeoutMs: 12_000,
          waitMs: 3500,
          headers: headerMap,
          userAgent: DEFAULT_USER_AGENT,
        });
        const fresh = (harvested.endpoints || []).filter((url) => !endpoints.includes(url));
                endpoints.push(...fresh);

                /* The mined injection points are the reason this stage exists. A URL
                   with no query parameter still has a JSON body, a form field or a
                   GraphQL variable, and those are where the payloads go. Persist them
                   so the probe stage can target the exact parameter instead of
                   guessing one from the path. */
                const mined = harvested.surface || { points: [], urls: [], extraUrls: [], counts: {} };
                for (const url of [...(mined.urls || []), ...(mined.extraUrls || [])]) {
                  if (!endpoints.includes(url) && allowUrl(url)) endpoints.push(url);
                }
                if (mined.points && mined.points.length) {
                  try {
                    fs.writeFileSync(
                      path.join(LOG_DIR, `${scan.id}.surface.json`),
                      JSON.stringify({ scanId: scan.id, counts: mined.counts, points: mined.points }, null, 1),
                      'utf8',
                    );
                  } catch (_) { /* the artifact is a convenience, not a dependency */ }
                  scan.surface = mined;
                }
                const c = mined.counts || {};
                const surfaceLine = `[nexus] injectable surface · ${mined.points?.length || 0} point(s) on ${mined.urls?.length || 0} URL(s)`
                  + ` · query ${c.query || 0} · json ${c.bodyJson || 0} · form ${c.bodyForm || 0} · graphql ${c.graphql || 0} · path-id ${c.pathIds || 0}`;
                broadcast(scan.id, { type: 'log', scanId: scan.id, stage: 'katana', raw: false, data: surfaceLine, ts: new Date().toISOString() });
                try { store.addEvents(scan.id, 'katana', [{ stream: 'operator', line: surfaceLine }]); } catch (_) { /* history */ }

                const line = harvested.skipped
          ? `[nexus] net harvest skipped · ${String(harvested.skipped).slice(0, 160)}`
          : `[nexus] net harvest · ${harvested.requests || 0} request(s) · ${fresh.length} new endpoint(s) from ${harvested.pages || 0} page(s)`;
        broadcast(scan.id, { type: 'log', scanId: scan.id, stage: 'katana', raw: false, data: line, ts: new Date().toISOString() });
        try { store.addEvents(scan.id, 'katana', [{ stream: 'operator', line }]); } catch (_) { /* history */ }
      } catch (err) {
        broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'katana', data: `net harvest failed · ${String(err.message || err).slice(0, 160)}` });
      }
    }

    /* ---- target traits: what this host has already shown us ----------------
     * Read BEFORE selection, because a trait is only useful if it changes what
     * runs. Expired rows are withheld by traitsFor(), so a two-week-old WAF
     * observation cannot silently order this probe. The hint list has no
     * allow/deny output at all: a trait can reorder work, never authorise a
     * request - the scope guard is not reachable from here. */
    try {
      const hostKey = (() => {
        try { return new URL(live[0]?.url || `https://${apex}`).hostname.toLowerCase(); } catch (_) { return String(apex || '').toLowerCase(); }
      })();
      /* Prune on the scan path, never on read: a read that mutates is how a
         reporting query deletes the history it is reporting on. */
      store.pruneTraits();
      const traitRows = store.traitsFor(hostKey);
      const applied = traits.apply(traitRows);
      scan.traits = { host: hostKey, rows: traitRows, hints: applied.hints, notes: applied.notes };
      const traitLine = `[nexus] ${traits.describe(traitRows, applied)}`;
      broadcast(scan.id, { type: 'log', scanId: scan.id, stage: 'katana', raw: false, data: traitLine, ts: new Date().toISOString() });
      try { store.addEvents(scan.id, 'katana', [{ stream: 'operator', line: traitLine }]); } catch (_) { /* history */ }
      /* A remembered parameter name seeds a host whose links carry none - the
         payoff case for the whole trait store. A SEED, never a payload. */
      scan.traitSeedParams = applied.hints.filter((h) => h.kind === 'seed').flatMap((h) => h.names).slice(0, 20);
    } catch (err) {
      broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'katana', data: `traits unavailable · ${String(err.message || err).slice(0, 140)}` });
    }

    /* ---- deviation ranking -----------------------------------------------
     * Reward the unusual sibling, not the hot name. A URL whose path contains
     * no interesting word competes here when it is the only member of its
     * sibling group that takes a parameter, serves a different content type or
     * answers without the auth its siblings require. It is added to the name
     * score, never substituted for it, and nothing leaves the pool: deviation
     * reorders work, and the plan forbids it promoting anything to a finding. */
    let deviationScores = null;
    try {
      const observed = deviation.observe(live, scan.surface);
      const scored = deviation.score(endpoints, {
        templateOf: endpointTemplate,
        observations: observed.observations,
        extraParams: observed.extraParams,
      });
      deviationScores = new Map(scored.rows.map((row) => [row.url, row]));
      scan.deviation = {
        groups: scored.groups.length,
        moved: scored.rows.filter((row) => row.deviation > 0).length,
        top: scored.rows.filter((row) => row.rawDeviation > 0).slice(0, 5)
          .map((row) => ({ url: row.url, deviation: row.deviation, features: row.features })),
        basis: scored.basis,
      };
      if (scan.deviation.top.length) {
        const top = scan.deviation.top[0];
        const devLine = `[nexus] deviation · ${scan.deviation.moved} endpoint(s) rewarded for standing out among siblings · top: ${top.url} (${top.features[0] || 'sibling deviation'})`;
        broadcast(scan.id, { type: 'log', scanId: scan.id, stage: 'katana', raw: false, data: devLine, ts: new Date().toISOString() });
        try { store.addEvents(scan.id, 'katana', [{ stream: 'operator', line: devLine }]); } catch (_) { /* history */ }
      }
    } catch (err) {
      /* A ranking failure must never cost coverage: selection falls back to the
         name-score order it used before this module existed. */
      broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'katana', data: `deviation ranking skipped · ${String(err.message || err).slice(0, 140)}` });
    }

    /* ---- observed asset edges (Phase 3) -----------------------------------
     * The asset table held nodes nobody could relate, so sibling-deviation
     * ranking had no parent to group by and the SPA's real surface - the API a
     * page calls - was never recorded. This writes the edges from what the
     * harvest and the JS mining already measured.
     *
     * Scope precedes persistence: `allowUrl` is the SAME gate the crawler used,
     * so an off-domain XHR a page made cannot become a node. A graph write
     * failure is additive - it must never cost the scan its endpoint list. */
    try {
      const linked = assetGraph.link({
        store,
        targetId: target.id,
        scanId: scan.id,
        allowUrl,
        harvest: harvested
          ? {
            captured: harvested.captured || [],
            surface: harvested.surface || null,
            pageUrls: live.slice(0, 3).map((row) => row.url),
          }
          : null,
        jsMined: scan.jsMined && scan.jsMined.paths
          ? [{ script: `${apex} (mined JavaScript)`, paths: scan.jsMined.paths, map: false }]
          : [],
        ensure: (kind, value) => emitAsset(kind, value),
      });
      scan.graph = { written: linked.written, skipped: linked.skipped, byRelation: linked.byRelation };
      if (linked.written) {
        const rels = Object.entries(linked.byRelation).map(([k, n]) => `${k} ${n}`).join(' · ');
        const graphLine = `[nexus] asset graph · ${linked.written} edge(s) · ${rels}${linked.skipped ? ` · ${linked.skipped} dropped by scope` : ''}`;
        broadcast(scan.id, { type: 'log', scanId: scan.id, stage: 'katana', raw: false, data: graphLine, ts: new Date().toISOString() });
        try { store.addEvents(scan.id, 'katana', [{ stream: 'operator', line: graphLine }]); } catch (_) { /* history */ }
      }
      if (linked.errors.length) {
        broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'katana', data: `asset graph · ${linked.errors[0]}` });
      }
    } catch (err) {
      broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'katana', data: `asset graph skipped · ${String(err.message || err).slice(0, 140)}` });
    }

    let combined = rankNucleiEndpoints(live.map((l) => l.url), endpoints, options.maxEndpoints, deviationScores);

    /* ---- hidden parameter discovery ----
     * The ranking keeps a URL only if it is worth a template, and it prefers
     * ones that already carry a parameter. On a crawled SPA almost none do -
     * measured: 3,571 crawled URLs, 5 with a query, 3 ranked - so every
     * injection template would probe the root URL and report a clean class.
     *
     * This pass asks the application which names it actually reads, and the
     * endpoints that answer become new pool entries so the library and family
     * stages see a parameter to inject into.
     *
     * It runs HERE, not in the active-probe stage: that stage only executes when
     * the operator ticks `activeProbe` (off by default), which is why a default
     * scan never mined anything. `paramMine` can still force the deeper pass.
     *
     * Skipped under a proxy: this client speaks from the host egress and turning
     * it on by default would leak the operator's address. */
    const alreadyParameterised = combined.some((url) => {
      try { return [...new URL(url).searchParams.keys()].length > 0; } catch (_) { return false; }
    });
    const mineWanted = options.paramMine === true
      || (options.paramMineAuto !== false && !alreadyParameterised);
    if (mineWanted && !options.proxy && combined.length) {
      try {
        const paramMine = require('./lib/param-mine');
        const explicit = options.paramMine === true;
        const mineTargets = explicit
          ? Math.min(6, Number(options.paramMineTargets) || 4)
          : 2;
        /* Built here, not reused from the harvest block: that one is scoped to
           its own `if`, and the browser egress client is not opened until the
           library stage, which runs after this. */
        const mineHeaders = {};
        for (const line of options.headers || []) {
          const idx = String(line).indexOf(':');
          if (idx > 0) mineHeaders[String(line).slice(0, idx).trim()] = String(line).slice(idx + 1).trim();
        }
        const discovered = await paramMine.surface({
          urls: combined.filter((url) => {
            try { return [...new URL(url).searchParams.keys()].length === 0; } catch (_) { return true; }
          }).slice(0, mineTargets),
          max: explicit ? Math.min(30, Number(options.paramMineMax) || 20) : 10,
          targets: mineTargets,
          http: async (url) => {
            try {
              const res = await fetch(url, {
                redirect: 'manual',
                signal: AbortSignal.timeout(8000),
                headers: { ...mineHeaders, 'User-Agent': mineHeaders['User-Agent'] || 'nexus-bounty-param-mine/1.0' },
              });
              return { ok: true, status: res.status, location: res.headers.get('location') || '', body: (await res.text()).slice(0, 200000) };
            } catch (err) {
              return { error: String(err.message || err) };
            }
          },
          log: () => {},
        });
        for (const row of discovered.found) {
          const line = `[nexus] parameter discovery · ${row.endpoint} · keyed on ${row.names.join(', ')}`;
          broadcast(scan.id, { type: 'log', scanId: scan.id, stage: 'katana', raw: false, data: line, ts: new Date().toISOString() });
          try { store.addEvents(scan.id, 'katana', [{ stream: 'operator', line }]); } catch (_) { /* history */ }
        }
        if (discovered.additive.length) {
          /* Re-rank with the discovered URLs in the pool: a new parameterised
             endpoint should win a slot on merit, not be appended past the cap. */
          combined = rankNucleiEndpoints(
            live.map((l) => l.url),
            [...endpoints, ...discovered.additive],
            options.maxEndpoints,
            deviationScores,
          );
          const names = discovered.found.reduce((n, row) => n + row.names.length, 0);
          const summary = `[nexus] parameter discovery · ${discovered.found.length} endpoint(s) keyed on a hidden parameter · ${names} name(s) · ${discovered.additive.length} URL(s) added to the pool`;
          broadcast(scan.id, { type: 'log', scanId: scan.id, stage: 'katana', raw: false, data: summary, ts: new Date().toISOString() });
          try { store.addEvents(scan.id, 'katana', [{ stream: 'operator', line: summary }]); } catch (_) { /* history */ }
          scan.paramDiscovery = { found: discovered.found, additive: discovered.additive.length };
        } else {
          const line = `[nexus] parameter discovery · ran on ${mineTargets} endpoint(s), none keyed on a candidate name`;
          try { store.addEvents(scan.id, 'katana', [{ stream: 'operator', line }]); } catch (_) { /* history */ }
        }
        for (const url of discovered.additive) {
          if (!endpoints.includes(url)) { endpoints.push(url); emitAsset('endpoint', url); }
        }
      } catch (err) {
        /* Additive: a failed discovery must never remove the crawler's results. */
        broadcast(scan.id, {
          type: 'warn',
          scanId: scan.id,
          stage: 'katana',
          data: `[nexus] parameter discovery skipped · ${String(err.message || err).slice(0, 160)}`,
          ts: new Date().toISOString(),
        });
      }
    }

    fs.writeFileSync(endpointFile, combined.join('\n') + (combined.length ? '\n' : ''), 'utf8');
    nucleiInput = endpointFile;
    sanitizeFile(out);

    /* Say what was selected, not just how many. The old log printed only the
       target count, so "40 endpoints" read the same whether nuclei got 40
       parameter-bearing paths or 40 homepages. These counters make the
       difference visible in the console and in the scan history. */
    const picked = endpointSelectionStats(combined, endpoints);
    /* broadcast() only reaches sockets that are open right now. Persisting the
       line is what makes it survive a reload, reach the scan summary and show up
       in `GET /api/scans/:id` - the console panel re-reads history, not just the
       live stream. */
    const selectionLine =
      `[nexus] endpoint selection · ${picked.total} selected from ${endpoints.length} crawled URL(s) ` +
      `· ${picked.path} path(s) · ${picked.query} with query · ${picked.root} root(s) ` +
      `· ${picked.assets} asset(s) · ${picked.hosts} host(s) · ${picked.templates} template(s)`;
    broadcast(scan.id, {
      type: 'log',
      scanId: scan.id,
      stage: 'katana',
      raw: false,
      data: selectionLine,
      ts: new Date().toISOString(),
    });
    try {
      store.addEvents(scan.id, 'katana', [{ stream: 'operator', line: selectionLine }]);
    } catch (_) {
      /* history is best-effort */
    }
    if (picked.path === 0 && picked.total > 0) {
      const warnLine =
        `the crawl found no paths on ${picked.hosts} host(s) - nuclei will only probe homepages, ` +
        'so injection templates have no input to reach';
      broadcast(scan.id, {
        type: 'warn',
        scanId: scan.id,
        stage: 'katana',
        data: warnLine,
      });
      try {
        store.addEvents(scan.id, 'katana', [{ stream: 'stderr', line: `[nexus] ${warnLine}` }]);
      } catch (_) {
        /* history is best-effort */
      }
    } else if (picked.query === 0 && picked.total > 0) {
      const warnLine =
        'no selected endpoint has a parameter - injection families have no input; ' +
        'add a seed URL with a query string or crawl deeper';
      broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'katana', data: warnLine });
      try {
        store.addEvents(scan.id, 'katana', [{ stream: 'stderr', line: `[nexus] ${warnLine}` }]);
      } catch (_) {
        /* history is best-effort */
      }
    }
  } else {
    const why = skip.has('katana') ? 'katana skipped by scan options' : katana.reason;
    broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'katana', data: why });
    stageState(scan.id, 'katana', skip.has('katana') ? 'skipped' : 'failed', { reason: why });
  }
  progress('katana');

  /* Operator seeds carry paths (`/vulnerabilities/sqli/?id=1`) that host probing
     never produces. Merge them into the endpoint file so nuclei actually tests
     the page the operator named, instead of only the site root. */
  try {
    const seedTargets = (options.seedUrls || [])
      .map((value) => {
        try {
          return new URL(value).href;
        } catch (_) {
          return null;
        }
      })
      .filter((value) => value && validateDiscoveredHost(endpointHost(value), apex).ok);
    /* Seeds used to be written straight into endpoints.txt. That file is stages
       later *overwritten* by rankNucleiEndpoints(), so a seed survived only if
       katana happened to be skipped - and when it did survive it bypassed
       selection entirely. Seeds belong on the live list, which selection reads:
       from there a seed competes on score like every other URL and cannot be
       silently dropped. */
    if (seedTargets.length) {
      const known = new Set(live.map((l) => l.url.replace(/\/+$/, '')));
      /* httpx already answered the scheme question for every host it probed.
         A bare domain is expanded into BOTH an https:// and an http:// seed,
         and on a host that only speaks http the https seed is a dead URL:
         on scanme.nmap.org that single guess sent 77% of nuclei's requests
         into connection failures. Where the host is known live, the probed
         scheme wins and a contradicting guess is dropped rather than merged. */
      const liveScheme = new Map();
      for (const entry of live) {
        try {
          const parsed = new URL(entry.url);
          liveScheme.set(parsed.host, parsed.protocol);
        } catch (_) {
          /* unparsable live entry - ignore */
        }
      }
      let dropped = 0;
      for (const seed of seedTargets) {
        if (known.has(seed.replace(/\/+$/, ''))) continue;
        let parsed = null;
        try {
          parsed = new URL(seed);
        } catch (_) {
          continue;
        }
        const probed = liveScheme.get(parsed.host);
        if (probed && probed !== parsed.protocol) {
          dropped += 1;
          continue;
        }
        known.add(seed.replace(/\/+$/, ''));
        live.push({ url: seed });
        emitAsset('url', seed);
      }
      if (dropped) {
        const note = `${dropped} seed URL(s) dropped: the host answered on the other scheme`;
        broadcast(scan.id, { type: 'log', scanId: scan.id, stage: 'nexus', raw: false, data: `[nexus] ${note}`, ts: new Date().toISOString() });
        try { store.addEvents(scan.id, 'nexus', [{ stream: 'operator', line: `[nexus] ${note}` }]); } catch (_) { /* best effort */ }
      }
      broadcast(scan.id, {
        type: 'log', scanId: scan.id, stage: 'nexus', raw: false,
        data: `[nexus] ${seedTargets.length} seed URL(s) kept in the nuclei target list`,
        ts: new Date().toISOString(),
      });
    }
  } catch (_) {
    /* a seed merge failure must not stop the scan */
  }

  /* ---------------- 5. script: family probes ---------------- */
  if (options.scriptStage) {
    const scriptStartedAt = Date.now();
    const scriptTargets = (fs.existsSync(endpointFile) ? readLines(endpointFile) : live.map((entry) => entry.url))
      .map((value) => String(value || '').trim())
      .filter(Boolean)
      .slice(0, Math.max(10, options.maxEndpoints));
    const scriptBudget = Math.min(20000, Math.max(20, Number(options.scriptBudget) || 600));
    stageState(scan.id, 'script', 'running', { startedAt: scriptStartedAt, unit: 'families' });
    broadcast(scan.id, {
      type: 'log',
      scanId: scan.id,
      stage: 'script',
      raw: false,
      data: `[script] start · ${scriptTargets.length} endpoint(s) · ${FAMILY_SCRIPTS.list().length} families · ${scriptBudget} request budget`,
      ts: new Date().toISOString(),
    });
    try {
      const scriptResult = await runProbeStage({
        scan,
        target,
        options,
        targets: scriptTargets,
        families: INJECT_FAMILIES,
        label: 'script',
        stageName: 'script',
        logDir: LOG_DIR,
        store,
        broadcast,
        runProbe,
        familiesForTags,
        allFamilies: INJECT_FAMILIES,
        meta: INJECT_META,
        budget: scriptBudget,
        surface: scan.surface || null,
      });
      scan.scriptStageRan = Boolean(scriptResult.ok);
      stageState(scan.id, 'script', scriptResult.ok ? 'done' : 'skipped', {
        count: scriptResult.findings || 0,
        durationMs: Date.now() - scriptStartedAt,
        reason: scriptResult.reason || null,
      });
    } catch (err) {
      /* A broken script stage must not fail the scan: nuclei still has value
         and the findings already persisted stay persisted. */
      scan.scriptStageRan = false;
      stageState(scan.id, 'script', 'failed', {
        reason: clean(err.message),
        durationMs: Date.now() - scriptStartedAt,
      });
      broadcast(scan.id, {
        type: 'warn',
        scanId: scan.id,
        stage: 'script',
        data: `[script] stage failed: ${clean(err.message)}`,
        ts: new Date().toISOString(),
      });
      store.audit('scan.script_stage_error', { scanId: scan.id, error: clean(err.message) });
    }
  } else {
    broadcast(scan.id, {
      type: 'log',
      scanId: scan.id,
      stage: 'script',
      raw: false,
      data: '[script] held · enable "Run family scripts" to probe parameters before nuclei',
      ts: new Date().toISOString(),
    });
    stageState(scan.id, 'script', 'skipped', { reason: 'scriptStage off' });
  }

  /* ---------------- 5b. library: safe Script Library subset ---------------- */
  if (options.libraryStage) {
    const libraryStartedAt = Date.now();
    stageState(scan.id, 'library', 'running', { startedAt: libraryStartedAt, unit: 'templates' });
    try {
      const libraryEndpoints = fs.existsSync(endpointFile)
        ? readLines(endpointFile)
        : live.map((entry) => entry.url);
      /* Browser egress for the library stage. Opened only when the operator
               asked for it, closed in a finally so a failed template cannot leak a
               browser. The client is same-origin and budgeted; templates that need
               raw framing (smuggling) keep using the socket transport. */
            let egressSession = null;
            let egressHttp = null;
            if (options.browserEgress === true && libraryEndpoints.length) {
              try {
                const origin = new URL(libraryEndpoints[0]).origin;
                egressSession = await browserEgress.open({
                  launch: () => browserLauncher.launch({ proxy: options.proxy }),
                  origin,
                  maxRequests: Math.max(20, Math.min(200, Number(options.libraryBudget) || 60)),
                  waitMs: 2500,
                });
                if (egressSession.ok) {
                  egressHttp = egressSession.http;
                  broadcast(scan.id, { type: 'log', scanId: scan.id, stage: 'library', raw: false, data: `[nexus] browser egress ready · probes run from a real browser on ${origin}`, ts: new Date().toISOString() });
                } else {
                  broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'library', data: `browser egress unavailable · ${egressSession.error} — falling back to direct transport` });
                  egressSession = null;
                }
              } catch (err) {
                broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'library', data: `browser egress failed · ${String(err.message || err).slice(0, 140)}` });
                egressSession = null;
              }
            }

            let libraryResult;
            try {
              libraryResult = await runLibraryStage({
                scan,
                target,
                /* The mined injectable surface must reach the stage that uses it.
             Writing surface.json and never passing it on is how 29 body points
             were mined and 0 probed. */
          options: {
            ...options,
            surface: scan.surface || null,
            ...(egressHttp ? { egressHttp, egress: 'browser' } : {}),
          },
                logDir: LOG_DIR,
                store,
                broadcast,
                endpoints: libraryEndpoints,
                budget: options.libraryBudget,
              });
            } finally {
              if (egressSession && egressSession.close) {
                try { await egressSession.close(); } catch (_) { /* already gone */ }
              }
            }
      stageState(scan.id, 'library', libraryResult.ok ? 'done' : 'skipped', {
        count: libraryResult.findings || 0,
        durationMs: Date.now() - libraryStartedAt,
        reason: libraryResult.reason || null,
      });
    } catch (err) {
      /* The library is additive: a broken template must not lose nuclei. */
      stageState(scan.id, 'library', 'failed', {
        reason: clean(err.message),
        durationMs: Date.now() - libraryStartedAt,
      });
      broadcast(scan.id, {
        type: 'warn',
        scanId: scan.id,
        stage: 'library',
        data: `[library] stage failed: ${clean(err.message)}`,
        ts: new Date().toISOString(),
      });
      store.audit('scan.library_stage_error', { scanId: scan.id, error: clean(err.message) });
    }
  } else {
    broadcast(scan.id, {
      type: 'log',
      scanId: scan.id,
      stage: 'library',
      raw: false,
      data: '[library] held · enable "Run Script Library checks" to add the safe template subset',
      ts: new Date().toISOString(),
    });
    stageState(scan.id, 'library', 'skipped', { reason: 'libraryStage off' });
  }

  /* ---------------- 6. nuclei: template scanning ---------------- */
  const nuclei = resolveTool('nuclei');
  if (skip.has('nuclei')) {
    broadcast(scan.id, {
      type: 'log',
      scanId: scan.id,
      stage: 'nuclei',
      raw: false,
      data: '[nexus] nuclei skipped by scan options - recon only',
      ts: new Date().toISOString(),
    });
    stageState(scan.id, 'nuclei', 'skipped', { reason: 'skipStages' });
    return 'completed';
  }
  if (!nuclei.ok) {
    broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'nuclei', data: nuclei.reason });
    stageState(scan.id, 'nuclei', 'failed', { reason: nuclei.reason });
    reportDiagnosis(scan, 'nuclei', { code: -1, error: nuclei.reason, stderrTail: [], artifactLines: 0 });
    return 'completed';
  }

  const nucleiOut = path.join(LOG_DIR, `${scan.id}.nuclei.jsonl`);
  let nucleiTargets = readLines(nucleiInput);
  const templateCount = await templateCountPromise;
  /* remainingMs must be measured AFTER the template-count await. It used to be
     captured before it, so a slow count (a cold template cache, a loaded disk)
     handed the budget fitter a stale, too-large number and it over-trimmed the
     endpoint list - on a real scan 40 endpoints became 1 and nuclei spent its
     whole window on a single homepage. */
  const remainingMs = Math.max(0, deadline - Date.now());
  if (!templateCount) {
    broadcast(scan.id, {
      type: 'warn',
      scanId: scan.id,
      stage: 'nuclei',
      data: 'could not count matching templates; scanning the full endpoint list without a budget check',
    });
  }

  /* A 20-minute budget with 3,393 templates and a WAF means ~110 rps at best.
     Trim the endpoint list to what actually fits instead of dying at 70%. */
  if (templateCount && nucleiTargets.length) {
    const plan = fitEndpointsToBudget(templateCount, nucleiTargets.length, options.rateLimit, remainingMs);
    const fmt = (n) => Number(n).toLocaleString('en-US');
    if (plan.fit < nucleiTargets.length) {
      nucleiTargets = nucleiTargets.slice(0, plan.fit);
      fs.writeFileSync(nucleiInput, nucleiTargets.join('\n') + '\n', 'utf8');
    }
    const plannedRequests = plan.perEndpoint * nucleiTargets.length;
    broadcast(scan.id, {
      type: 'log',
      scanId: scan.id,
      stage: 'nuclei',
      raw: false,
      data:
        `[nexus] nuclei plan · ${fmt(templateCount)} template(s) × ${nucleiTargets.length} endpoint(s) ` +
        `≈ ${fmt(plannedRequests)} request(s) ≈ ${Math.round(plannedRequests / plan.rps / 60)}m ` +
        `at ~${plan.rps}/s · ${Math.round(remainingMs / 60000)}m budget remaining`,
      ts: new Date().toISOString(),
    });
  }

  broadcast(scan.id, {
    type: 'log',
    scanId: scan.id,
    stage: 'nuclei',
    raw: false,
    data: `[nexus] nuclei scanning ${nucleiTargets.length} endpoint(s) · progress every 5s · budget ${options.timeoutMinutes}m`,
    ts: new Date().toISOString(),
  });
  /* Re-validate the egress right before the template pass. The start-of-scan
     check can pass and the exit still die during the earlier stages (public
     proxies are short-lived); without this, nuclei spends its whole budget
     dialing a dead proxy and the failure reads like a target firewall. Fail
     fast with a proxy-attributed cause. No silent direct fallback: the proxy
     was chosen to hide the operator's address. */
  if (options.proxy) {
    const lateEgress = await checkEgress(options.proxy);
    if (!lateEgress.ok) {
      const message = `proxy egress died mid-scan: ${proxyLabel(options.proxy)} (${lateEgress.error}). It passed the start-of-scan check but is now unreachable. Refresh the proxy pool, or re-run without a proxy if egress protection is not required.`;
      broadcast(scan.id, { type: 'warn', scanId: scan.id, stage: 'nuclei', data: `[nexus] ${message}` });
      try { store.addEvents(scan.id, 'nuclei', [{ stream: 'stderr', line: `[nexus] ${message}` }]); } catch (_) {}
      throw new Error(message);
    }
  }
  const nucleiResult = await runStage(
    scan,
    'nuclei',
    nuclei.cmd,
    [
      ...nuclei.baseArgs,
      '-l', nucleiInput,
      '-jsonl',
      '-silent',
      /* -silent is why a 15-minute nuclei run looks like a hang. -stats-json
         emits percent/requests/rps every -si seconds on stderr, which the
         stage reader turns into Activity progress frames. */
      '-stats', '-stats-json', '-si', '5',
      '-c', String(NUCLEI_CONCURRENCY),
      '-severity', options.severity,
      '-timeout', '10',
      '-retries', '1',
      '-rate-limit', String(options.rateLimit),
      ...proxyArgsFor('nuclei'),
      ...(options.excludeTags ? ['-etags', options.excludeTags] : []),
      ...(options.includeTags ? ['-tags', options.includeTags] : []),
      ...(NUCLEI_INTERACTSH ? [] : ['-ni']),
      ...options.headers.flatMap((header) => ['-H', header]),
      '-o', nucleiOut,
    ],
    { ...stageArgs('nuclei'), progressFile: nucleiOut, unit: 'finding(s)' }
  );
  const nucleiCutShort = scan.killed || scan.timedOut;
  reportDiagnosis(scan, 'nuclei', nucleiResult, stageCtx('nuclei', nucleiResult, {
    wasKilled: scan.killed,
    timedOut: scan.timedOut,
    timeoutMinutes: options.timeoutMinutes,
    templates: templateCount,
    endpoints: nucleiTargets.length,
    tags: options.includeTags,
    severity: options.severity,
    challenge: scan.challenge,
  }));

  /* Even a stopped scan keeps what it already found: parse the artifact before
     returning, otherwise a long run looks like "zero findings" when it was
     simply cut off. */
  let inserted = 0;
  let skipped = 0;
  let unreadable = 0;
  let duplicates = 0;
  let wafFiltered = 0;
  const skipReasons = {};
  /* nuclei reports the same match once per endpoint variant (root, index.php,
     host:port). Dedupe on template + endpoint so the report count is honest. */
  const seenMatches = new Set();
  /* WAF gate: probe each matched endpoint once (cached) and filter matches that
     landed on a block/challenge page rather than the application. */
  const nucleiWafGate = nucleiWaf.createWafGate({
    http: async (url) => {
      const r = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(8000), headers: { 'User-Agent': DEFAULT_USER_AGENT } });
      const body = await r.text().catch(() => '');
      const headers = {};
      r.headers.forEach((v, k) => { headers[k] = v; });
      return { ok: true, status: r.status, body: body.slice(0, 200000), headers };
    },
  });
  for (const line of readLines(nucleiOut)) {
    try {
      const rec = JSON.parse(line);
      const templateId = rec['template-id'] || rec.templateID || rec.template || 'unknown-template';
      const info = rec.info || {};
      /* `let`: the triage gate may cap it (a hardening-only nuclei template is
         real but not payable at the reported severity). */
      let severity = SEVERITY_MAP[String(info.severity || 'low').toLowerCase()] || 'Low';
      const endpoint = String(rec['matched-at'] || rec.host || rec.url || '').slice(0, 2048);
      if (!endpoint) continue;

      const hostname = endpointHost(endpoint);
      if (!validateDiscoveredHost(hostname, apex).ok) {
        const reason = validateDiscoveredHost(hostname, apex).reason || 'scope';
        skipped += 1;
        skipReasons[reason] = (skipReasons[reason] || 0) + 1;
        continue;
      }

      const matchKey = `${templateId}|${endpoint}`;
      if (seenMatches.has(matchKey)) {
        duplicates += 1;
        continue;
      }
      seenMatches.add(matchKey);

      /* A match on a WAF block/challenge page is the firewall talking, not the
         app. Filter it before it becomes a finding (the commonest WAF FP). */
      if (options.nucleiWafFilter !== false) {
        const wafVerdict = await nucleiWafGate.check(endpoint);
        if (wafVerdict.blocked) {
          wafFiltered += 1;
          try {
            store.addExperiment({
              scanId: scan.id,
              targetId: target.id,
              findingId: null,
              stage: 'nuclei',
              detector: `nuclei:${templateId}`,
              detectorVersion: String(rec['template-version'] || info['template-version'] || 'unknown').slice(0, 60),
              endpoint,
              method: 'GET',
              egress: options.browserEgress ? 'browser' : (options.proxy ? 'proxy' : 'direct'),
              responseClass: 'filter',
              outcome: 'filtered',
              reason: `WAF block page: ${wafVerdict.reason}`.slice(0, 200),
              baselineRef: `baseline:${String(endpoint).slice(0, 200)}`,
              controlRef: null,
              budget: { requests: 1 },
            });
          } catch (_) { /* best effort */ }
          say(`nuclei WAF-filtered ${templateId} · ${wafVerdict.reason}`, true);
          continue;
        }
      }

      const proof = clean(
        JSON.stringify({
          template: templateId,
          endpoint,
          matcher: rec['matcher-name'] || null,
          extracted: rec.extracted_results || [],
          severity: info.severity || null,
          description: info.description || null,
          remediation: info.remediation || null,
          reference: info.reference || null,
          tags: info.tags || null,
          classification: info.classification || null,
          curl: rec['curl-command'] || null,
          timestamp: rec.timestamp || null,
        })
      );

      /* A template that matched nothing extracted is a signature hit, not a
         proof. On a real scan a CVE template matched /mcp_message that was
         answering 403, with extracted:[] - it would have been filed Critical
         with no evidence in it. Such a row is stored but labelled unproven so
         it cannot be cited as a finding until someone reproduces it. A CVE
         match with no extracted result and no response data proves the banner,
         not the vulnerability. */
      const extracted = Array.isArray(rec.extracted_results) ? rec.extracted_results : [];
      const hasResponseData = Boolean(rec.response) || Boolean(rec['response-time']);
      let matchTriage = (!extracted.length && !hasResponseData)
        ? 'closed:signature-only'
        : null;

      /* The 24 known false-positive classes lived in lib/writeups.js and were
         consulted by the library and probe stages but never here, so a nuclei
         template that hits a hardening-only class was stored as a real finding.
         Route it through the same triage the other stages use, so one rule
         governs every source.

         Only classes the triage module already knows are applied - an unknown
         template id keeps `null` rather than guessing, because a wrong
         close-list entry buries a real finding. */
      if (!matchTriage) {
        try {
          const decision = triage.triage({
            severity,
            confidence: 'likely',
            family: '',
            title: String(info.name || templateId),
            endpoint,
            evidence: { matched: extracted.join(' '), extracted },
          }, { templateId });
          if (decision && decision.verdict === 'close' && decision.triage) {
            matchTriage = decision.triage;
            if (decision.severity) severity = decision.severity;
          }
        } catch (_) { /* an ungraded template is stored unproven, not crashed */ }
      }

      const storedNuclei = store.addFinding({
        targetId: target.id,
        scanId: scan.id,
        severity: matchTriage ? 'Low' : severity,
        title: String(info.name || templateId).slice(0, 300),
        endpoint,
        verified: false,
        rawProof: proof,
        templateId,
        tags: Array.isArray(info.tags) ? info.tags.join(',') : String(info.tags || ''),
        /* The matcher is part of the fingerprint: one template with several
           matchers reports several distinct issues, and collapsing them would
           hide findings. */
        matcher: rec['matcher-name'] || '',
        confidence: matchTriage ? 'heuristic' : 'likely',
        triage: matchTriage,
      });
      inserted += 1;
            /* Paired benign control. A nuclei match is a string that appeared in a
               response; a fabricated sibling on the same host shows whether that
               string is page furniture or a catch-all. Only claims a sibling can
               falsify get one — a behavioural/injection claim keeps controlRef null
               rather than being handed an invented reference. */
            let nucleiControl = null;
            if (options.nucleiControl !== false) {
              try {
                nucleiControl = await nucleiControlMod.runControl(rec, {
                  http: async (url) => {
                    const r = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(8000) });
                    const body = await r.text().catch(() => '');
                    return { ok: true, status: r.status, body: body.slice(0, 200_000) };
                  },
                });
                if (nucleiControl.outcome === 'refuted') {
                  say(`nuclei control refuted ${templateId} · ${nucleiControl.detail}`, true);
                }
              } catch (_) { nucleiControl = null; }
            }
            try {
              store.addExperiment(nucleiIngest.experimentFor(rec, {
                scanId: scan.id,
                targetId: target.id,
                findingId: storedNuclei && storedNuclei.id ? storedNuclei.id : null,
                templateId,
                triage: matchTriage,
                control: nucleiControl,
                /* The label context is the exit the attempt used. Without this a
                   nuclei finding from a proxied scan is labelled "direct" and the
                   P5 context bucket is wrong. */
                egress: options.browserEgress ? 'browser' : (options.proxy ? 'proxy' : 'direct'),
              }));
            } catch (_) { /* the finding is stored; the record is best effort */ }
      scan.counts.findings = inserted;

            /* Queue the same finding into Burp as a Repeater tab. Fire-and-forget: the
               mirror owns its own timeout, its own queue and its own failures, so a
               slow or absent Burp can never delay the scanner. */
            try {
              scan.burp?.push({
                severity,
                title: String(info.name || templateId),
                endpoint,
                template_id: templateId,
              });
            } catch (_) { /* the hand-off must never break the scan */ }

            broadcast(scan.id, {
              type: 'finding',
              scanId: scan.id,
              data: {
                severity,
                title: String(info.name || templateId),
                endpoint,
                templateId,
                families: familiesForTags(Array.isArray(info.tags) ? info.tags : String(info.tags || '').split(',')),
              },
              ts: new Date().toISOString(),
            });
    } catch (err) {
      /* A swallowed parse error looks exactly like "no findings"; surface it
         on stderr instead of silently dropping the row. */
      unreadable += 1;
      if (unreadable <= 3) {
        console.error(`[nuclei-parse] ${scan.id}: ${clean(err.message || 'parse error').slice(0, 200)}`);
      }
    }
  }

  const nucleiScrub = sanitizeFile(nucleiOut);
  broadcast(scan.id, {
    type: 'log',
    scanId: scan.id,
    stage: 'nuclei',
    data:
      `[nexus] ${inserted} finding(s) persisted (unverified - triage before reporting)` +
      (duplicates ? ` · ${duplicates} duplicate(s) collapsed` : '') +
      (wafFiltered ? ` · ${wafFiltered} WAF block-page match(es) filtered` : '') +
      (skipped ? ` · ${skipped} out of scope` : '') +
      (unreadable ? ` · ${unreadable} unreadable line(s)` : '') +
      (nucleiCutShort ? ' - partial, the scan was stopped early' : ''),
    ts: new Date().toISOString(),
  });
  if (nucleiCutShort) {
    return scan.timedOut ? 'failed' : 'killed';
  }
  if (nucleiScrub.scrubbed) {
    broadcast(scan.id, {
      type: 'log',
      scanId: scan.id,
      stage: 'redaction',
      data: `[nexus] masked ${nucleiScrub.rules.join(', ')} in ${path.basename(nucleiOut)}`,
      ts: new Date().toISOString(),
    });
  }
  progress('nuclei');

  return 'completed';
}

/** Safe-to-log view of the advanced block: counts, never header values. */
function summariseOptions(options) {
  return {
    seeds: options.seedUrls.length,
    ports: options.ports || null,
    headers: options.headers.length,
    severity: options.severity,
    includeTags: options.includeTags || null,
    excludeTags: options.excludeTags || null,
    rateLimit: options.rateLimit,
    katanaDepth: options.katanaDepth,
    katanaMaxPages: options.katanaMaxPages,
    maxEndpoints: options.maxEndpoints,
    skipStages: options.skipStages,
    timeoutMinutes: options.timeoutMinutes,
    activeProbe: options.activeProbe,
        scriptStage: options.scriptStage,
        scriptBudget: options.scriptBudget,
        libraryStage: options.libraryStage,
        libraryScripts: options.libraryScripts,
        libraryIntrusive: options.libraryIntrusive,
        libraryBudget: options.libraryBudget,
        proxy: options.proxy ? proxyLabel(options.proxy) : null,
        paramMineAuto: options.paramMineAuto !== false,
        netHarvest: options.netHarvest === true,
        netHarvestAuto: options.netHarvestAuto !== false,
        includeDemoted: options.includeDemoted === true,
  };
}

/**
 * Payload-injector pass, run after nuclei when the operator opted in.
 *
 * It reuses the endpoint artifact the crawl already produced and the session
 * headers the scan already harvested. Findings are persisted with the scan, so
 * they land in the same lifecycle/diff/report path as a nuclei hit. A probe
 * failure is logged and swallowed: the scan's findings are already saved.
 */
async function runActiveProbeStage(scan, target, options) {
  return runProbeStage({
    scan,
    target,
    options,
    logDir: LOG_DIR,
    store,
    broadcast,
    runProbe,
    familiesForTags,
    allFamilies: INJECT_FAMILIES,
    meta: INJECT_META,
    budget: Math.min(1000, Math.max(20, Number(process.env.NEXUS_PROBE_MAX || 300))),
    /* The mined injectable surface must reach the stage that uses it, exactly as
       it does on the script-stage call above. Without this the post-nuclei pass
       probes only URL-shaped targets and every body-json / body-form / GraphQL /
       path-id point net-harvest mined is silently untested - the same defect the
       comment on probe-stage's `surface || options.surface` fallback describes. */
    surface: scan.surface || null,
  });
}

/**
 * Script template jobs. A run is a deliberate single action, so it gets its
 * own id and history row rather than a fake scan. Events go over the same
 * WebSocket channel under `script:<runId>`; the console subscribes to '*'.
 */
const activeScriptRuns = new Map();

function newScriptRunId() {
  return `srun_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`;
}

async function executeScriptRun({ runId, template, target, params, options, targetRecord }) {
  const emit = (event) => {
    broadcast(`script:${runId}`, {
      type: event.type === 'finding' ? 'script-finding' : 'script-log',
      runId,
      scriptId: template.id,
      data: event.data,
      ts: new Date().toISOString(),
    });
  };

  let result;
  try {
    result = await scriptEngine.runScript(template.id, {
      target,
      params,
      maxRequests: options.maxRequests,
      timeoutMs: options.timeoutMs,
      runTimeoutMs: options.runTimeoutMs,
      cookie: options.cookie,
      headers: options.headers,
      roles: options.roles,
      userAgent: options.userAgent,
      delayMs: options.delayMs,
      proxy: options.proxy,
      onEvent: emit,
    });
  } catch (err) {
    result = {
      ok: false,
      scriptId: template.id,
      name: template.name,
      target: String(target),
      error: clean(err.message),
      findings: [],
      logs: [],
      requests: 0,
      durationMs: 0,
    };
  }

  /* Persist findings through the same lifecycle path as a scan hit. The
     template id prefix keeps them distinguishable from nuclei templates. */
  let persisted = 0;
  if (targetRecord && options.persist !== false) {
    for (const hit of result.findings || []) {
      try {
        store.addFinding({
          targetId: targetRecord.id,
          severity: hit.severity,
          title: hit.title,
          endpoint: hit.endpoint,
          rawProof: JSON.stringify({ source: 'script', scriptId: template.id, ...hit }),
          templateId: `script:${template.id}`,
          tags: template.category,
          matcher: hit.param || hit.title,
        });
        persisted += 1;
      } catch (err) {
        store.audit('script.persist_error', { runId, error: clean(err.message) });
      }
    }
  }

  const stored = {
    ...result,
    persisted,
    logs: Array.isArray(result.logs) ? result.logs.slice(-200) : [],
  };
  const status = result.ok ? 'completed' : 'failed';
  store.finishScriptRun(runId, {
    status,
    result: stored,
    error: result.ok ? null : result.error,
    requests: result.requests || 0,
    findings: result.findings?.length || 0,
  });
  store.audit('script.run', {
    runId,
    scriptId: template.id,
    target: result.target,
    status,
    requests: result.requests || 0,
    findings: result.findings?.length || 0,
    persisted,
  });
  broadcast(`script:${runId}`, {
    type: 'script-done',
    runId,
    scriptId: template.id,
    data: { status, findings: result.findings?.length || 0, requests: result.requests || 0, persisted },
    ts: new Date().toISOString(),
  });
  activeScriptRuns.delete(runId);
  return store.getScriptRun(runId);
}

async function startScriptRun({ template, target, params, options, targetRecord }) {
  const runId = newScriptRunId();
  store.createScriptRun({
    id: runId,
    scriptId: template.id,
    target,
    targetId: targetRecord?.id || null,
    params,
  });
  activeScriptRuns.set(runId, { runId, scriptId: template.id, startedAt: Date.now() });
  executeScriptRun({ runId, template, target, params, options, targetRecord })
    .catch((err) => {
      try {
        store.finishScriptRun(runId, {
          status: 'failed',
          result: null,
          error: clean(err.message),
          requests: 0,
          findings: 0,
        });
      } catch (_) { /* db already closed */ }
      activeScriptRuns.delete(runId);
    });
  return { runId, status: 'running' };
}

async function startScan(target, options = DEFAULT_SCAN_OPTIONS) {
  const running = [...activeScans.values()].filter((s) => s.status === 'running').length;
  if (running >= MAX_CONCURRENT_SCANS) {
    const err = new Error(`concurrency limit reached (${MAX_CONCURRENT_SCANS} scans)`);
    err.code = 'TOO_MANY_SCANS';
    throw err;
  }

  /* Pre-flight BEFORE the scan row exists and before any budget is committed.
       26 runs on the operator DB died at init after being handed a 20-minute
       budget; a missing binary or an unresolvable name is knowable in about a
       second. A blocker refuses the start with the remedy instead of creating a
       scan that cannot possibly produce a result. */
    const flight = await preflight.preflight({
      tools: toolReport(),
      options,
      target: target.apex_domain,
      scopeOk: true,
      writable: (() => {
        try { fs.accessSync(LOG_DIR, fs.constants.W_OK); return true; } catch (_) { return false; }
      })(),
      targetKind: /^[a-z]+:\/\//i.test(String(target.apex_domain)) ? 'url' : 'domain',
          mockTools: process.env.NEXUS_ALLOW_MOCK_TOOLS === '1',
        });
    if (!flight.ok) {
      store.audit('scan.preflight_blocked', {
        targetId: target.id,
        target: target.apex_domain,
        blockers: flight.blockers.map((b) => ({ id: b.id, detail: b.detail })),
      });
      const err = new Error(flight.summary);
      err.code = 'PREFLIGHT_FAILED';
      err.blockers = flight.blockers;
      throw err;
    }

    const scanId = newScanId();
    store.createScan(scanId, target.id, summariseOptions(options));
    store.markScanRunning(scanId);
    if (flight.warnings.length) {
      try {
        store.addEvents(scanId, 'init', flight.warnings.map((w) => ({
          stream: 'operator',
          line: `[nexus] preflight warning · ${w.id} · ${w.detail}${w.remedy ? ` — ${w.remedy}` : ''}`,
        })));
      } catch (_) { /* history is a convenience */ }
    }

  const scan = {
    id: scanId,
    targetId: target.id,
    apex: target.apex_domain,
    status: 'running',
    stage: 'init',
    child: null,
    pid: null,
    startedAt: Date.now(),
    killed: false,
    timedOut: false,
    lines: 0,
    options,
    families: familiesForTags(options.includeTags),
    timeoutMs: options.timeoutMinutes * 60_000,
    diagnoses: [],
        counts: { subdomains: 0, hosts: 0, urls: 0, endpoints: 0, findings: 0 },
        /* Findings found during this run are handed to Burp as Repeater tabs, one
           queued per finding, drained off the stage's critical path. Off unless the
           operator opted in (NEXUS_BURP_AUTOPUSH=1). */
        burp: new BurpMirror({
          onStatus: (kind, text) => broadcast(scanId, {
            type: kind === 'warn' ? 'warn' : 'log',
            scanId,
            stage: 'burp',
            data: text,
            ts: new Date().toISOString(),
          }),
        }),
      };
  activeScans.set(scanId, scan);

  broadcast(scanId, {
    type: 'scan-start',
    scanId,
    data: { target: target.apex_domain, targetId: target.id, options: summariseOptions(options) },
    ts: new Date().toISOString(),
  });
  /* Which payload families this run can actually reach: it is derived from the
     template tags the operator selected, so a default exposure-only scan shows
     no injection family as armed instead of implying coverage it never had. */
  broadcast(scanId, {
    type: 'families',
    scanId,
    data: {
      armed: familiesForTags(options.includeTags),
      tags: String(options.includeTags || '').split(',').map((t) => t.trim()).filter(Boolean),
    },
    ts: new Date().toISOString(),
  });
  broadcast(scanId, {
    type: 'log',
    scanId,
    stage: 'nexus',
    raw: false,
    data: `[nexus] options · severity ${options.severity} · ${options.rateLimit}/s · depth ${options.katanaDepth} · ${options.katanaMaxPages} pages/host · ${options.maxEndpoints} endpoints · ${options.timeoutMinutes}m budget${options.ports ? ` · ports ${options.ports}` : ''}${options.seedUrls.length ? ` · ${options.seedUrls.length} seed(s)` : ''}${options.headers.length ? ` · ${options.headers.length} header(s)` : ''}${options.proxy ? ` · egress ${proxyLabel(options.proxy)}` : ''}`,
    ts: new Date().toISOString(),
  });

  /* Pre-scan script preflight. The operator sees the family set before the
     first subfinder request, not after nuclei, and no packet is sent here.
     The same declarations drive the katana→nuclei stage and the post-nuclei
     active probe, so the terminal line cannot disagree with what runs. */
  const scriptRows = FAMILY_SCRIPTS.list();
  const scriptBudget = Number(options.scriptBudget) || 600;
  broadcast(scanId, {
    type: 'scripts',
    scanId,
    data: {
      enabled: Boolean(options.scriptStage),
      budget: scriptBudget,
      scripts: scriptRows.map((row) => ({
        id: row.id,
        severity: row.severity,
        payloads: row.payloads,
        ladder: row.ladder,
        templateId: row.templateId,
      })),
    },
    ts: new Date().toISOString(),
  });
  broadcast(scanId, {
    type: 'log',
    scanId,
    stage: 'script',
    raw: false,
    data: `[script] preflight · ${scriptRows.length} family scripts · ${scriptRows.reduce((n, row) => n + row.payloads, 0)} payload(s) · ${scriptBudget} request budget · ${options.scriptStage ? 'armed for katana→nuclei' : 'held (enable "Run family scripts")'}`,
    ts: new Date().toISOString(),
  });
  broadcast(scanId, {
    type: 'log',
    scanId,
    stage: 'script',
    raw: false,
    data: `[script] armed · ${scriptRows.map((row) => row.id).join(', ')}`,
    ts: new Date().toISOString(),
  });
  if (options.scriptStage) stageState(scanId, 'script', 'pending', { count: 0 });
  else stageState(scanId, 'script', 'skipped', { reason: 'scriptStage off' });

  /* Script Library preflight. The safe subset is named before the scan starts,
     so the operator knows which advanced checks will run and which are held
     behind the intrusive opt-in. */
  /* Class selection expands to template ids here too, so the preflight line
     counts what will actually run instead of naming the default subset. */
  const classIds = (Array.isArray(options.libraryClasses) && options.libraryClasses.length)
    ? scriptRegistry.list()
      .filter((template) => options.libraryClasses
        .some((name) => String(name).toLowerCase() === String(template.category || '').toLowerCase()))
      .map((template) => template.id)
    : [];
  const libraryIds = [...new Set([
    ...(Array.isArray(options.libraryScripts) && options.libraryScripts.length
      ? options.libraryScripts
      : (classIds.length ? [] : LIBRARY_TEMPLATES)),
    ...classIds,
  ])];
  broadcast(scanId, {
    type: 'log',
    scanId,
    stage: 'library',
    raw: false,
    data: `[library] preflight · ${libraryIds.length} template(s) · ${options.libraryBudget} request budget · ${options.libraryStage ? 'armed after family scripts' : 'held (enable "Run Script Library checks")'}${options.libraryIntrusive ? ' · intrusive ON' : ''}`,
    ts: new Date().toISOString(),
  });
  if (options.libraryStage) stageState(scanId, 'library', 'pending', { count: 0 });
  else stageState(scanId, 'library', 'skipped', { reason: 'libraryStage off' });

  store.audit('scan.start', { scanId, target: target.apex_domain, options: summariseOptions(options) });

  (async () => {
    let finalStatus = 'completed';
    try {
      const result = await runPipeline(scan, target);
      if (scan.killed) finalStatus = 'killed';
      else if (scan.timedOut) finalStatus = 'failed';
      else finalStatus = result || 'completed';

      /* Optional payload-injector pass, after the passive pipeline has produced
         its endpoint list. The pre-nuclei script stage already ran the same
         family verifiers, so the post-pass is skipped when that happened:
         re-probing would duplicate every finding and spend the budget twice. */
      if (options.activeProbe && !scan.scriptStageRan && finalStatus === 'completed') {
        try {
          await runActiveProbeStage(scan, target, options);
          if (scan.killed) finalStatus = 'killed';
          else if (scan.timedOut) finalStatus = 'failed';
        } catch (err) {
          broadcast(scanId, {
            type: 'warn',
            scanId,
            stage: 'probe',
            data: `[probe] pass failed: ${clean(err.message)}`,
            ts: new Date().toISOString(),
          });
          store.audit('scan.active_probe_error', { scanId, error: clean(err.message) });
        }
      }
    } catch (err) {
      finalStatus = 'failed';
      broadcast(scanId, {
        type: 'error',
        scanId,
        data: `[nexus] pipeline error: ${clean(err.message)}`,
        ts: new Date().toISOString(),
      });
      store.audit('scan.error', { scanId, error: clean(err.message) });
    } finally {
      scan.status = finalStatus;
      store.finishScan(scanId, finalStatus === 'killed' ? 'killed' : finalStatus, scan.stage, scan.killedBy || null);

      /* ---- target traits: persist what this run observed (Phase 2 write path)
       * The store and its TTL gate landed with the scaffolding commit and had no
       * caller, so nothing was ever remembered. Written AFTER finishScan because
       * a trait names the scan that produced it, and written for a killed run
       * too: a partial observation is still an observation, and the TTL is what
       * stops it outliving its truth.
       *
       * Observations only, never findings: nothing here calls addFinding, and
       * trait persistence cannot fail the scan - a locked DB costs the memory,
       * not the run. */
      try {
        /* The host the read path keyed on. Falling back to the apex would key a
           trait on a different host than the one that was probed, which is a
           memory of someone else's application. */
        const traitHost = (scan.traits && scan.traits.host)
          ? String(scan.traits.host).toLowerCase()
          : String(target.apex_domain || '').toLowerCase();
        const experiments = (() => {
          try { return store.experimentsForScan(scanId, 500); } catch (_) { return []; }
        })();
        const rows = traits.extract({
          scan: { id: scanId },
          host: traitHost,
          challenge: scan.challenge || null,
          surface: scan.surface || null,
          paramDiscovery: scan.paramDiscovery || null,
          experiments,
          egress: options.proxy ? 'proxy' : (options.browserEgress ? 'browser' : 'direct'),
        });
        const written = traits.persist(store, rows, { targetId: target.id });
        if (written.written) {
          const traitLine = `[nexus] traits stored · ${written.written} observation(s) about ${traitHost}`;
          broadcast(scanId, { type: 'log', scanId, stage: 'nexus', raw: false, data: traitLine, ts: new Date().toISOString() });
          try { store.addEvents(scanId, 'nexus', [{ stream: 'operator', line: traitLine }]); } catch (_) { /* history */ }
          store.audit('scan.traits', { scanId, host: traitHost, written: written.written, traits: rows.map((r) => r.trait) });
        }
        if (written.errors.length) store.audit('scan.traits_error', { scanId, errors: written.errors.slice(0, 5) });
      } catch (err) {
        console.error(`[traits] ${scanId}: ${err.message}`);
      }

      /* Close the lifecycle books. Anything still open whose fingerprint did not
         reappear in this run is now resolved, and the operator gets the diff
         instead of re-reading the whole list. Only completed/killed runs get
         reconciled: a failed run proved nothing about what is still there. */
      if (finalStatus === 'completed' || finalStatus === 'killed') {
        try {
          const { resolved } = store.reconcileScan(target.id, scanId);
          const lifecycle = store.lifecycleCounts(target.id, scanId);
          broadcast(scanId, {
            type: 'log',
            scanId,
            stage: 'lifecycle',
            raw: false,
            data: `[nexus] lifecycle · ${lifecycle.new} new · ${lifecycle.recurring} recurring · ${lifecycle.regressed} regressed · ${resolved} resolved`,
            ts: new Date().toISOString(),
          });
          store.audit('scan.lifecycle', { scanId, target: target.apex_domain, resolved, ...lifecycle });
        } catch (err) {
          /* A reconcile failure must not fail the scan: the findings are already
             persisted, and losing the diff is cheaper than losing the run. */
          console.error(`[lifecycle] ${scanId}: ${err.message}`);
        }
      }

      /* Drain the Burp hand-off queue before the scan is declared finished, so the
               tally is complete and no tab is opened after the run has ended. Bounded by
               finish() itself and swallowed: a closed Burp is not a failed scan. */
            let burpHandoff = null;
            try {
              burpHandoff = await scan.burp?.finish();
            } catch (_) { /* accounted for inside the mirror */ }
            if (burpHandoff?.enabled && (burpHandoff.opened || burpHandoff.failed)) {
              broadcast(scanId, {
                type: 'log',
                scanId,
                stage: 'burp',
                raw: false,
                data: `[nexus] burp hand-off · ${burpHandoff.opened} Repeater tab(s) opened · ${burpHandoff.failed} failed · ${burpHandoff.skipped} skipped${burpHandoff.capped ? ' · capped' : ''}`,
                ts: new Date().toISOString(),
              });
              store.audit('scan.burp_handoff', { scanId, ...burpHandoff });
            }

            broadcast(scanId, {
              type: 'scan-end',
              scanId,
              data: { status: finalStatus, durationMs: Date.now() - scan.startedAt },
              ts: new Date().toISOString(),
            });
      store.audit('scan.finish', { scanId, status: finalStatus });
      setTimeout(() => activeScans.delete(scanId), 60_000).unref?.();
    }
  })();

  return { scanId, status: 'running' };
}

/* ========================================================================== *
 * 7. HTTP surface
 * ========================================================================== */

app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self'",
      "img-src 'self' data:",
      "connect-src 'self' ws://127.0.0.1:* ws://localhost:*",
      "frame-ancestors 'none'",
      "base-uri 'none'",
      "form-action 'self'",
    ].join('; ')
  );
  next();
});

/**
 * DNS-rebinding guard: a hostile domain pointed at 127.0.0.1 makes the API
 * same-origin for the victim browser, which defeats CORS. Pinning the Host
 * header closes that path.
 */
const ALLOWED_HOSTS = new Set([
  `localhost:${PORT}`,
  `127.0.0.1:${PORT}`,
  `[::1]:${PORT}`,
  /* Docker Desktop / Podman host aliases. They are only reachable when the
     process binds an interface the container can route to; the token gate and
     the MCP Bearer still apply. */
  `host.docker.internal:${PORT}`,
  `gateway.docker.internal:${PORT}`,
  `host.containers.internal:${PORT}`,
]);
if (BIND !== '0.0.0.0' && BIND !== '::' && BIND !== 'localhost') {
  ALLOWED_HOSTS.add(`${String(BIND).toLowerCase()}:${PORT}`);
}
/* Escape hatch for a reverse proxy or a Docker bridge IP with a custom name.
   Comma-separated host:port values; never a wildcard. */
for (const extra of String(process.env.NEXUS_ALLOWED_HOSTS || '').split(',')) {
  const value = extra.trim().toLowerCase();
  if (value) ALLOWED_HOSTS.add(value);
}

app.use((req, res, next) => {
  const host = String(req.headers.host || '').toLowerCase();
  if (!ALLOWED_HOSTS.has(host)) {
    store.audit('http.bad_host', { host: host.slice(0, 120), path: req.path });
    return res.status(421).json({
      ok: false,
      error: 'MISDIRECTED_REQUEST',
      detail: `Host must be one of: ${[...ALLOWED_HOSTS].join(', ')}`,
    });
  }
  next();
});

app.use(
  cors({
    origin(origin, cb) {
      // Same-origin (no Origin header) and the console's exact origin only.
      if (!origin) return cb(null, true);
      try {
        const u = new URL(origin);
        const hostOk = ALLOWED_ORIGIN_HOSTS.has(u.hostname) || u.hostname === BIND;
        const portOk = (u.port || '80') === String(PORT);
        return cb(null, hostOk && portOk && u.protocol === 'http:');
      } catch (_) {
        return cb(null, false);
      }
    },
    methods: ['GET', 'POST', 'PATCH', 'DELETE'],
    allowedHeaders: ['Content-Type', 'X-Nexus-Token'],
  })
);

/* ---- load shedder (fixed window, per remote address) ---- */
const rateBuckets = new Map();
app.use((req, res, next) => {
  /* /mcp enforces its own per-token rate limit inside lib/mcp-bridge.js. */
  if (req.path === '/mcp') return next();
  const key = req.ip || 'local';
  const now = Date.now();
  const windowStart = Math.floor(now / 60000);
  if (rateBuckets.size > 500) {
    for (const [k, v] of rateBuckets) {
      if (v.window !== windowStart) rateBuckets.delete(k);
    }
  }
  const bucket = rateBuckets.get(key);
  if (!bucket || bucket.window !== windowStart) {
    rateBuckets.set(key, { window: windowStart, count: 1 });
    return next();
  }
  bucket.count += 1;
  if (bucket.count > RATE_LIMIT_PER_MIN) {
    res.setHeader('Retry-After', '60');
    return res.status(429).json({ ok: false, error: 'RATE_LIMITED', detail: 'slow down' });
  }
  next();
});

/* ---- optional shared-secret gate for mutating routes ---- */
app.use((req, res, next) => {
  if (!API_TOKEN) return next();
  /* /mcp authenticates with its own dedicated ARTEX_BRIDGE_TOKEN Bearer. */
  if (req.path === '/mcp') return next();
  if (req.method === 'GET' || req.path === '/api/health') return next();
  const provided = req.get('x-nexus-token') || '';
  const a = Buffer.from(provided);
  const b = Buffer.from(API_TOKEN);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ ok: false, error: 'UNAUTHORIZED' });
  }
  next();
});

/* ------------------------------ imported scope ----------------------------- *
 * The CSV import gets its own parser: a program with a few thousand rows is
 * still small, but it is bigger than the 128 KB cap the rest of the API uses.
 * Mounted before the global parser so that cap never applies to it.
 * ------------------------------------------------------------------------- */
const scopeBody = express.json({ limit: '2mb' });

app.get('/api/scope', (req, res) => {
  const doc = scopeTargets.readDoc();
  const byType = doc.entries.reduce((acc, entry) => {
    acc[entry.type] = (acc[entry.type] || 0) + 1;
    return acc;
  }, {});
  res.json({
    ok: true,
    enforced: doc.enforced,
    source: doc.source,
    importedAt: doc.importedAt,
    counts: {
      entries: doc.entries.length,
      scannable: doc.entries.filter((entry) => entry.scannable).length,
      unscannable: doc.entries.filter((entry) => !entry.scannable).length,
      byType,
    },
    entries: doc.entries,
  });
});

app.post('/api/scope/import', scopeBody, (req, res) => {
  const csv = typeof req.body?.csv === 'string' ? req.body.csv : '';
  if (!csv.trim()) return res.status(400).json({ ok: false, error: 'EMPTY_CSV', detail: 'paste or upload a CSV first' });
  const result = scopeTargets.importCsv(csv, {
    source: typeof req.body?.source === 'string' ? req.body.source.slice(0, 200) : null,
    enforced: req.body?.enforced !== false,
    replace: req.body?.replace !== false,
  });
  if (!result.ok) return res.status(400).json(result);
  try {
    store.audit('scope.imported', {
      source: result.doc.source,
      entries: result.summary.entries,
      scannable: result.summary.scannable,
      rejected: result.summary.rejected,
      enforced: result.doc.enforced,
    });
  } catch (_) { /* audit is best effort */ }
  res.json({ ok: true, enforced: result.doc.enforced, source: result.doc.source, summary: result.summary, rejected: result.rejected, entries: result.doc.entries });
});

app.post('/api/scope/enforce', scopeBody, (req, res) => {
  const doc = scopeTargets.readDoc();
  if (!doc.entries.length) return res.status(409).json({ ok: false, error: 'NO_SCOPE_IMPORTED', detail: 'import a CSV before enforcing it' });
  doc.enforced = req.body?.enforced !== false;
  const saved = scopeTargets.writeDoc(doc);
  try { store.audit('scope.enforced', { enforced: saved.enforced, entries: saved.entries.length }); } catch (_) { /* best effort */ }
  res.json({ ok: true, enforced: saved.enforced });
});

app.delete('/api/scope', (req, res) => {
  const saved = scopeTargets.clear();
  try { store.audit('scope.cleared', { entries: 0 }); } catch (_) { /* best effort */ }
  res.json({ ok: true, enforced: saved.enforced, entries: saved.entries.length });
});

/* ---- scope presets: save the active scope list + enforce flag under a name and
   re-apply it later, so a returning program is one click, not a re-upload. ---- */
app.get('/api/scope/presets', (req, res) => {
  res.json({ ok: true, presets: scopePresets.list() });
});

app.post('/api/scope/presets', scopeBody, (req, res) => {
  const doc = scopeTargets.readDoc();
  const result = scopePresets.save(req.body?.name, doc, { enforced: req.body?.enforced });
  if (!result.ok) return res.status(400).json(result);
  try { store.audit('scope.preset.saved', { name: result.preset.name, entries: result.preset.entries }); } catch (_) { /* best effort */ }
  res.json({ ok: true, preset: result.preset });
});

app.post('/api/scope/presets/:slug/apply', (req, res) => {
  const result = scopePresets.apply(req.params.slug);
  if (!result.ok) return res.status(404).json(result);
  const saved = scopeTargets.writeDoc(result.doc);
  try { store.audit('scope.preset.applied', { slug: result.preset.slug, entries: saved.entries.length, enforced: saved.enforced }); } catch (_) { /* best effort */ }
  res.json({ ok: true, preset: result.preset.name, enforced: saved.enforced, source: saved.source, importedAt: saved.importedAt, entries: saved.entries });
});

app.delete('/api/scope/presets/:slug', (req, res) => {
  const result = scopePresets.remove(req.params.slug);
  if (!result.ok) return res.status(404).json(result);
  try { store.audit('scope.preset.deleted', { slug: result.slug }); } catch (_) { /* best effort */ }
  res.json({ ok: true, slug: result.slug });
});

/* ========================================================================== *
 * ARTEX MCP bridge
 * --------------------------------------------------------------------------
 * Read-only tools over JSON-RPC 2.0 (Streamable HTTP). The bridge is mounted
 * before the global 128 KB parser so it can enforce its own 256 KB cap, and
 * before the optional NEXUS_API_TOKEN gate because it authenticates with its
 * own Bearer token. It never starts a scan and never writes a review.
 * ------------------------------------------------------------------------ */
const mcpBridge = require('./lib/mcp-bridge');
const artexClient = require('./lib/artex-client');
const redactor = require('./lib/redact');

const artexUpstream = artexClient.createClient({
  url: ARTEX_URL,
  token: process.env.ARTEX_TOKEN || '',
  username: process.env.ARTEX_USER || '',
  password: process.env.ARTEX_PASSWORD || '',
});

const toolError = (code, detail) => {
  const err = new Error(detail || code);
  err.code = code;
  return err;
};

function buildScanSurfacePayload(scanId, { kind = '', limit = 60 } = {}) {
  const scan = store.getScan(String(scanId));
  if (!scan) return null;
  const target = store.getTarget(scan.target_id);
  const maxRows = Math.max(1, Math.min(200, Number(limit) || 60));
  const wantKind = String(kind || '').trim().toLowerCase();

  const assets = store.assetsForTarget(scan.target_id, 500) || [];
  const liveHosts = [...new Set(
    assets
      .filter((a) => ['live', 'host', 'subdomain', 'url'].includes(String(a.kind || '').toLowerCase()))
      .map((a) => redactor.scrub(String(a.value || '')))
      .filter(Boolean)
  )].slice(0, maxRows);

  const endpointsFile = path.join(LOG_DIR, `${scan.id}.endpoints.txt`);
  let endpoints = [];
  if (fs.existsSync(endpointsFile)) {
    try {
      endpoints = fs.readFileSync(endpointsFile, 'utf8')
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => /^https?:\/\//i.test(line))
        .map((line) => redactor.scrub(line));
    } catch (_) { endpoints = []; }
  }
  if (!endpoints.length) {
    endpoints = assets
      .filter((a) => String(a.kind || '') === 'endpoint' || /^https?:\/\//i.test(String(a.value || '')))
      .map((a) => redactor.scrub(String(a.value || '')))
      .filter(Boolean);
  }
  endpoints = [...new Set(endpoints)].slice(0, maxRows);

  let points = [];
  let surfaceCounts = { total: 0, query: 0, bodyJson: 0, bodyForm: 0, graphql: 0, pathIds: 0 };
  const surfaceFile = path.join(LOG_DIR, `${scan.id}.surface.json`);
  if (fs.existsSync(surfaceFile)) {
    try {
      const doc = JSON.parse(fs.readFileSync(surfaceFile, 'utf8'));
      if (doc && doc.counts && typeof doc.counts === 'object') surfaceCounts = doc.counts;
      if (doc && Array.isArray(doc.points)) {
        points = doc.points
          .filter((p) => !wantKind || String(p.in || '').toLowerCase() === wantKind)
          .slice(0, maxRows)
          .map((p) => ({
            url: redactor.scrub(String(p.url || '')),
            method: String(p.method || 'GET').toUpperCase(),
            in: String(p.in || 'query'),
            param: redactor.scrub(String(p.param || '')),
            contentType: p.contentType ? String(p.contentType).slice(0, 80) : null,
            operationName: p.operationName ? String(p.operationName).slice(0, 80) : null,
          }));
      }
    } catch (_) { /* ignore malformed artifact */ }
  }

  return {
    scan: {
      id: scan.id,
      status: scan.status || null,
      target: (target && target.apex_domain) || scan.target || null,
    },
    liveHosts,
    endpoints,
    points,
    counts: {
      liveHosts: liveHosts.length,
      endpoints: endpoints.length,
      points: points.length,
      surface: surfaceCounts,
    },
  };
}

function buildTargetProfilePayload({ scanId = '', target: targetInput = '' } = {}) {
  let targetRecord = null;
  let scanRecord = null;
  if (scanId) {
    scanRecord = store.getScan(String(scanId));
    if (!scanRecord) return null;
    targetRecord = store.getTarget(scanRecord.target_id);
  } else if (targetInput) {
    targetRecord = store.getTargetByDomain(String(targetInput).trim().toLowerCase());
    if (!targetRecord) return null;
  } else {
    return null;
  }
  if (!targetRecord) return null;

  const globalScope = currentScope();
  const imported = scopeTargets.readDoc();
  const domain = String(targetRecord.apex_domain || '').toLowerCase();
  const matchingImported = (imported.entries || [])
    .filter((e) => {
      const h = String(e.host || '').toLowerCase().replace(/^\*\./, '');
      return h && (domain === h || domain.endsWith(`.${h}`) || h.endsWith(`.${domain}`));
    })
    .slice(0, 60)
    .map((e) => ({ type: e.type, host: e.host, pathPrefix: e.pathPrefix || null, scannable: Boolean(e.scannable) }));

  const experiments = scanRecord
    ? store.experimentsForScan(scanRecord.id, 300)
    : (store.raw ? store.raw.prepare('SELECT detector, outcome, response_class, reason FROM experiments WHERE target_id = ? ORDER BY id DESC LIMIT 200').all(targetRecord.id) : []);
  const filteredDetectors = [...new Set(experiments.filter((e) => e.outcome === 'filtered').map((e) => e.detector))];
  const throttledDetectors = [...new Set(experiments.filter((e) => e.outcome === 'throttled').map((e) => e.detector))];

  let targetTraits = [];
  try {
    if (store.raw) {
      targetTraits = store.raw.prepare('SELECT trait, value, confidence, observed_at FROM target_traits WHERE target_id = ? ORDER BY observed_at DESC LIMIT 40').all(targetRecord.id);
    }
  } catch (_) { targetTraits = []; }

  return {
    target: {
      id: targetRecord.id,
      apex_domain: targetRecord.apex_domain,
      wildcard_scope: Boolean(targetRecord.wildcard_scope),
      default_ports: targetRecord.default_ports || null,
    },
    scope: {
      outOfScope: globalScope.outOfScope,
      blockedCidrs: globalScope.blockedCidrs,
      importedEnforced: Boolean(imported.enforced),
      importedSource: imported.source || null,
      importedMatches: matchingImported,
    },
    waf: {
      filteredDetectors,
      throttledDetectors,
      knownWafGaps: waf.summary(),
    },
    traits: targetTraits,
  };
}

const artexBridge = mcpBridge.create({
  token: ARTEX_BRIDGE_TOKEN,
  version: require('./package.json').version,
  rateLimitPerMin: Number(process.env.NEXUS_MCP_RATE_LIMIT || mcpBridge.DEFAULT_RATE_LIMIT),
  audit: (event, detail) => store.audit(event, detail),
  tools: [
    {
      name: 'nexus_scan_coverage',
      description: 'Read one scan coverage ledger: funnel, outcomes, findings, evidence, tooling, discovery and gaps. Read-only.',
      readOnly: true,
      inputSchema: {
        type: 'object',
        properties: { scanId: { type: 'string', description: 'Nexus scan id' } },
        required: ['scanId'],
        additionalProperties: false,
      },
      handler: async ({ scanId }) => {
        if (!scanId || typeof scanId !== 'string') throw toolError('INVALID_SCAN_ID');
        const ledger = await scanCoverageLedger(scanId);
        if (!ledger) throw toolError('SCAN_NOT_FOUND');
        const scan = ledger.scan || {};
        return {
          scan: {
            id: scan.id || null,
            status: scan.status || null,
            stage: scan.stage || null,
            started_at: scan.started_at || null,
            finished_at: scan.finished_at || null,
            target: scan.target || null,
          },
          headline: ledger.headline,
          funnel: ledger.funnel,
          crawl: ledger.crawl,
          attempts: ledger.attempts,
          outcomes: ledger.outcomes,
          states: ledger.states,
          findings: ledger.findings,
          learning: ledger.learning,
          evidence: ledger.evidence,
          tooling: ledger.tooling,
          discovery: ledger.discovery,
          gaps: ledger.gaps,
          applicability: ledger.applicability,
          generated_at: ledger.generated_at,
        };
      },
    },
    {
      name: 'nexus_scan_candidates',
      description: 'Read the reportable rows and the withheld candidates of a scan, with attempt/review split and conflict flag. Read-only.',
      readOnly: true,
      inputSchema: {
        type: 'object',
        properties: {
          scanId: { type: 'string', description: 'Nexus scan id' },
          limit: { type: 'integer', minimum: 1, maximum: 200, description: 'withheld rows to return (default 50)' },
        },
        required: ['scanId'],
        additionalProperties: false,
      },
      handler: async ({ scanId, limit }) => {
        if (!scanId || typeof scanId !== 'string') throw toolError('INVALID_SCAN_ID');
        const payload = candidatesPayload(scanId, Math.max(1, Math.min(200, Number(limit) || 50)));
        if (!payload) throw toolError('SCAN_NOT_FOUND');
        return payload;
      },
    },
    {
      name: 'nexus_scan_list',
      description: 'List recent scans with status, target, stage, timestamps and finding counts. Read-only.',
      readOnly: true,
      inputSchema: {
        type: 'object',
        properties: {
          limit: { type: 'integer', minimum: 1, maximum: 100, description: 'scans to return (default 10)' },
        },
        additionalProperties: false,
      },
      handler: async ({ limit }) => {
        const n = Math.max(1, Math.min(100, Number(limit) || 10));
        const scans = store.listScans(n);
        return {
          count: scans.length,
          scans: scans.map((scan) => {
            const all = store.allFindingsForScan(scan.id);
            const reportable = proofGate.reportable(all);
            return {
              id: scan.id,
              status: scan.status || null,
              stage: scan.stage || null,
              target: scan.apex_domain || scan.target || null,
              started_at: scan.started_at || null,
              finished_at: scan.finished_at || null,
              findings: {
                total: all.length,
                reportable: reportable.length,
                withheld: all.length - reportable.length,
              },
            };
          }),
        };
      },
    },
    {
      name: 'nexus_findings',
      description: 'List the findings of one scan with severity, endpoint, proof state and reportability. Read-only.',
      readOnly: true,
      inputSchema: {
        type: 'object',
        properties: {
          scanId: { type: 'string', description: 'Nexus scan id' },
          limit: { type: 'integer', minimum: 1, maximum: 200, description: 'rows to return (default 50)' },
        },
        required: ['scanId'],
        additionalProperties: false,
      },
      handler: async ({ scanId, limit }) => {
        if (!scanId || typeof scanId !== 'string') throw toolError('INVALID_SCAN_ID');
        const scan = store.getScan(String(scanId));
        if (!scan) throw toolError('SCAN_NOT_FOUND');
        const all = store.allFindingsForScan(scan.id);
        const reportable = proofGate.reportable(all);
        const n = Math.max(1, Math.min(200, Number(limit) || 50));
        const rows = all.slice(0, n).map((finding) => ({
          id: finding.id,
          severity: finding.severity || null,
          title: finding.title || null,
          endpoint: finding.endpoint || null,
          lifecycle: finding.lifecycle || null,
          triage: finding.triage || null,
          state: proofGate.stateOf(finding),
          reportable: proofGate.isReportable(finding),
        }));
        return {
          scan: {
            id: scan.id,
            status: scan.status || null,
            stage: scan.stage || null,
            target: scan.apex_domain || scan.target || null,
          },
          counts: {
            total: all.length,
            reportable: reportable.length,
            withheld: all.length - reportable.length,
          },
          findings: rows,
          truncated: all.length > rows.length,
        };
      },
    },
    {
      name: 'nexus_reconstruct',
      description: 'Read one finding and its recorded attempt/review evidence summary. Reports conflicts and missing references. Read-only.',
      readOnly: true,
      inputSchema: {
        type: 'object',
        properties: { findingId: { type: 'integer', minimum: 1, description: 'Nexus finding id' } },
        required: ['findingId'],
        additionalProperties: false,
      },
      handler: async ({ findingId }) => {
        const id = Number(findingId);
        if (!Number.isInteger(id) || id <= 0) throw toolError('INVALID_FINDING_ID');
        const doc = store.reconstructFinding(id);
        if (!doc) throw toolError('FINDING_NOT_FOUND');
        return {
          finding: doc.finding,
          evidence_summary: doc.evidence_summary,
          reconstructable: doc.reconstructable,
          missing: doc.missing,
          experiment_count: Array.isArray(doc.experiments) ? doc.experiments.length : 0,
          experiments: (doc.experiments || []).slice(0, 20).map((row) => ({
            id: row.id,
            stage: row.stage,
            detector: row.detector,
            detector_version: row.detector_version,
            outcome: row.outcome,
            response_class: row.response_class,
            content_type: row.content_type,
            timing_ms: row.timing_ms,
            baseline_ref: row.baseline_ref,
            test_ref: row.test_ref,
            control_ref: row.control_ref,
            created_at: row.created_at,
          })),
        };
      },
    },
    {
      name: 'nexus_scan_surface',
      description: 'Read discovered live hosts, ranked endpoints, and mined injectable surface (JSON body, form, GraphQL variables, path IDs) for one scan. Read-only.',
      readOnly: true,
      inputSchema: {
        type: 'object',
        properties: {
          scanId: { type: 'string', description: 'Nexus scan id' },
          kind: { type: 'string', description: 'optional surface filter: query, body-json, body-form, graphql-variables, path-id' },
          limit: { type: 'integer', minimum: 1, maximum: 200, description: 'max rows per section (default 60)' },
        },
        required: ['scanId'],
        additionalProperties: false,
      },
      handler: async ({ scanId, kind, limit }) => {
        if (!scanId || typeof scanId !== 'string') throw toolError('INVALID_SCAN_ID');
        const payload = buildScanSurfacePayload(scanId, { kind, limit });
        if (!payload) throw toolError('SCAN_NOT_FOUND');
        return payload;
      },
    },
    {
      name: 'nexus_target_profile',
      description: 'Read target scope rules, imported program scope matches, WAF/edge observations, and target traits. Call before probing to stay strictly in scope. Read-only.',
      readOnly: true,
      inputSchema: {
        type: 'object',
        properties: {
          scanId: { type: 'string', description: 'Nexus scan id (or pass target)' },
          target: { type: 'string', description: 'Target apex domain (if scanId is omitted)' },
        },
        additionalProperties: false,
      },
      handler: async ({ scanId, target }) => {
        if (!scanId && !target) throw toolError('TARGET_OR_SCAN_REQUIRED', 'provide scanId or target');
        const profile = buildTargetProfilePayload({ scanId, target });
        if (!profile) throw toolError('TARGET_NOT_FOUND');
        return profile;
      },
    },
    {
      name: 'nexus_finding_repro',
      description: 'Build a deterministic reproduction recipe (curl command, baseline/test/control refs, steps, honest retention limits) for one finding. Read-only.',
      readOnly: true,
      inputSchema: {
        type: 'object',
        properties: {
          findingId: { type: 'integer', minimum: 1, description: 'Nexus finding id' },
        },
        required: ['findingId'],
        additionalProperties: false,
      },
      handler: async ({ findingId }) => {
        const id = Number(findingId);
        if (!Number.isInteger(id) || id <= 0) throw toolError('INVALID_FINDING_ID');
        const finding = store.getFinding(id);
        if (!finding) throw toolError('FINDING_NOT_FOUND');
        const latestExp = store.latestExperiment(id);
        const recipe = reproLib.buildRepro(finding, latestExp);
        return {
          ...recipe,
          markdown: reproLib.toMarkdown(recipe),
        };
      },
    },
    {
      name: 'nexus_payload_pack',
      description: 'Return lab-verified payloads from Nexus hunt library for a vulnerability family plus relevant WAF gap notes. Read-only.',
      readOnly: true,
      inputSchema: {
        type: 'object',
        properties: {
          family: { type: 'string', description: 'Vulnerability family id (e.g. xss, sqli, ssrf, ssti, lfi, jwt, graphql, proto, cors, bypass_403)' },
          waf: { type: 'string', description: 'Optional WAF/CDN name filter (e.g. f5, imperva, akamai, cloudflare)' },
          limit: { type: 'integer', minimum: 1, maximum: 50, description: 'Max payloads to return (default 20)' },
        },
        required: ['family'],
        additionalProperties: false,
      },
      handler: async ({ family, waf: wafFilter, limit }) => {
        const famId = String(family || '').trim().toLowerCase();
        const meta = hunt.familyById(famId);
        if (!meta) {
          throw toolError('UNKNOWN_FAMILY', `unknown family "${famId}"; available: ${hunt.families().map((f) => f.id).join(', ')}`);
        }
        const n = Math.max(1, Math.min(50, Number(limit) || 20));
        const payloads = hunt.search({ family: famId }).slice(0, n);
        const wafNeedle = String(wafFilter || '').trim().toLowerCase();
        const gaps = (waf.gaps() || [])
          .filter((g) => !wafNeedle || String(g.waf || '').toLowerCase().includes(wafNeedle) || String(g.title || '').toLowerCase().includes(wafNeedle))
          .slice(0, 6)
          .map((g) => ({ id: g.id, waf: g.waf, severity: g.severity, title: g.title, why: g.why, test: g.test }));
        return {
          family: {
            id: meta.id,
            label: meta.label,
            cwe: meta.cwe || null,
            severity: meta.severity || null,
            where: meta.where || null,
            confirm: meta.confirm || null,
          },
          count: payloads.length,
          payloads,
          wafGaps: gaps,
        };
      },
    },
  ],
});

const mcpJson = express.json({ limit: '256kb' });

app.post('/mcp', mcpJson, async (req, res) => {
  const result = await artexBridge.handle({
    authorization: req.get('authorization') || '',
    body: req.body,
    sessionId: req.get('mcp-session-id') || '',
  });
  if (result.headers) {
    for (const [name, value] of Object.entries(result.headers)) res.setHeader(name, value);
  }
  if (result.status === 202) return res.status(202).end();
  return res.status(result.status).json(result.body);
});

app.delete('/mcp', (req, res) => {
  if (!ARTEX_BRIDGE_TOKEN) {
    return res.status(404).json({ jsonrpc: '2.0', id: null, error: { code: -32000, message: 'ARTEX bridge is disabled' } });
  }
  if (!mcpBridge.timingEqual(mcpBridge.bearer(req.get('authorization') || ''), ARTEX_BRIDGE_TOKEN)) {
    return res.status(401).json({ jsonrpc: '2.0', id: null, error: { code: -32001, message: 'unauthorized' } });
  }
  const sid = req.get('mcp-session-id') || '';
  if (!sid || !artexBridge.closeSession(sid)) {
    return res.status(404).json({ jsonrpc: '2.0', id: null, error: { code: -32000, message: 'unknown session' } });
  }
  return res.status(204).end();
});

/* Express's body parser errors otherwise reach the generic handler and become
   a 500. Return honest JSON-RPC errors for 413 (cap) and 400 (parse error). */
app.use('/mcp', (err, req, res, next) => {
  if (err && (err.type === 'entity.too.large' || err.status === 413)) {
    return res.status(413).json({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32600, message: `request body exceeds ${mcpBridge.MAX_BODY_BYTES} bytes` },
    });
  }
  if (err && (err.type === 'entity.parse.failed' || (err instanceof SyntaxError && err.status === 400))) {
    return res.status(400).json({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32700, message: 'parse error: invalid JSON' },
    });
  }
  return next(err);
});

/* A real protocol self-test: initialize then tools/list through the same handler
   the MCP client uses. Cleans up its temporary session so it never leaks. */
app.get('/api/artex/test', async (req, res) => {
  if (!ARTEX_BRIDGE_TOKEN) {
    return res.status(409).json({ ok: false, error: 'BRIDGE_DISABLED', detail: 'set ARTEX_BRIDGE_TOKEN first' });
  }
  const started = Date.now();
  const authorization = `Bearer ${ARTEX_BRIDGE_TOKEN}`;
  let tempSessionId = null;
  try {
    const init = await artexBridge.handle({
      authorization,
      body: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } },
    });
    if (init.status !== 200 || !init.sessionId) {
      return res.status(502).json({ ok: false, error: 'INIT_FAILED', detail: init.body });
    }
    tempSessionId = init.sessionId;
    const list = await artexBridge.handle({
      authorization,
      sessionId: init.sessionId,
      body: { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    });
    if (list.status !== 200) {
      return res.status(502).json({ ok: false, error: 'LIST_FAILED', detail: list.body });
    }
    return res.json({
      ok: true,
      protocol: init.body.result.protocolVersion,
      server: init.body.result.serverInfo,
      tools: (list.body.result.tools || []).map((tool) => tool.name),
      ms: Date.now() - started,
      note: 'this is Nexus testing its own bridge, not ARTEX calling it',
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: 'SELF_TEST_FAILED', detail: String(err.message || err).slice(0, 300) });
  } finally {
    if (tempSessionId) artexBridge.closeSession(tempSessionId);
  }
});

app.get('/api/artex/status', (req, res) => {
  const status = artexBridge.status();
  res.json({
    ok: true,
    ...status,
    endpoint: '/mcp',
    upstream: {
      ...artexUpstream.statusSummary(),
      linksCount: artexClient.readLinks().length,
    },
  });
});

app.use(express.json({ limit: '128kb' }));

app.use(express.static(PUBLIC_DIR, { extensions: ['html'], dotfiles: 'deny', index: 'index.html' }));

const asyncRoute = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

/* -------------------- Nexus -> ARTEX handoff & reconciliation ------------ */

app.get('/api/scans/:id/artex-bundle', asyncRoute(async (req, res) => {
  const scanId = String(req.params.id || '');
  const scan = store.getScan(scanId);
  if (!scan) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
  const target = store.getTarget(scan.target_id);
  const coverage = await scanCoverageLedger(scanId);
  const surface = buildScanSurfacePayload(scanId, { limit: 80 });
  const candidates = candidatesPayload(scanId, 50);
  const profile = buildTargetProfilePayload({ scanId });
  const focus = String(req.query.focus || 'gaps');
  const bundle = artexClient.buildHandoffBundle({
    scan,
    target,
    coverage,
    surface,
    candidates,
    scope: profile ? profile.scope : null,
    focus,
  });
  if (String(req.query.format || '').toLowerCase() === 'markdown') {
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    return res.send(artexClient.handoffBundleToMarkdown(bundle));
  }
  return res.json({ ok: true, bundle, markdown: artexClient.handoffBundleToMarkdown(bundle) });
}));

app.post('/api/artex/handoff', asyncRoute(async (req, res) => {
  const { scanId, focus = 'gaps', goal = '', pushAssets = true, timeoutSeconds = 3600 } = req.body || {};
  if (!scanId || typeof scanId !== 'string') {
    return res.status(400).json({ ok: false, error: 'INVALID_SCAN_ID' });
  }
  const scan = store.getScan(scanId);
  if (!scan) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
  if (!artexUpstream.configured()) {
    return res.status(409).json({
      ok: false,
      error: 'ARTEX_URL_UNSET',
      detail: 'Set ARTEX_URL and ARTEX_TOKEN (or use GET /api/scans/:id/artex-bundle for manual handoff).',
    });
  }
  const target = store.getTarget(scan.target_id);
  const coverage = await scanCoverageLedger(scanId);
  const surface = buildScanSurfacePayload(scanId, { limit: 80 });
  const candidates = candidatesPayload(scanId, 50);
  const profile = buildTargetProfilePayload({ scanId });
  const bundle = artexClient.buildHandoffBundle({
    scan,
    target,
    coverage,
    surface,
    candidates,
    scope: profile ? profile.scope : null,
    focus,
  });
  const taskName = `Nexus: ${bundle.scan.target} (${focus})`;
  const taskDescription = [
    `Scan ID: ${scan.id}`,
    `Coverage: ${bundle.scan.headline || 'n/a'}`,
    `Untested gaps (${bundle.gaps.untested.length}): ${bundle.gaps.untested.slice(0, 12).join(', ') || 'none'}`,
  ].join('\n');

  const created = await artexUpstream.createTask({
    name: taskName,
    description: taskDescription,
    goal: String(goal || '').trim() || bundle.goal,
    timeoutSeconds,
  });
  if (!created.ok) {
    return res.status(created.status >= 400 ? created.status : 502).json({
      ok: false,
      error: created.error,
      detail: created.detail,
    });
  }
  const taskObj = (created.data && (created.data.task || created.data)) || {};
  const taskId = taskObj.id || taskObj.task_id || taskObj.uuid || '';

  let assetsPushed = 0;
  let assetPushError = null;
  if (pushAssets !== false && taskId) {
    const assetList = [
      ...(bundle.surface.liveHosts || []).map((v) => ({ type: 'host', value: v })),
      ...(bundle.surface.endpoints || []).slice(0, 50).map((v) => ({ type: 'url', value: v })),
    ];
    if (assetList.length) {
      const pushed = await artexUpstream.pushTaskAssets(taskId, assetList);
      if (pushed.ok) assetsPushed = assetList.length;
      else assetPushError = `${pushed.error}: ${pushed.detail}`;
    }
  }

  const link = artexClient.saveLink({
    scanId: scan.id,
    taskId,
    taskName,
    target: bundle.scan.target,
    focus: bundle.focus,
    assetsPushed,
    assetPushError,
  });
  try {
    store.audit('artex.handoff', { scanId: scan.id, taskId, focus: bundle.focus, assetsPushed, assetPushError });
  } catch (_) { /* best effort */ }

  return res.status(201).json({
    ok: true,
    task: taskObj,
    link,
    assetsPushed,
    assetPushError,
  });
}));

app.get('/api/artex/tasks', asyncRoute(async (req, res) => {
  const links = artexClient.readLinks();
  if (!artexUpstream.configured()) {
    return res.json({ ok: true, upstream: artexUpstream.statusSummary(), tasks: [], links });
  }
  const listed = await artexUpstream.listTasks();
  if (!listed.ok) {
    return res.status(listed.status >= 400 ? listed.status : 502).json({
      ok: false,
      error: listed.error,
      detail: listed.detail,
      links,
    });
  }
  const tasks = Array.isArray(listed.data) ? listed.data : (listed.data && listed.data.tasks) || [];
  return res.json({ ok: true, upstream: artexUpstream.statusSummary(), tasks, links });
}));

app.get('/api/artex/tasks/:id/reconcile', asyncRoute(async (req, res) => {
  const taskId = String(req.params.id || '').trim();
  if (!taskId) return res.status(400).json({ ok: false, error: 'INVALID_TASK_ID' });
  if (!artexUpstream.configured()) {
    return res.status(409).json({ ok: false, error: 'ARTEX_URL_UNSET', detail: 'ARTEX_URL is not configured' });
  }
  const [findingsRes, coverageRes] = await Promise.all([
    artexUpstream.taskFindings(taskId),
    artexUpstream.taskCoverage(taskId),
  ]);
  if (!findingsRes.ok) {
    return res.status(findingsRes.status >= 400 ? findingsRes.status : 502).json({
      ok: false,
      error: findingsRes.error,
      detail: findingsRes.detail,
    });
  }
  const artexFindings = Array.isArray(findingsRes.data)
    ? findingsRes.data
    : (findingsRes.data && findingsRes.data.findings) || [];

  const scanIdParam = String(req.query.scanId || '').trim();
  const link = artexClient.readLinks().find((row) => String(row.taskId) === taskId);
  const scanId = scanIdParam || (link && link.scanId) || '';
  const nexusFindings = scanId ? store.allFindingsForScan(scanId) : store.allFindings(500);
  const reconciliation = artexClient.reconcileFindings(nexusFindings, artexFindings);

  return res.json({
    ok: true,
    taskId,
    scanId: scanId || null,
    coverage: coverageRes.ok ? coverageRes.data : null,
    ...reconciliation,
  });
}));

require('./routes/artex-chat').registerArtexChatRoutes(app, {
  artexUpstream,
  artexClient,
  store,
  asyncRoute,
  buildBundleForScan: async (scanId, focus = 'gaps') => {
    const scan = store.getScan(scanId);
    if (!scan) return null;
    const target = store.getTarget(scan.target_id);
    const coverage = await scanCoverageLedger(scanId);
    const surface = buildScanSurfacePayload(scanId, { limit: 80 });
    const candidates = candidatesPayload(scanId, 50);
    const profile = buildTargetProfilePayload({ scanId });
    return artexClient.buildHandoffBundle({
      scan,
      target,
      coverage,
      surface,
      candidates,
      scope: profile ? profile.scope : null,
      focus,
    });
  },
});

app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    service: 'nexus-bounty-agent',
    version: require('./package.json').version,
    uptimeSec: Math.round(process.uptime()),
    bind: `${BIND}:${PORT}`,
    database: { driver: store.driver, note: store.driverNote || null, path: store.path },
    tools: toolReport(),
    activeScans: [...activeScans.values()]
      .filter((s) => s.status === 'running')
      .map((s) => ({ scanId: s.id, target: s.apex, stage: s.stage, pid: s.pid, uptimeMs: Date.now() - s.startedAt })),
    guardrails: {
      outOfScope: currentScope().outOfScope,
      blockedCidrs: currentScope().blockedCidrs,
      shellExecution: false,
      redactionRules: REDACTION_RULES.length,
      maxConcurrentScans: MAX_CONCURRENT_SCANS,
      scanTimeoutMs: SCAN_TIMEOUT_MS,
    },
  });
});

/* ------------------------------- targets ------------------------------- */

app.get('/api/targets', (req, res) => {
  res.json({ ok: true, targets: store.listTargets() });
});

app.post(
  '/api/targets',
  asyncRoute(async (req, res) => {
    const { target, wildcardScope = false, blacklistCidrs = [] } = req.body || {};

    if (!Array.isArray(blacklistCidrs) || blacklistCidrs.some((c) => typeof c !== 'string')) {
      return res.status(400).json({ ok: false, error: 'INVALID_CIDR_LIST' });
    }
    for (const cidr of blacklistCidrs) {
      const [addr, bits] = String(cidr).split('/');
      if (!net.isIP(addr) || !/^\d{1,3}$/.test(bits || '')) {
        return res.status(400).json({ ok: false, error: 'INVALID_CIDR', detail: `${cidr} is not a CIDR` });
      }
    }

    const parsed = parseScanTarget(target);
    if (!parsed.ok) {
      store.audit('target.rejected', { input: String(target).slice(0, 200), code: 'INVALID_TARGET', reason: parsed.reason });
      return res.status(400).json({ ok: false, error: 'INVALID_TARGET', detail: parsed.reason });
    }

    const vet = await vetTarget(parsed.host, { url: parsed.seeds[0] });
    if (!vet.ok) {
      store.audit('target.rejected', { input: String(target).slice(0, 200), code: vet.code, reason: vet.reason });
      return res.status(400).json({ ok: false, error: vet.code, detail: vet.reason });
    }
    if (vet.target) {
      return res.status(409).json({
        ok: false,
        error: 'TARGET_EXISTS',
        target: vet.target,
        seeds: parsed.seeds,
        port: parsed.port || null,
      });
    }

    let created;
    try {
      created = store.createTarget({
        apexDomain: vet.domain,
        wildcardScope: Boolean(wildcardScope),
        blacklistCidrs,
        defaultPorts: parsed.port,
      });
    } catch (err) {
      /* Two submissions can pass the existence check at the same time; the
         UNIQUE index is the real guard, so answer with the winner instead of 500. */
      if (!/UNIQUE|constraint/i.test(err.message)) throw err;
      const existing = store.getTargetByDomain(vet.domain);
      return res.status(409).json({
        ok: false,
        error: 'TARGET_EXISTS',
        target: existing,
        seeds: parsed.seeds,
        port: parsed.port || null,
      });
    }
    store.audit('target.created', { id: created.id, domain: created.apex_domain, port: parsed.port || null });
    broadcast('*', { type: 'target', data: created, ts: new Date().toISOString() });
    res.status(201).json({
      ok: true,
      target: created,
      dns: vet.addresses,
      warning: vet.warning,
      seeds: parsed.seeds,
      port: parsed.port || null,
    });
  })
);

/* -------------------------------- scans -------------------------------- */

app.post(
  '/api/scan/start',
  asyncRoute(async (req, res) => {
    const { targetId, target, options: rawOptions } = req.body || {};
    let record = null;

    const { options, errors } = normaliseScanOptions(rawOptions);
    if (errors.length) {
      return res.status(400).json({ ok: false, error: 'INVALID_OPTIONS', detail: errors.join('; '), errors });
    }

    if (targetId !== undefined) {
      record = store.getTarget(Number(targetId));
      if (!record) return res.status(404).json({ ok: false, error: 'TARGET_NOT_FOUND' });
    } else if (typeof target === 'string') {
      const parsed = parseScanTarget(target);
      if (!parsed.ok) {
        store.audit('scan.rejected', { input: target.slice(0, 200), code: 'INVALID_TARGET', reason: parsed.reason });
        return res.status(400).json({ ok: false, error: 'INVALID_TARGET', detail: parsed.reason });
      }
      const vet = await vetTarget(parsed.host, { url: parsed.seeds[0] });
      if (!vet.ok) {
        store.audit('scan.rejected', { input: target.slice(0, 200), code: vet.code, reason: vet.reason });
        return res.status(400).json({ ok: false, error: vet.code, detail: vet.reason });
      }
      record = vet.target || store.createTarget({ apexDomain: vet.domain, defaultPorts: parsed.port });
      options.seedUrls = [...new Set([...options.seedUrls, ...parsed.seeds])];
      if (parsed.port) {
        const ports = new Set(String(options.ports || '').split(',').map((p) => p.trim()).filter(Boolean));
        ports.add(parsed.port);
        options.ports = [...ports].join(',');
      }
    } else {
      return res.status(400).json({ ok: false, error: 'MISSING_TARGET' });
    }

    /* A target created as host:port remembers its port, so scanning it from the
       list probes the same service without re-typing the advanced field. */
    if (record?.default_ports) {
      const ports = new Set(String(options.ports || '').split(',').map((p) => p.trim()).filter(Boolean));
      for (const port of String(record.default_ports).split(',')) {
        if (port.trim()) ports.add(port.trim());
      }
      options.ports = [...ports].join(',');
    }

    /* Skipping subfinder is only valid once the target has been resolved: a URL
       target contributes its own seeds, and the old check ran before that merge,
       so "skip subfinder" + a full URL was rejected as if no seeds existed. */
    if (options.skipStages.includes('subfinder') && !options.seedUrls.length) {
      return res.status(400).json({
        ok: false,
        error: 'INVALID_OPTIONS',
        detail: 'seedUrls: required when subfinder is skipped (nothing else would seed the pipeline)',
        errors: ['seedUrls: required when subfinder is skipped'],
      });
    }

    // Re-vet against live DNS at execution time (scope can rot).
    const vet = await vetTarget(record.apex_domain, { targetRecord: record });
    if (!vet.ok) {
      store.audit('scan.rejected', { target: record.apex_domain, code: vet.code, reason: vet.reason });
      return res.status(400).json({ ok: false, error: vet.code, detail: vet.reason });
    }

    try {
      /* Seeds must sit inside the same apex the target was vetted for. */
      for (const seed of options.seedUrls) {
        let host = '';
        try {
          host = new URL(seed).hostname;
        } catch (_) {
          continue; // already validated by normaliseScanOptions
        }
        const check = validateDiscoveredHost(host, record.apex_domain);
        if (!check.ok) {
          return res.status(400).json({ ok: false, error: 'SEED_OUT_OF_SCOPE', detail: `${host}: ${check.reason}` });
        }
        /* An imported program list is authoritative for seeds too. Checking only
           the apex grammar let a seed on a sibling subdomain through, and httpx
           probed it before the URL gate ran. */
        const imported = scopeTargets.allows(seed);
        if (!imported.ok) {
          store.audit('scan.rejected', { target: record.apex_domain, seed, code: 'NOT_IN_IMPORTED_SCOPE' });
          return res.status(400).json({
            ok: false,
            error: 'NOT_IN_IMPORTED_SCOPE',
            detail: `${host}: ${imported.reason}`,
          });
        }
      }

      const started = await startScan(record, options);
      res.status(202).json({ ok: true, ...started, target: record.apex_domain });
    } catch (err) {
      if (err.code === 'TOO_MANY_SCANS') {
        return res.status(429).json({ ok: false, error: err.code, detail: err.message });
      }
      throw err;
    }
  })
);

/**
 * Why did these scans fail, and which are worth retrying?
 *
 * `status: failed` on its own cannot answer either question. This classifies
 * every failed/killed run from the evidence it already recorded (stage
 * diagnoses, timeout/kill flags) and returns a reason table plus a per-scan
 * verdict. `unknown` is a legitimate answer and is never forced into a category.
 */
/**
 * Reusable authenticated scan profiles.
 *
 * The password is accepted on PUT and never returned by any route: `describe()`
 * exposes `hasSecret`, not the secret. The file is gitignored.
 */
app.get('/api/auth/profiles', (req, res) => {
  res.json({ ok: true, profiles: authProfile.list() });
});

app.put('/api/auth/profiles/:name', (req, res) => {
  try {
    const saved = authProfile.put({ ...(req.body || {}), name: req.params.name });
    store.audit('auth.profile.saved', { name: saved.name, host: saved.host, username: saved.username });
    res.json({ ok: true, profile: saved });
  } catch (err) {
    res.status(400).json({ ok: false, error: err.code || 'INVALID_PROFILE', detail: String(err.message || err) });
  }
});

app.delete('/api/auth/profiles/:name', (req, res) => {
  const removed = authProfile.remove(req.params.name);
  if (!removed) return res.status(404).json({ ok: false, error: 'PROFILE_NOT_FOUND' });
  store.audit('auth.profile.removed', { name: String(req.params.name) });
  res.json({ ok: true, removed: req.params.name });
});

/** Is the stored session for this profile still authenticated? */
app.post('/api/auth/profiles/:name/verify', asyncRoute(async (req, res) => {
  const profile = authProfile.get(req.params.name);
  if (!profile) return res.status(404).json({ ok: false, error: 'PROFILE_NOT_FOUND' });
  const entry = browserSession.get(profile.host);
  const headers = entry ? browserSession.scannerHeaders(entry) : [];
  const headerMap = {};
  for (const line of headers) {
    const idx = String(line).indexOf(':');
    if (idx > 0) headerMap[String(line).slice(0, idx).trim()] = String(line).slice(idx + 1).trim();
  }
  const verdict = await authProfile.verify(profile, {
    verifyUrl: req.body?.verifyUrl || profile.verifyUrl,
    http: async (url) => {
      const r = await fetch(url, { headers: headerMap, redirect: 'manual' });
      const body = await r.text().catch(() => '');
      return { ok: true, status: r.status, location: r.headers.get('location') || '', body: body.slice(0, 4000) };
    },
  });
  res.json({ ok: true, profile: profile.name, ...verdict });
}));

app.get('/api/scans/failures', (req, res) => {
  const limit = queryLimit(req.query.limit, 200, 1000);
  const scans = store.listScans(limit).filter((s) => ['failed', 'killed'].includes(String(s.status)));
  const rows = scans.map((scan) => {
    const diagnoses = (() => {
      try { return store.diagnosesForScan(scan.id).map((d) => String(d.line || d.detail || '')); } catch (_) { return []; }
    })();
    /* A scan that failed before any stage reported a diagnosis has its reason on
       the stderr stream instead. Without this the classifier answered "no
       diagnosis or stderr recorded" for an init-time proxy failure whose cause
       was sitting in scan_events. */
    const stderr = (() => {
      try {
        return store.failureEvidenceForScan(scan.id)
          .filter((e) => e.stream === 'stderr')
          .map((e) => String(e.line || ''));
      } catch (_) { return []; }
    })();
    const verdict = scanFailure.classify({
      status: scan.status,
      timedOut: Boolean(scan.timed_out),
      wasKilled: String(scan.status) === 'killed',
      diagnoses,
      stderr,
    });
    return {
      scanId: scan.id,
      targetId: scan.target_id,
      status: scan.status,
      startedAt: scan.started_at,
      finishedAt: scan.finished_at,
      ...verdict,
    };
  });
  res.json({ ok: true, ...scanFailure.tally(rows), scans: rows });
});

app.get('/api/scans', (req, res) => {
  res.json({
    ok: true,
    scans: store.listScans(queryLimit(req.query.limit, 50, 1000)),
    active: [...activeScans.values()].filter((s) => s.status === 'running').map((s) => ({
      scanId: s.id,
      target: s.apex,
      stage: s.stage,
      pid: s.pid,
      status: s.status,
    })),
  });
});

/**
 * What a resume of this scan would do, without doing it.
 *
 * The plan is computed from the recorded stage states, not from the files on
 * disk - a truncated artifact from a killed stage must not be reused, and the
 * only record of "this stage finished" is its status row.
 */
app.get('/api/scans/:id/resume-plan', (req, res) => {
  const scan = store.getScan(req.params.id);
  if (!scan) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
  if (!resume.resumable(scan)) {
    return res.status(409).json({
      ok: false,
      error: 'NOT_RESUMABLE',
      detail: `a ${scan.status} scan has no partial work to reuse`,
    });
  }
  const events = store.getEvents(req.params.id, 8000)
    .filter((e) => e.stage)
    .map((e) => ({ stage: e.stage, status: e.stream === 'stderr' ? 'failed' : (e.status || 'completed') }));
  const plan = resume.plan({ scanId: scan.id, logDir: LOG_DIR, events, from: String(req.query.from || '') });
  res.json({ ok: true, scan: scan.id, status: scan.status, plan });
});

/**
 * Retry a failed scan, but only when the cause is transient.
 *
 * A missing binary, an out-of-scope host or a TLS name mismatch will fail
 * identically on every attempt. Re-running those burns the operator's budget
 * and buries the real problem behind a second identical failure, so the route
 * refuses them with the remedy instead. `force: true` is the explicit override
 * and is audited.
 */
app.post('/api/scans/:id/retry', asyncRoute(async (req, res) => {
  const scan = store.getScan(req.params.id);
  if (!scan) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
  if (!['failed', 'killed'].includes(String(scan.status))) {
    return res.status(409).json({ ok: false, error: 'NOT_RETRYABLE', detail: `a ${scan.status} scan is not a failure` });
  }
  const diagnoses = (() => {
      try { return store.diagnosesForScan(scan.id).map((d) => String(d.line || d.detail || '')); } catch (_) { return []; }
    })();
    /* Same as the list route: an init-time failure only explains itself on stderr,
       and the retry decision (transient proxy timeout vs permanent misconfig)
       depends on actually reading it. */
    const stderr = (() => {
      try {
        return store.failureEvidenceForScan(scan.id)
          .filter((e) => e.stream === 'stderr')
          .map((e) => String(e.line || ''));
      } catch (_) { return []; }
    })();
    const verdict = scanFailure.classify({
      status: scan.status,
      timedOut: Boolean(scan.timed_out),
      wasKilled: String(scan.status) === 'killed',
      diagnoses,
      stderr,
    });
  const force = req.body?.force === true;
  if (!verdict.retryable && !force) {
    return res.status(409).json({
      ok: false,
      error: 'PERMANENT_FAILURE',
      reason: verdict.code,
      label: verdict.label,
      remedy: verdict.remedy,
      detail: 'this cause will fail identically on every attempt; fix it first, or send force:true to override',
    });
  }

  const target = store.getTarget(scan.target_id);
  if (!target) return res.status(404).json({ ok: false, error: 'TARGET_NOT_FOUND' });

  let options = {};
  try { options = JSON.parse(scan.options_json || '{}') || {}; } catch (_) { options = {}; }

  store.audit('scan.retry', {
    scanId: scan.id,
    targetId: scan.target_id,
    reason: verdict.code,
    retryable: verdict.retryable,
    forced: force,
  });

  /* Reuse the normal start path so a retry obeys the same scope guard, budget
       and stage wiring as a first run. A bespoke retry path would drift.
       startScan returns { scanId, status } and THROWS on a refusal (e.g.
       TOO_MANY_SCANS), so the failure is translated into a JSON response here. */
    try {
      const started = await startScan(target, options);
      const scanId = started.scanId || started.id;
      res.status(202).json({ ok: true, retryOf: scan.id, reason: verdict.code, forced: force, scanId, status: started.status || 'running' });
    } catch (err) {
      res.status(err.code === 'TOO_MANY_SCANS' ? 429 : 409).json({
        ok: false,
        error: err.code || 'RETRY_FAILED',
        detail: String(err.message || err),
      });
    }
  }));

app.get('/api/scans/:id', (req, res) => {
  const scan = store.getScan(req.params.id);
  if (!scan) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
  const live = activeScans.get(req.params.id);
  res.json({
    ok: true,
    scan,
    live: live ? { stage: live.stage, pid: live.pid, running: Boolean(live.child) } : null,
    diagnoses: live?.diagnoses || [],
    events: store.getEvents(req.params.id, 2000),
  });
});

/**
 * Emergency stop. Body: { scanId?: string, all?: boolean }.
 * Aggressively terminates the whole process tree (grandchildren included).
 */
app.post('/api/scan/kill', (req, res) => {
  const { scanId, all = false } = req.body || {};
  const results = [];

  const victims = all
    ? [...activeScans.values()].filter((s) => s.status === 'running')
    : scanId
      ? [activeScans.get(scanId)].filter(Boolean)
      : [];

  if (!victims.length) {
    return res.status(404).json({
      ok: false,
      error: 'NO_ACTIVE_SCAN',
      detail: all ? 'nothing is running' : `scan ${scanId || '(none)'} is not active`,
    });
  }

  for (const scan of victims) {
    scan.killed = true;
    scan.killedBy = 'operator';
    const targets = new Set();
    if (scan.pid) targets.add(scan.pid);
    if (scan.child?.pid) targets.add(scan.child.pid);

    let killed = false;
    for (const pid of targets) killed = killTree(pid) || killed;

    store.finishScan(scan.id, 'killed', scan.stage, 'operator');
    store.audit('scan.kill', { scanId: scan.id, pids: [...targets], killed });
    broadcast(scan.id, {
      type: 'killed',
      scanId: scan.id,
      data: `[nexus] emergency stop - process tree terminated by operator`,
      ts: new Date().toISOString(),
    });
    results.push({ scanId: scan.id, pids: [...targets], killed });
  }

  res.json({ ok: true, stopped: results });
});

/* ------------------------------- findings ------------------------------- */

const SEVERITIES = new Set(['Critical', 'High', 'Med', 'Low']);

/**
 * Raw proof is a JSON blob written by the nuclei parser. Older rows only carry
 * {template, endpoint, matcher, extracted}; newer ones also carry description,
 * remediation, tags and references. Never let a malformed blob 500 the API.
 */
function parseProof(raw) {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(String(raw));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch (_) {
    return null;
  }
}

/**
 * Remediation is the part a report is judged on, so never answer "n/a".
 * nuclei templates often ship `info.remediation`; when they do not, this table
 * maps the template name/tags to the fix an operator should apply.
 */
const REMEDIATION_RULES = [
  {
    id: 'headers',
    test: /missing.*(header|hsts|csp)|security-?headers|strict-transport|x-frame|x-content-type|referrer-policy|permissions-policy/i,
    summary: 'Add the missing security headers at the edge or in the application.',
    steps: [
      'Send Strict-Transport-Security: max-age=31536000; includeSubDomains (HTTPS only).',
      'Add Content-Security-Policy, X-Content-Type-Options: nosniff, X-Frame-Options: DENY or frame-ancestors, and Referrer-Policy.',
      'Verify with curl -sI https://<host> and re-run the template.',
    ],
    references: ['https://owasp.org/www-project-secure-headers/'],
  },
  {
    id: 'cookies',
    test: /cookie|httponly|samesite/i,
    summary: 'Harden session cookies so script or third parties cannot read or replay them.',
    steps: [
      'Set HttpOnly and Secure on every session cookie.',
      'Set SameSite=Lax or Strict unless a documented cross-site flow needs None.',
      'Rotate the session identifier after login and on privilege change.',
    ],
    references: ['https://owasp.org/www-community/controls/SecureCookieAttribute'],
  },
  {
    id: 'tls',
    test: /tls|ssl|certificate|cipher|hsts|expired/i,
    summary: 'Fix the TLS configuration on the endpoint.',
    steps: [
      'Enable TLS 1.2+ only and disable CBC/RC4/3DES suites.',
      'Renew or reissue the certificate and serve the full chain.',
      'Confirm with openssl s_client or testssl.sh before closing.',
    ],
    references: ['https://owasp.org/www-project-top-ten/2017/A3_2017-Sensitive_Data_Exposure'],
  },
  {
    id: 'default-login',
    test: /default-?login|default-?password|default-?credential|admin-?login/i,
    summary: 'Remove or rotate default credentials immediately.',
    steps: [
      'Disable the default account or force a password change on first use.',
      'Enforce MFA on administrative interfaces.',
      'Restrict the login page to trusted networks where possible.',
    ],
    references: ['https://owasp.org/www-project-top-ten/2017/A2_2017-Broken_Authentication'],
  },
  {
    id: 'exposure',
    test: /exposure|\.git|\.env|backup|config-?file|swagger|actuator|phpinfo|directory-?listing/i,
    summary: 'Remove the exposed file or endpoint from the web root.',
    steps: [
      'Block the path at the reverse proxy and delete the artifact from the deploy.',
      'Rotate every secret that the file contained (keys, tokens, database passwords).',
      'Review access logs for prior retrieval of the same path.',
    ],
    references: ['https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration'],
  },
  {
    id: 'takeover',
    test: /takeover|dangling|unclaimed|subdomain-?takeover/i,
    summary: 'Reclaim or remove the dangling DNS record before someone else does.',
    steps: [
      'Delete the CNAME/A record that points at the unclaimed resource.',
      'If the service is still needed, claim the resource in the provider account.',
      'Add the subdomain to the takeover monitor so a future dangling record is caught.',
    ],
    references: ['https://owasp.org/www-community/attacks/Subdomain_takeover'],
  },
  {
    id: 'version',
    test: /version|banner|tech-?detect|server-?header|x-powered-by/i,
    summary: 'Suppress version disclosure so attackers cannot map the exact build.',
    steps: [
      'Remove or genericise the Server and X-Powered-By headers at the proxy.',
      'Disable verbose error pages in production.',
      'Track the real version internally through your patch inventory.',
    ],
    references: ['https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration'],
  },
  {
    id: 'cve',
    test: /\bcve-\d{4}-\d+|cve\b/i,
    summary: 'Patch the affected component to a version outside the vulnerable range.',
    steps: [
      'Identify the exact product and version from the response.',
      'Apply the vendor advisory patch or upgrade to the fixed release.',
      'If patching is not possible, add a virtual patch/WAF rule and record the exception.',
    ],
    references: ['https://nvd.nist.gov/'],
  },
  {
    id: 'xss',
    test: /xss|cross-site-scripting|reflected|stored/i,
    summary: 'Encode output and validate input on the affected parameter.',
    steps: [
      'Context-encode every reflected value (HTML, attribute, JS, URL).',
      'Add a Content-Security-Policy as defence in depth.',
      'Re-test the exact payload and a benign baseline after the fix.',
    ],
    references: ['https://owasp.org/www-community/attacks/xss/'],
  },
  {
    id: 'sqli',
    test: /sql-?injection|sqli/i,
    summary: 'Replace string-built queries with parameterised statements.',
    steps: [
      'Use prepared statements or an ORM for every user-controlled value.',
      'Apply least-privilege database accounts.',
      'Re-test with the original payload and confirm it is inert.',
    ],
    references: ['https://owasp.org/www-community/attacks/SQL_Injection'],
  },
  {
    id: 'traversal',
    test: /lfi|path-?traversal|file-?inclusion|directory-?traversal/i,
    summary: 'Stop user input from selecting filesystem paths.',
    steps: [
      'Map request values to a fixed allow-list of file identifiers.',
      'Canonicalise and reject paths containing .. or absolute prefixes.',
      'Run the service with the least filesystem privilege it needs.',
    ],
    references: ['https://owasp.org/www-community/attacks/Path_Traversal'],
  },
  {
    id: 'cors',
    test: /cors|access-control-allow-origin/i,
    summary: 'Restrict CORS to the origins that actually need it.',
    steps: [
      'Replace wildcard or reflected origins with an explicit allow-list.',
      'Do not combine Access-Control-Allow-Credentials with a wildcard origin.',
      'Re-test with a foreign Origin header.',
    ],
    references: ['https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny'],
  },
];

function recommendFor(finding, proof) {
  if (proof && typeof proof.remediation === 'string' && proof.remediation.trim()) {
    return {
      source: 'template',
      summary: proof.remediation.trim(),
      steps: [],
      references: proof.reference ? [].concat(proof.reference).filter(Boolean).slice(0, 4) : [],
    };
  }

  const haystack = [
    finding?.title,
    proof?.template,
    Array.isArray(proof?.tags) ? proof.tags.join(' ') : proof?.tags,
  ].filter(Boolean).join(' ');

  const rule = REMEDIATION_RULES.find((candidate) => candidate.test.test(haystack));
  if (rule) {
    return { source: 'nexus', id: rule.id, summary: rule.summary, steps: rule.steps, references: rule.references };
  }

  const severity = String(finding?.severity || 'Low');
  return {
    source: 'nexus',
    id: 'generic',
    summary:
      severity === 'Critical' || severity === 'High'
        ? 'Confirm the finding manually, then remediate at the layer that produced it and re-scan to prove the fix.'
        : 'Treat this as hardening: confirm it manually and fix it in the next maintenance window.',
    steps: [
      'Reproduce the match with the stored endpoint and matcher.',
      'Apply the vendor or framework guidance for this component.',
      'Re-run the template after the change and mark the finding verified.',
    ],
    references: [],
  };
}

/* The finding report for one finding. JSON by default; ?format=md downloads the
   Markdown the CLI writes.

   ?profile=canonical|longform   canonical is the nine-section submission form.
                                 longform is the narrative writeup: context,
                                 recon, chain hop by hop, what did not work,
                                 timeline. Same evidence, different shape.
   ?images=a.png,b.png|JSON      screenshot manifest (paths or {path,caption,step}).
                                 A path that does not exist renders as a TODO
                                 row, never a broken image.
   ?chain=JSON&attempts=JSON     attack-chain hops / ruled-out attempts, inline
                                 JSON (the CLI reads sidecar files instead).

   Everything is optional. The endpoint stays additive: an old client that sends
   nothing gets exactly the nine sections it always got. */
app.get('/api/findings/:id/template', asyncRoute(async (req, res) => {
  const findingId = parsePositiveInt(req.params.id);
  if (findingId === null) return res.status(400).json({ ok: false, error: 'INVALID_FINDING_ID' });
  const finding = store.getFinding(findingId);
  if (!finding) return res.status(404).json({ ok: false, error: 'NOT_FOUND' });
  const target = finding.target_id ? store.getTarget(finding.target_id) : null;
  const scan = finding.scan_id ? store.getScan(finding.scan_id) : null;
  let cve = null;
  const cveId = String(finding.template_id || '');
  if (/^CVE-\d{4}-\d{4,}$/i.test(cveId)) {
    try {
      const row = await cveCatalog.lookup(cveId.toUpperCase());
      if (row && row.ok) cve = row.row || row;
    } catch (_) { /* render without it */ }
  }

  /* Inline JSON query parameters are a convenience for the panel; a wrong value
       is a 400 that says which parameter, never a silently ignored string. The
       sentinel is returned instead of thrown so the route keeps one exit shape. */
    const INVALID = Symbol('invalid');
    const inlineJson = (name, fallback) => {
      const raw = req.query[name];
      if (raw === undefined || raw === '') return fallback;
      if (typeof raw !== 'string') return INVALID;
      try {
        return JSON.parse(raw);
      } catch (_) {
        return INVALID;
      }
    };

    const imagesRaw = req.query.images;
    let images = [];
    if (Array.isArray(imagesRaw)) {
      images = imagesRaw.map(String);
    } else if (typeof imagesRaw === 'string' && imagesRaw.trim()) {
      const text = imagesRaw.trim();
      images = text.startsWith('[') || text.startsWith('{') ? inlineJson('images', []) : text.split(',').map((p) => p.trim()).filter(Boolean);
    }

    const chain = inlineJson('chain', []);
    const attempts = inlineJson('attempts', []);
    const timeline = inlineJson('timeline', {});
    const bad = [
      ['images', images], ['chain', chain], ['attempts', attempts], ['timeline', timeline],
    ].filter(([, value]) => value === INVALID).map(([name]) => name);
    if (bad.length) {
      return res.status(400).json({
        ok: false,
        error: 'INVALID_JSON_PARAMETER',
        detail: `not valid JSON: ${bad.map((n) => `?${n}`).join(', ')}`,
      });
    }

    const doc = reportTemplate.renderFinding({
      finding,
      target,
      scan,
      cve,
      profile: req.query.profile === 'longform' ? 'longform' : 'canonical',
      images: Array.isArray(images) ? images : [],
      chain,
      attempts,
      timeline,
      author: typeof req.query.author === 'string' ? req.query.author : null,
      program: typeof req.query.program === 'string' ? { name: req.query.program } : null,
    });
  if (req.query.format === 'md') {
    res.type('text/markdown').send(doc.markdown);
    return;
  }
  res.json({ ok: true, markdown: doc.markdown, meta: doc.meta, sections: doc.sections, profile: doc.profile });
}));

app.get('/api/findings/:id', (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) {
    return res.status(400).json({ ok: false, error: 'INVALID_FINDING_ID' });
  }
  const finding = store.getFinding(id);
  if (!finding) return res.status(404).json({ ok: false, error: 'FINDING_NOT_FOUND' });

  const target = store.getTarget(finding.target_id);
  const proof = parseProof(finding.raw_proof);
  res.json({
    ok: true,
    finding: { ...finding, apex_domain: target?.apex_domain || null },
    proof,
    recommendation: recommendFor(finding, proof),
  });
});

/**
 * Assets for a target, and what changed.
 *
 * `?scan=<id>` returns what that scan saw and what it saw for the first time -
 * the delta that makes continuous monitoring useful rather than a second full
 * report. Without a scan id it returns the whole inventory.
 */
app.get('/api/assets', (req, res) => {
  const targetId = Number(req.query.targetId);
  if (!Number.isInteger(targetId) || targetId < 1) {
    return res.status(400).json({ ok: false, error: 'INVALID_TARGET_ID' });
  }
  if (!store.getTarget(targetId)) return res.status(404).json({ ok: false, error: 'TARGET_NOT_FOUND' });
  const scanId = typeof req.query.scan === 'string' && req.query.scan ? req.query.scan : '';
  if (scanId) {
    const delta = store.assetDelta(targetId, scanId);
    return res.json({
      ok: true,
      scanId,
      counts: store.assetCounts(targetId),
      added: delta.added,
      seen: delta.seen.length,
      /* `added` is the part worth reading: assets this scan discovered that no
         earlier scan had. `seen` is the full set it touched. */
      addedCount: delta.added.length,
    });
  }
  const assets = store.assetsForTarget(targetId);
  res.json({ ok: true, assets, counts: store.assetCounts(targetId) });
});

app.get('/api/findings', (req, res) => {
  let targetId = null;
  if (req.query.targetId !== undefined && req.query.targetId !== '') {
    targetId = Number(req.query.targetId);
    if (!Number.isInteger(targetId) || targetId < 1) {
      return res.status(400).json({ ok: false, error: 'INVALID_TARGET_ID' });
    }
  }
  /* `?closed=1` is the opt-in for reviewing what triage closed and why. The
     default excludes it: a row the tool already judged unpayable is not a
     finding the operator needs to read. */
  const includeClosed = req.query.closed === '1' || req.query.closed === 'true';
  const findings = targetId
    ? store.findingsForTarget(targetId, { includeClosed })
    : store.listFindings(queryLimit(req.query.limit, 200, 5000));
  res.json({
    ok: true,
    findings,
    closedCount: store.closedCount(targetId),
    counts: store.severityCounts(),
    proofCounts: store.proofCounts(targetId),
  });
});

app.post('/api/findings', (req, res) => {
  const { targetId, severity, title, endpoint, verified = false, rawProof = '' } = req.body || {};

  const target = store.getTarget(Number(targetId));
  if (!target) return res.status(404).json({ ok: false, error: 'TARGET_NOT_FOUND' });
  if (!SEVERITIES.has(severity)) return res.status(400).json({ ok: false, error: 'INVALID_SEVERITY' });
  if (!title || typeof title !== 'string') return res.status(400).json({ ok: false, error: 'MISSING_TITLE' });
  if (!endpoint || typeof endpoint !== 'string') return res.status(400).json({ ok: false, error: 'MISSING_ENDPOINT' });

  // Evidence is sanitised before it ever touches the database.
  const { text: proof, hits } = redact(String(rawProof).slice(0, 65536));
  const remote = typeof endpoint === 'string' && endpoint.length <= 2048 ? endpoint : '';

  const finding = store.addFinding({
    targetId: target.id,
    severity,
    title,
    endpoint: remote,
    verified: Boolean(verified),
    rawProof: proof,
  });

  store.audit('finding.created', { id: finding.id, target: target.apex_domain, severity, redacted: hits });
  broadcast('*', { type: 'finding', data: finding, ts: new Date().toISOString() });
  res.status(201).json({ ok: true, finding, redacted: hits });
});

/* ------------------------------ review queue ----------------------------- *
 * Two independent human decisions, never one:
 *   technical_assessment  - is the finding technically real?
 *   reporting_disposition - does it belong in a report?
 * "Real but excluded" must never be recorded as a false positive, and no
 * lifecycle or triage inference is allowed to write either column.
 * ------------------------------------------------------------------------ */
const ASSESSMENTS = ['unreviewed', 'confirmed', 'refuted', 'inconclusive'];
const DISPOSITIONS = ['not_assessed', 'eligible', 'excluded', 'duplicate', 'informational'];

/* The reason is a label, not a note: the same strings are what a later
   precision table groups by. Free text stays in `reason`, the code stays
   machine-readable in the same field as `code: text`. */
/* One vocabulary, defined in lib/reason-codes.js. The route validates against
   it and the store persists the code as its own column, so a trend summary does
   not have to parse the free-text reason. */
const PROOF_REASONS = reasonCodes.CODES.map((row) => row.code);
const PROOF_TO_REVIEW = {
  verified: { technical_assessment: 'confirmed', reporting_disposition: 'eligible' },
  refuted: { technical_assessment: 'refuted', reporting_disposition: 'excluded' },
  untestable: { technical_assessment: 'inconclusive', reporting_disposition: 'not_assessed' },
  candidate: { technical_assessment: 'unreviewed', reporting_disposition: 'not_assessed' },
};

app.get('/api/reviews/queue', (req, res) => {
  const limit = queryLimit(req.query.limit, 200, 1000);
  /* Backward compatible: a caller that only sends `limit` still gets the first
     page. The Reviews page sends offset plus filters and reads `total` to draw
     the pager, so the count it shows is the match count, not the page size. */
  const offset = Math.max(0, Number(req.query.offset) || 0);
  const severity = ['Critical', 'High', 'Med', 'Low'].includes(String(req.query.severity || ''))
    ? String(req.query.severity) : null;
  const reason = ['closed', 'review'].includes(String(req.query.reason || ''))
    ? String(req.query.reason) : null;
  const search = req.query.q ? String(req.query.q).slice(0, 120) : null;
  /* `scope=all` is the label workbench: every unreviewed finding, not just the
     suppressed queue. `labelsOnly=1` keeps only rows that have an experiment,
     because a review without one cannot become a training label. */
  const scope = String(req.query.scope || '').toLowerCase() === 'all' ? 'all' : 'queue';
  const labelsOnly = req.query.labelsOnly === '1' || req.query.labelsOnly === 'true';
  const proof = proofGate.STATES.includes(String(req.query.proof || '').toLowerCase())
    ? String(req.query.proof).toLowerCase() : null;
  const { total, rows } = store.reviewQueuePage({ limit, offset, severity, reason, search, scope, labelsOnly, proofState: proof });
  res.json({
    ok: true,
    count: rows.length,
    total,
    offset,
    limit,
    scope,
    labelsOnly,
    hasMore: offset + rows.length < total,
    note: 'suppressed or inconclusive candidates for review - not reportable findings',
    proofCounts: store.proofCounts(),
    candidates: rows,
  });
});

app.get('/api/findings/:id/reviews', (req, res) => {
  const findingId = parsePositiveInt(req.params.id);
  if (findingId === null) return res.status(400).json({ ok: false, error: 'INVALID_FINDING_ID' });
  const finding = store.getFinding(findingId);
  if (!finding) return res.status(404).json({ ok: false, error: 'FINDING_NOT_FOUND' });
  const limit = queryLimit(req.query.limit, 20, 200);
  res.json({ ok: true, history: store.reviewsFor(finding.id, limit) });
});

app.patch('/api/findings/:id/review', (req, res) => {
  const body = req.body || {};
  const finding = store.getFinding(Number(req.params.id));
  if (!finding) return res.status(404).json({ ok: false, error: 'FINDING_NOT_FOUND' });

  const assessment = String(body.technical_assessment || '').toLowerCase();
  if (!ASSESSMENTS.includes(assessment)) {
    return res.status(400).json({ ok: false, error: 'INVALID_ASSESSMENT', detail: `one of ${ASSESSMENTS.join(', ')}` });
  }
  const disposition = body.reporting_disposition === undefined || body.reporting_disposition === null
    ? 'not_assessed'
    : String(body.reporting_disposition).toLowerCase();
  if (!DISPOSITIONS.includes(disposition)) {
    return res.status(400).json({ ok: false, error: 'INVALID_DISPOSITION', detail: `one of ${DISPOSITIONS.join(', ')}` });
  }
  const reason = body.reason ? String(body.reason).trim().slice(0, 2000) : '';
  const reasonCode = reasonCodes.normalize(body.reason_code);
  if (!reasonCodes.isKnown(reasonCode)) {
    return res.status(400).json({ ok: false, error: 'INVALID_REASON_CODE', detail: `one of ${PROOF_REASONS.join(', ')}` });
  }
  if (reasonCode === 'other' && !reason) {
    return res.status(400).json({ ok: false, error: 'REASON_REQUIRED', detail: 'reason_code=other needs a note' });
  }
  /* A refutation or an exclusion without a reason is a label with no evidence:
     the next person cannot replay the decision, which is the point of P1. A
     structured code satisfies that requirement; the note explains it. */
  if ((assessment === 'refuted' || disposition === 'excluded' || disposition === 'duplicate') && !reason && !reasonCode) {
    return res.status(400).json({ ok: false, error: 'REASON_REQUIRED', detail: 'refuted/excluded/duplicate needs a reason code or note' });
  }
  const evidenceRefs = Array.isArray(body.evidence_refs)
    ? body.evidence_refs.slice(0, 20).map((ref) => String(ref).slice(0, 300))
    : null;

  /* The detailed form is a second door to the same verdict; it must obey the
     same control contract as the one-button path. */
  if (assessment === 'confirmed' && disposition === 'eligible'
      && !store.hasControlEvidence(finding.id)
      && !/manual-confirmation/i.test(reason)) {
    return res.status(400).json({
      ok: false,
      error: 'CONTROL_REQUIRED',
      detail: 'verified + eligible needs a linked experiment with a control_ref, or a reason containing manual-confirmation',
    });
  }

  try {
    const updated = store.setReview(finding.id, {
      technical_assessment: assessment,
      reporting_disposition: disposition,
      reason,
      reason_code: reasonCode,
      reviewer: body.reviewer || 'operator',
      evidence_refs: evidenceRefs,
      detector_version: body.detector_version || null,
    });
    store.audit('finding.review', {
      id: finding.id,
      technical_assessment: assessment,
      reporting_disposition: disposition,
      reason_code: reasonCode,
      reviewer: String(body.reviewer || 'operator').slice(0, 80),
    });
    res.json({
      ok: true,
      finding: updated,
      history: store.reviewsFor(finding.id, 20),
    });
  } catch (err) {
    const code = err.code === 'NOT_FOUND' ? 404 : 400;
    res.status(code).json({ ok: false, error: err.code || 'REVIEW_FAILED', detail: err.message });
  }
});

/* Shared by single and bulk verdicts: validate the wire shape once, then write
   the same review row. The control contract lives here, not in the UI. */
function parseProofRequest(body = {}) {
  const state = String(body.state || '').toLowerCase();
  if (!proofGate.STATES.includes(state)) {
    return { ok: false, status: 400, error: 'INVALID_PROOF_STATE', detail: `one of ${proofGate.STATES.join(', ')}` };
  }
  const code = reasonCodes.normalize(body.reason_code);
  if (!reasonCodes.isKnown(code)) {
    return { ok: false, status: 400, error: 'INVALID_REASON_CODE', detail: `one of ${PROOF_REASONS.join(', ')}` };
  }
  /* References to local, redacted evidence. Bound the shape here so a caller
     cannot turn one verdict into a blob store; an absent list stays null. */
  const evidenceRefs = Array.isArray(body.evidence_refs)
    ? body.evidence_refs.slice(0, 20).map((ref) => String(ref).slice(0, 300))
    : null;
  const note = body.reason ? String(body.reason).trim().slice(0, 1900) : '';
  if ((state === 'refuted' || state === 'untestable') && !note && !code) {
    return { ok: false, status: 400, error: 'REASON_REQUIRED', detail: 'refuted/untestable needs a reason code or note' };
  }
  if (code === 'other' && !note) {
    return { ok: false, status: 400, error: 'REASON_REQUIRED', detail: 'reason_code=other needs a note' };
  }
  const disposition = body.disposition ? String(body.disposition).toLowerCase() : null;
  if (disposition && !DISPOSITIONS.includes(disposition)) {
    return { ok: false, status: 400, error: 'INVALID_DISPOSITION', detail: `one of ${DISPOSITIONS.join(', ')}` };
  }
  return {
    ok: true,
    state,
    code,
    note,
    evidenceRefs,
    disposition: state === 'verified' ? (disposition || 'eligible') : null,
    reason: [code, note].filter(Boolean).join(': ').slice(0, 2000),
    reviewer: body.reviewer || 'operator',
  };
}

function writeProof(finding, parsed) {
  const review = { ...PROOF_TO_REVIEW[parsed.state] };
  if (parsed.state === 'verified' && parsed.disposition) review.reporting_disposition = parsed.disposition;
  /* Only an eligible verification needs a control; informational/duplicate are
     real-but-not-payable and never become reportable. */
  if (parsed.state === 'verified' && review.reporting_disposition === 'eligible'
      && parsed.code !== 'manual-confirmation' && !store.hasControlEvidence(finding.id)) {
    const err = new Error('verified + eligible needs a linked experiment with a control_ref, or reason_code=manual-confirmation');
    err.code = 'CONTROL_REQUIRED';
    throw err;
  }
  /* A technical verdict becomes a training label only when an attempt backs it.
     A manual confirmation or an evidence-based refutation records a triage
     experiment; informational/duplicate rows stay out of the learner. */
  const needsTriageAttempt = !store.hasExperiment(finding.id)
    && (parsed.state === 'refuted'
      || (parsed.state === 'verified' && review.reporting_disposition === 'eligible' && parsed.code === 'manual-confirmation'));
  if (needsTriageAttempt) {
    store.addExperiment({
      scanId: finding.scan_id || null,
      targetId: finding.target_id,
      findingId: finding.id,
      stage: 'triage',
      detector: finding.template_id || 'manual-review',
      detectorVersion: 'triage/1',
      endpoint: finding.endpoint,
      outcome: parsed.state === 'verified' ? 'proven' : 'no-signal',
      reason: parsed.reason,
      baselineRef: 'triage:baseline',
      controlRef: parsed.state === 'refuted' ? `triage:${parsed.code || 'refutation'}` : 'manual-confirmation',
      evidence: {
        source: 'triage',
        state: parsed.state,
        reason_code: parsed.code || null,
        reviewer: parsed.reviewer,
      },
    });
  }
  return store.setReview(finding.id, {
    ...review,
    reason: parsed.reason,
    reason_code: parsed.code || null,
    evidence_refs: parsed.evidenceRefs,
    reviewer: parsed.reviewer,
  });
}

app.post('/api/findings/proof/batch', (req, res) => {
  const body = req.body || {};
  const ids = Array.isArray(body.ids) ? [...new Set(body.ids.map((id) => Number(id)))] : [];
  if (!ids.length || ids.length > 200 || ids.some((id) => !Number.isInteger(id) || id < 1)) {
    return res.status(400).json({ ok: false, error: 'INVALID_IDS', detail: 'ids must be 1-200 positive integers' });
  }
  const parsed = parseProofRequest(body);
  if (!parsed.ok) return res.status(parsed.status).json({ ok: false, error: parsed.error, detail: parsed.detail });

  const updated = [];
    const failed = [];
    /* Undo needs the BEFORE state, not just the ids. A batch that only records
       what it changed cannot be reverted: the previous assessment is gone. Capture
       it per row so a one-click revert restores exactly what was there. */
    const before = [];
    for (const id of ids) {
      const finding = store.getFinding(id);
      if (!finding) { failed.push({ id, error: 'FINDING_NOT_FOUND' }); continue; }
      try {
        const prior = {
          id,
          technical_assessment: finding.technical_assessment ?? null,
          reporting_disposition: finding.reporting_disposition ?? null,
          review_reason: finding.review_reason ?? null,
        };
        const row = writeProof(finding, parsed);
        updated.push({ id, state: row.proof_state });
        before.push(prior);
      } catch (err) {
        failed.push({ id, error: err.code || 'PROOF_FAILED' });
      }
    }
    const batchId = `batch_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
    store.audit('finding.proof.batch', {
      batchId,
      requested: ids.length,
      updated: updated.length,
      failed: failed.length,
      state: parsed.state,
      reason_code: parsed.code || null,
      before,
    });
    const status = updated.length ? 200 : (failed.length ? 400 : 200);
    res.status(status).json({
      ok: failed.length === 0,
      batchId,
      updated: updated.length,
      failed,
      state: parsed.state,
      undoable: before.length > 0,
      proofCounts: store.proofCounts(),
    });
  });

  /**
   * Revert one batch verdict.
   *
   * Reads the `before` snapshot the batch recorded and restores each row to it.
   * A row that has been reviewed AGAIN since the batch is skipped rather than
   * overwritten - undoing an old batch must not silently erase a newer decision.
   */
  app.post('/api/findings/proof/batch/:batchId/undo', (req, res) => {
    const batchId = String(req.params.batchId || '');
    if (!/^batch_[a-z0-9_]+$/i.test(batchId)) {
      return res.status(400).json({ ok: false, error: 'INVALID_BATCH_ID' });
    }
    const entries = store.listAudit(500) || [];
    const row = entries.find((e) => e.event === 'finding.proof.batch' && String(e.detail || '').includes(`"${batchId}"`));
    if (!row) return res.status(404).json({ ok: false, error: 'BATCH_NOT_FOUND', detail: 'no audit row for that batch (it may be older than the audit window)' });

    let detail;
    try { detail = JSON.parse(row.detail); } catch (_) { detail = null; }
    const before = Array.isArray(detail?.before) ? detail.before : [];
    if (!before.length) {
      return res.status(409).json({ ok: false, error: 'NOT_UNDOABLE', detail: 'that batch recorded no prior state' });
    }

    const restored = [];
    const skipped = [];
    for (const prior of before) {
      const finding = store.getFinding(Number(prior.id));
      if (!finding) { skipped.push({ id: prior.id, reason: 'FINDING_NOT_FOUND' }); continue; }
      /* Only revert rows still carrying the verdict THIS batch wrote. The
               batch recorded its target state; a row whose assessment has since moved
               to something else was reviewed again and must not be overwritten. */
            const expected = { verified: 'confirmed', refuted: 'refuted', untestable: 'inconclusive', candidate: 'unreviewed' }[String(detail.state || '')];
            const current = String(finding.technical_assessment || 'unreviewed').toLowerCase();
            if (expected && current !== expected) {
              skipped.push({ id: prior.id, reason: 'REVIEWED_AGAIN', current });
              continue;
            }
      try {
            /* setReview validates against an enum and has no "clear" path: a row that
               was unreviewed before the batch is restored to 'unreviewed', which is
               the assessment the schema uses for that state. */
            store.setReview(finding.id, {
              technical_assessment: prior.technical_assessment || 'unreviewed',
              reporting_disposition: prior.reporting_disposition || 'not_assessed',
              reason: prior.review_reason || `undo of ${batchId}`,
              reviewer: 'operator',
            });
            restored.push(prior.id);
          } catch (err) {
            skipped.push({ id: prior.id, reason: err.code || 'RESTORE_FAILED' });
          }
    }
    store.audit('finding.proof.batch.undo', { batchId, restored: restored.length, skipped });
    res.json({ ok: true, batchId, restored: restored.length, skipped, proofCounts: store.proofCounts() });
  });

/* The one-button verdict for the proof queue. It writes the same review row as
   the detailed form, so there is a single source of truth and one audit path. */
app.post('/api/findings/:id/proof', (req, res) => {
  const findingId = parsePositiveInt(req.params.id);
  if (findingId === null) return res.status(400).json({ ok: false, error: 'INVALID_FINDING_ID' });
  const finding = store.getFinding(findingId);
  if (!finding) return res.status(404).json({ ok: false, error: 'FINDING_NOT_FOUND' });

  const parsed = parseProofRequest(req.body || {});
  if (!parsed.ok) return res.status(parsed.status).json({ ok: false, error: parsed.error, detail: parsed.detail });

  try {
    const updated = writeProof(finding, parsed);
    store.audit('finding.proof', {
      id: finding.id,
      state: parsed.state,
      reason_code: parsed.code || null,
      reviewer: String(parsed.reviewer).slice(0, 80),
    });
    res.json({
      ok: true,
      finding: updated,
      state: updated.proof_state,
      reportable: proofGate.isReportable(updated),
      history: store.reviewsFor(finding.id, 20),
    });
  } catch (err) {
    const status = err.code === 'NOT_FOUND' ? 404 : 400;
    res.status(status).json({ ok: false, error: err.code || 'PROOF_FAILED', detail: err.message });
  }
});

/* Proof Lab: run one technique against the candidate's endpoint and attach the
   attempt to that candidate. The run does not create a new finding; it records
   what was sent, what came back, and which control was used. */
app.post('/api/proof/:id/run', asyncRoute(async (req, res) => {
  const findingId = parsePositiveInt(req.params.id);
  if (findingId === null) return res.status(400).json({ ok: false, error: 'INVALID_FINDING_ID' });
  const finding = store.getFinding(findingId);
  if (!finding) return res.status(404).json({ ok: false, error: 'FINDING_NOT_FOUND' });

  const body = req.body || {};
  const template = scriptRegistry.get(body.templateId || body.id);
  if (!template) return res.status(404).json({ ok: false, error: 'UNKNOWN_SCRIPT' });
  if (template.intrusive && body.confirm !== true) {
    return res.status(400).json({
      ok: false,
      error: 'CONFIRM_REQUIRED',
      detail: `${template.name} is intrusive. Read the template description and send confirm:true.`,
    });
  }

  let target;
  try {
    target = scriptEngine.normalizeTarget(finding.endpoint);
  } catch (err) {
    return res.status(400).json({ ok: false, error: 'INVALID_TARGET', detail: err.message });
  }
  const vet = await vetTarget(target.hostname);
  if (!vet.ok) return res.status(403).json({ ok: false, error: vet.code, detail: vet.reason });

  let roles;
  if (body.roles !== undefined && body.roles !== null && body.roles !== '') {
    try {
      const parsed = scriptRoles.parseRoles(body.roles);
      if (!parsed.size) throw new Error('roles: no identity found');
      roles = body.roles;
    } catch (err) {
      return res.status(400).json({ ok: false, error: 'INVALID_ROLES', detail: String(err.message || err).slice(0, 200) });
    }
  }

  const runId = newScriptRunId();
  const params = body.params && typeof body.params === 'object' ? body.params : {};
  const started = Date.now();
  let result;
  try {
    result = await scriptEngine.runScript(template.id, {
      target: target.toString(),
      params,
      maxRequests: Math.min(1000, Math.max(1, Number(body.maxRequests) || 120)),
      timeoutMs: Math.min(60_000, Math.max(1000, Number(body.timeoutMs) || 12_000)),
      runTimeoutMs: Math.min(300_000, Math.max(5000, Number(body.runTimeoutMs) || 120_000)),
      cookie: typeof body.cookie === 'string' ? body.cookie.slice(0, 4096) : '',
      headers: body.headers && typeof body.headers === 'object' ? body.headers : {},
      roles,
      delayMs: Math.min(5000, Math.max(0, Number(body.delayMs) || 0)),
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: 'RUN_FAILED', detail: String(err.message || err).slice(0, 300) });
  }

  const responses = Array.isArray(result.responses) ? result.responses : [];
  const findings = Array.isArray(result.findings) ? result.findings : [];
  const controls = Array.isArray(result.controls) ? result.controls : [];
  const blocked = responses.some((row) => row.blocked);
  const outcome = findings.length ? 'proven' : blocked ? 'filtered' : 'no-signal';
  const baseline = responses[0] || null;
  const test = responses[responses.length - 1] || null;
  /* Templates that call ctx.control produce a named control. For the rest the
     reviewer must use manual-confirmation; an absent control is not invented. */
  const controlRef = controls[0] || null;
  const diff = {
    baseline: baseline ? { status: baseline.status, url: baseline.url, blocked: baseline.blocked === true } : null,
    test: test ? { status: test.status, url: test.url, blocked: test.blocked === true } : null,
    controls,
    findings: findings.length,
    requests: result.requests || responses.length,
    blocked,
    outcome,
  };

  const experiment = store.addExperiment({
    scanId: finding.scan_id || null,
    targetId: finding.target_id,
    findingId: finding.id,
    stage: 'proof-lab',
    detector: `script:${template.id}`,
    detectorVersion: proofProvenance.proofIdentity(template),
    endpoint: finding.endpoint,
    param: findings[0]?.param || null,
    outcome,
    reason: controls.length ? 'control observed' : 'no control emitted by this template',
    evidence: {
      source: 'proof-lab',
      runId,
      templateId: template.id,
      params,
      diff,
      findings: findings.slice(0, 20),
      responses: responses.slice(-20),
      logs: (result.logs || []).slice(-50),
    },
    baselineRef: baseline ? `response:${baseline.status}:${baseline.url}` : null,
    testRef: findings.length ? `finding:${finding.id}` : (test ? `response:${test.status}:${test.url}` : null),
    controlRef,
    contentType: test?.contentType || null,
    timingMs: Date.now() - started,
    budget: { requests: result.requests || responses.length },
  });

  store.audit('proof.run', {
    findingId: finding.id,
    templateId: template.id,
    outcome,
    requests: result.requests || responses.length,
    findings: findings.length,
    control: controlRef,
  });

  res.json({
    ok: true,
    findingId: finding.id,
    runId,
    template: { id: template.id, name: template.name, intrusive: Boolean(template.intrusive) },
    diff,
    experiment: {
      id: experiment.id,
      outcome: experiment.outcome,
      baseline_ref: experiment.baseline_ref,
      test_ref: experiment.test_ref,
      control_ref: experiment.control_ref,
    },
    result: {
      findings,
      logs: (result.logs || []).slice(-200),
      requests: result.requests || responses.length,
      responses: responses.slice(-20),
      controls,
    },
  });
}));

/* ------------------------------------------------------------------ *
 * Research candidates, target traits and asset edges (read-only surface)
 *
 * These three stores exist so the tool can learn from two sources that are
 * NOT the scanner's own opinion: published research (candidates, gated behind a
 * fixture) and what a host has already demonstrated (traits, TTL-bounded).
 * Every route here is read-only or explicitly audited; none of them can mark a
 * finding confirmed.
 * ------------------------------------------------------------------ */

app.get('/api/research/candidates', (req, res) => {
  const rows = research.list();
  const status = String(req.query.status || '').trim();
  res.json({
    ok: true,
    count: rows.length,
    stats: research.counts(),
    // READ-ONLY: promotion happens through scripts/research.js, not HTTP, so a
    // web request can never move a lead past its fixture gate.
    candidates: status ? rows.filter((row) => row.status === status) : rows,
  });
});

/* The deterministic half of the intake policy: which false-positive classes the
   scan path actually evaluates. A taxonomy entry nobody runs is the state
   lib/fp-rules.js exists to end, so the count of ENFORCED rules is part of this
   answer rather than a separate screen. */
app.get('/api/research/rules', (req, res) => {
  const { rules: enforced, classes } = fpRules.counts();
  res.json({ ok: true, enforced, classes, rules: fpRules.list() });
});

/* What a host has demonstrated, and what was observed about asset relationships
   in one scan. Both are observations: neither can mark a finding confirmed. */
app.get('/api/scans/:id/graph', (req, res) => {
  const scan = store.getScan(String(req.params.id));
  if (!scan) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
  res.json({ ok: true, scan: scan.id, ...assetGraph.counts(store, scan.id), edges: store.edgesForScan(scan.id, queryLimit(req.query.limit, 200, 5000)) });
});

app.get('/api/research/candidates/:id', (req, res) => {
  const record = research.get(String(req.params.id));
  if (!record) return res.status(404).json({ ok: false, error: 'CANDIDATE_NOT_FOUND' });
  res.json({ ok: true, candidate: record });
});

/* What this host has already shown us, and whether it is still fresh. */
app.get('/api/traits', (req, res) => {
  const host = String(req.query.host || '').trim().toLowerCase();
  if (!host) return res.status(400).json({ ok: false, error: 'MISSING_HOST', detail: 'pass ?host=www.example' });
  const rows = store.traitsFor(host, { includeExpired: req.query.includeExpired === 'true' });
  res.json({
    ok: true,
    host,
    count: rows.length,
    // Expired rows are only visible with ?includeExpired=true; their presence
    // there is the audit trail, not a usable input.
    traits: rows,
  });
});

/* Graph edges for one scan, joined to the asset values. */
app.get('/api/scans/:id/edges', (req, res) => {
  const scan = store.getScan(String(req.params.id));
  if (!scan) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
  const edges = store.edgesForScan(scan.id, queryLimit(req.query.limit, 2000, 5000));
  res.json({ ok: true, scan: scan.id, count: edges.length, counts: store.edgeCounts(scan.id), edges });
});

/* Stale-proof re-verify queue: findings whose latest experiment was recorded
   under a superseded proof logic. Stale != false; it means re-verify before
   trusting it as a label. Read-only; sends nothing. */
app.get('/api/proof/stale', (req, res) => {
  const rows = store.findingExperimentRows();
  const stale = rows.filter((row) => proofProvenance.isStale({ detector: row.detector, detector_version: row.detector_version }));
  res.json({
    ok: true,
    count: stale.length,
    /* `has_control` and `reason` are what make this queue actionable instead of a
       list of ids. A stale row that already carries a control_ref only needs the
       template re-run to re-stamp its identity; one with no control needs a real
       control designed for it. Without the distinction the operator re-runs
       blind and cannot tell which case they are in. */
    rows: stale.map((row) => ({
      findingId: row.id,
      title: row.title,
      endpoint: row.endpoint,
      detector: row.detector,
      recorded_version: row.detector_version,
      current_version: proofProvenance.currentIdentity(row.detector),
      assessment: row.technical_assessment,
      proof_state: row.proof_state,
      has_control: store.hasControlEvidence(row.id),
      reason: store.hasControlEvidence(row.id)
        ? 'the proof logic changed since this ran; re-run to re-stamp the identity'
        : 'the proof logic changed AND this claim has no control; a re-run alone will not strengthen it',
    })),
  });
});

/* Reproduction export: package the finding + latest experiment into a replayable
   recipe (request, baseline/test/control, steps). Honest about what evidence was
   actually retained. Sends nothing. ?format=md returns markdown. */
app.get('/api/findings/:id/repro', (req, res) => {
  const id = parsePositiveInt(req.params.id);
  if (id === null) return res.status(400).json({ ok: false, error: 'INVALID_FINDING_ID' });
  const finding = store.getFinding(id);
  if (!finding) return res.status(404).json({ ok: false, error: 'FINDING_NOT_FOUND' });
  const experiment = store.latestExperiment(id);
  const repro = reproLib.buildRepro(finding, experiment);
  const markdown = reproLib.toMarkdown(repro);
  const format = String(req.query.format || 'json').toLowerCase();
  if (format === 'md' || format === 'markdown') {
    res.type('text/markdown').send(markdown);
    return;
  }
  res.json({ ok: true, ...repro, markdown });
});

app.get('/api/precision', (req, res) => {
  const rows = detectorPrecision.compute(store.trainingLabelRows());
  res.json({
    ok: true,
    minLabels: detectorPrecision.MIN_LABELS,
    threshold: detectorPrecision.DEMOTE_BELOW,
    demoted: rows.filter((row) => row.status === 'demote').map((row) => row.detector),
    rows,
  });
});

app.get('/api/proof/summary', (req, res) => {
  let targetId = null;
  if (req.query.targetId !== undefined && req.query.targetId !== '') {
    targetId = Number(req.query.targetId);
    if (!Number.isInteger(targetId) || targetId < 1) {
      return res.status(400).json({ ok: false, error: 'INVALID_TARGET_ID' });
    }
  }
  res.json({ ok: true, targetId, counts: store.proofCounts(targetId) });
});

/* ----------------------------- experiments ------------------------------- *
 * The attempt, not the finding: what was sent, with what version of the
 * detector, in which context, with what outcome. A reviewer reads this to
 * decide whether a claim is reproducible without re-running the scan.
 * ------------------------------------------------------------------------ */
app.get('/api/findings/:id/experiments', (req, res) => {
  const findingId = parsePositiveInt(req.params.id);
  if (findingId === null) return res.status(400).json({ ok: false, error: 'INVALID_FINDING_ID' });
  const finding = store.getFinding(findingId);
  if (!finding) return res.status(404).json({ ok: false, error: 'FINDING_NOT_FOUND' });
  const limit = queryLimit(req.query.limit, 50, 500);
  res.json({ ok: true, experiments: store.experimentsForFinding(finding.id, limit) });
});

/* The attack catalogue: detector id -> human name, severity, OWASP and CWE.
   One source for the console, the review queue and the exports, so a rule is
   never displayed under two names. */
app.get('/api/attack-names', (req, res) => {
  const families = attackNames.families();
  const scripts = scriptRegistry.list().map((template) => ({
    label: template.id,
    name: template.name,
    category: template.category,
    severity: template.severity,
  }));
  res.json({
    ok: true,
    count: families.length + scripts.length,
    families,
    scripts,
  });
});

app.get('/api/learning/metrics', (req, res) => {
  const days = queryLimit(req.query.days, 30, 365);
  /* The gate is part of the answer: "judged: 12" says nothing about whether a
     model can be trained. `gate.missing` names the diversity still missing, so
     an operator can see what reviewing more findings from the same host will
     not fix. `provenance` says how many saved verdicts never became labels and
     whether the attempt behind each one is recoverable - without it the gate
     reads as "review more", when the real blocker may be a missing link. */
  const corpus = store.learningCorpus();
  const training = ranking.labels(corpus);
  res.json({
    ok: true,
    ...store.learningMetrics(days),
    labels: training.length,
    gate: ranking.eligible(training),
    provenance: ranking.provenance(corpus),
    reasonCodes: store.reviewReasonCounts(days),
  });
});

app.get('/api/findings/:id/reconstruct', (req, res) => {
  const findingId = parsePositiveInt(req.params.id);
  if (findingId === null) return res.status(400).json({ ok: false, error: 'INVALID_FINDING_ID' });
  const doc = store.reconstructFinding(findingId);
  if (!doc) return res.status(404).json({ ok: false, error: 'FINDING_NOT_FOUND' });
  res.json({ ok: true, ...doc });
});

app.get('/api/scans/:id/experiments', (req, res) => {
  const scan = store.getScan(String(req.params.id));
  if (!scan) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
  const limit = queryLimit(req.query.limit, 500, 2000);
  res.json({ ok: true, experiments: store.experimentsForScan(scan.id, limit) });
});

/* Count lines and parameterised lines in a stage artifact without loading a
   2.16M-URL crawl into memory. Returns null when the file does not exist: a scan
   that produced no artifact has no record, which is not "zero URLs". */
function countArtifactLines(file) {
  return new Promise((resolve) => {
    if (!fs.existsSync(file)) return resolve(null);
    let total = 0;
    let parameterised = 0;
    let carry = '';
    const count = (line) => {
      if (!line.trim()) return;
      total += 1;
      if (line.includes('?')) parameterised += 1;
    };
    const stream = fs.createReadStream(file, { encoding: 'utf8' });
    stream.on('data', (chunk) => {
      /* Chunks split on byte boundaries, not lines: carry the tail into the next
         chunk or a 2M-URL crawl over-counts every split line. */
      const text = carry + chunk;
      const lines = text.split('\n');
      carry = lines.pop();
      for (const line of lines) count(line);
    });
    stream.on('error', () => resolve(null));
    stream.on('end', () => {
      count(carry);
      resolve({ file: path.basename(file), total, parameterised });
    });
  });
}

/* Coverage ledger: what this run reached, what it attempted, what each detector
   concluded, and what is still unknown. Every number is a count over experiment,
   finding and asset rows - there is no invented security score. */
function registryDetectorIds() {
  try {
    return require('./lib/scripts/registry').list().map((tpl) => tpl.id);
  } catch (_) {
    return null;
  }
}

function applicabilityFor(detectorIds) {
  try {
    return require('./lib/applicability').forAttempted(detectorIds || []);
  } catch (_) {
    return null;
  }
}

/* One JSON shape for both the candidates export and the MCP tool. The markdown
   appendix has its own table renderer, but the data must not diverge: this
   keeps the attempt/review split and the conflict flag in one place. */
function candidatesPayload(scanId, limit = 50) {
  const scan = store.getScan(String(scanId));
  if (!scan) return null;
  const target = store.getTarget(scan.target_id);
  const all = store.allFindingsForScan(scan.id);
  const reportable = proofGate.reportable(all);
  const withheld = all.filter((f) => !proofGate.isReportable(f));
  const experiments = store.experimentsForScan(scan.id, 5000);
  const byFinding = new Map();
  for (const exp of experiments) {
    if (!exp.finding_id) continue;
    const key = Number(exp.finding_id);
    if (!byFinding.has(key)) byFinding.set(key, []);
    byFinding.get(key).push(exp);
  }
  const rowOf = (f) => {
    const summary = evidenceSummary.summarise(f, byFinding.get(Number(f.id)) || []);
    return {
      id: f.id,
      severity: f.severity,
      title: f.title,
      endpoint: f.endpoint,
      state: proofGate.stateOf(f),
      attempt: summary.observation,
      review: summary.review,
      conflict: summary.conflict,
      note: summary.note,
    };
  };
  const rows = withheld.slice(0, limit).map(rowOf);
  return {
    scan: {
      id: scan.id,
      status: scan.status,
      stage: scan.stage,
      target: target ? target.apex_domain : null,
      started_at: scan.started_at || null,
      finished_at: scan.finished_at || null,
    },
    counts: {
      total: all.length,
      reportable: reportable.length,
      withheld: withheld.length,
    },
    reportable: reportable.map((f) => ({
      id: f.id,
      severity: f.severity,
      title: f.title,
      endpoint: f.endpoint,
      state: proofGate.stateOf(f),
    })),
    withheld: rows,
    truncated: withheld.length > rows.length,
    note: 'withheld rows are not findings; none may be submitted without a human verdict',
  };
}

async function scanCoverageLedger(scanId) {
  const data = store.coverageForScan(String(scanId));
  if (!data) return null;

  /* Three different artifacts answer three different questions:
     katana.out = what the crawler discovered, endpoints.txt = what the ranking
     handed to the detectors, and experiments = what was actually attempted. A
     crawl with 2 URLs and a ranked list of 1 is a crawl limitation; a crawl
     with 2M URLs and a ranked list of 1 is a ranking defect. */
  const [crawlArtifact, endpointArtifact] = await Promise.all([
    countArtifactLines(path.join(LOG_DIR, `${data.scan.id}.katana.out`)),
    countArtifactLines(path.join(LOG_DIR, `${data.scan.id}.endpoints.txt`)),
  ]);

  return coverage.build({
    ...data,
    crawlArtifact,
    endpointArtifact,
    registryIds: registryDetectorIds(),
    applicability: applicabilityFor(data.experiments.map((row) => row.detector)),
    graph: assetGraph.counts(store, data.scan.id),
    scope: 'scan',
  });
}

function targetCoverageLedger(targetId) {
  const data = store.coverageForTarget(Number(targetId));
  if (!data) return null;
  return coverage.build({
    ...data,
    crawlArtifact: null,
    endpointArtifact: null,
    registryIds: registryDetectorIds(),
    applicability: applicabilityFor(data.experiments.map((row) => row.detector)),
    scope: 'target',
  });
}

app.get('/api/scans/:id/coverage', asyncRoute(async (req, res) => {
  const ledger = await scanCoverageLedger(req.params.id);
  if (!ledger) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
  res.json({ ok: true, ...ledger });
}));

/* Recommendation-only planning: no request, no write, no suppression. The scan
   still runs its authored order; this route explains what looks worth testing
   next on this target and what the estimate costs. */
app.post('/api/plan/preview', (req, res) => {
  const body = req.body || {};
  const targetId = Number(body.targetId);
  if (!Number.isInteger(targetId) || targetId <= 0) {
    return res.status(400).json({ ok: false, error: 'INVALID_TARGET_ID' });
  }
  const target = store.getTarget(targetId);
  if (!target) return res.status(404).json({ ok: false, error: 'TARGET_NOT_FOUND' });
  const history = store.coverageForTarget(targetId);
  const plan = planner.plan({
    target,
    options: { scriptBudget: body.scriptBudget, seedUrls: [] },
    experiments: history ? history.experiments : [],
    assets: history ? history.assets : [],
    limit: body.limit,
  });
  res.json({ ok: true, ...plan });
});

/* Deleting a target is the only destructive data operation the console offers.
   It removes the target's evidence, findings, scans and assets in one
   transaction, because `experiments` has no FK cascade. */
app.delete('/api/targets/:id', (req, res) => {
  const targetId = parsePositiveInt(req.params.id);
  if (targetId === null) return res.status(400).json({ ok: false, error: 'INVALID_TARGET_ID' });
  const result = store.deleteTarget(targetId);
  if (!result) return res.status(404).json({ ok: false, error: 'TARGET_NOT_FOUND' });
  store.audit('target.delete', { targetId, host: result.target.apex_domain, removed: result.removed });
  res.json({ ok: true, target: result.target.apex_domain, removed: result.removed });
});

app.get('/api/targets/:id/coverage', (req, res) => {
  const targetId = Number(req.params.id);
  if (!Number.isInteger(targetId) || targetId <= 0) {
    return res.status(400).json({ ok: false, error: 'INVALID_TARGET_ID' });
  }
  const ledger = targetCoverageLedger(targetId);
  if (!ledger) return res.status(404).json({ ok: false, error: 'TARGET_NOT_FOUND' });
  res.json({ ok: true, ...ledger });
});

app.get('/api/experiments', (req, res) => {
  const detector = req.query.detector ? String(req.query.detector) : null;
  if (!detector) return res.status(400).json({ ok: false, error: 'DETECTOR_AND_TARGET_REQUIRED' });
  const targetId = parsePositiveInt(req.query.targetId);
  if (targetId === null) return res.status(400).json({ ok: false, error: 'INVALID_TARGET_ID' });
  const limit = queryLimit(req.query.limit, 50, 500);
  res.json({ ok: true, experiments: store.experimentsForTarget(targetId, detector, limit) });
});

app.patch('/api/findings/:id', (req, res) => {
  const finding = store.getFinding(Number(req.params.id));
  if (!finding) return res.status(404).json({ ok: false, error: 'FINDING_NOT_FOUND' });
  if ('verified' in (req.body || {})) store.setVerified(finding.id, Boolean(req.body.verified));
  store.audit('finding.updated', { id: finding.id, verified: Boolean(req.body?.verified) });
  res.json({ ok: true, finding: store.getFinding(finding.id) });
});

/* ----------------------------- lifecycle -------------------------------- *
 * Finding identity across scans. Every route here reads what the pipeline
 * already wrote; none of them touch a target. The diff is the operator-facing
 * answer to "what changed since last time", which the scan report cannot give
 * because it only knows its own run.
 * ------------------------------------------------------------------------ */

app.get('/api/lifecycle/summary', (req, res) => {
  const targetId = req.query.targetId ? Number(req.query.targetId) : null;
  if (targetId !== null && !store.getTarget(targetId)) {
    return res.status(404).json({ ok: false, error: 'TARGET_NOT_FOUND' });
  }
  res.json({
    ok: true,
    targetId,
    /* Once per fingerprint: a bug seen in five scans is one bug. */
    distinct: targetId ? store.openLifecycleCounts(targetId) : null,
    /* Every row, so a caller that wants the raw sighting count still has it. */
    sightings: store.lifecycleCounts(targetId),
  });
});

app.get('/api/lifecycle/findings', (req, res) => {
  const state = String(req.query.state || 'new').toLowerCase();
  if (!['new', 'recurring', 'regressed', 'resolved'].includes(state)) {
    return res.status(400).json({ ok: false, error: 'INVALID_LIFECYCLE_STATE' });
  }
  const limit = Math.min(Math.max(Number(req.query.limit) || 200, 1), 1000);
  res.json({ ok: true, state, findings: store.findingsByLifecycle(state, limit) });
});

/**
 * Diff a scan against the previous run on the same target.
 *
 * `previous` defaults to the scan that came before `scanId`; passing
 * `against=<scanId>` compares two specific runs (useful for "what did the retest
 * after the fix actually change"). Fingerprints are compared, not row ids, so
 * this works even if the earlier run predates the feature.
 */
app.get('/api/scans/:id/diff', (req, res) => {
  const scan = store.getScan(req.params.id);
  if (!scan) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
  const result = scanDiffFor(scan, req.query.against ? String(req.query.against) : null);
  if (!result.ok) return res.status(404).json(result);
  res.json(result);
});

app.get('/api/findings/:id/history', (req, res) => {
  const findingId = parsePositiveInt(req.params.id);
  if (findingId === null) return res.status(400).json({ ok: false, error: 'INVALID_FINDING_ID' });
  const finding = store.getFinding(findingId);
  if (!finding) return res.status(404).json({ ok: false, error: 'FINDING_NOT_FOUND' });
  if (!finding.fingerprint) {
    return res.status(409).json({ ok: false, error: 'NO_FINGERPRINT', detail: 'this finding predates lifecycle tracking' });
  }
  res.json({
    ok: true,
    fingerprint: finding.fingerprint,
    endpoint: lifecycleModule.normalizeEndpoint(finding.endpoint),
    sightings: store.historyFor(finding.target_id, finding.fingerprint),
  });
});

/** Operator override: close a finding the scanner will not stop reporting. */
app.post('/api/findings/:id/resolve', (req, res) => {
  const finding = store.getFinding(Number(req.params.id));
  if (!finding) return res.status(404).json({ ok: false, error: 'FINDING_NOT_FOUND' });
  const updated = store.resolveFinding(finding.id);
  store.audit('finding.resolved', { id: finding.id, fingerprint: finding.fingerprint, manual: true });
  broadcast('*', { type: 'finding-lifecycle', data: { id: updated.id, lifecycle: updated.lifecycle }, ts: new Date().toISOString() });
  res.json({ ok: true, finding: updated });
});

app.get('/api/audit', (req, res) => {
  res.json({ ok: true, entries: store.listAudit(queryLimit(req.query.limit, 100, 1000)) });
});

/* ----------------------------- hunt library ----------------------------- *
 * Data routes only: they hand the operator payloads, rule packs and checklist
 * steps. No request handler here ever issues traffic to a target - the scope
 * firewall still owns every scan.
 * ------------------------------------------------------------------------ */

/* ------------------------------ burp bridge ------------------------------ */
/* Thin passthrough: whatever the Burp MCP extension publishes is what the UI
   lists and what the pipeline can call. No tool names are hard-coded, so a new
   Burp tool shows up without a code change. */

/* ---------------------------------- rag ---------------------------------- */
/* Local retrieval over the repo + the engagement data. Offline, deterministic,
   and the index is a file you can copy to another machine. */

app.get('/api/rag/stats', asyncRoute(async (req, res) => {
  res.json({ ok: true, ...rag.stats() });
}));

app.post('/api/rag/index', asyncRoute(async (req, res) => {
  const result = rag.index({ includeEngagement: req.body?.includeEngagement !== false });
  store.audit('rag.index', { chunks: result.chunks, files: result.files });
  res.json({ ok: true, ...result });
}));

app.get('/api/rag/query', asyncRoute(async (req, res) => {
  const q = String(req.query.q || '').slice(0, 300);
  if (!q.trim()) return res.status(400).json({ ok: false, error: 'MISSING_QUERY' });
  const limit = Math.min(Math.max(Number(req.query.limit) || 8, 1), 25);
  res.json(rag.query(q, { limit, kind: req.query.kind || null }));
}));

app.get('/api/rag/commit', asyncRoute(async (req, res) => {
  const draft = rag.commitMessage();
  res.status(draft.ok ? 200 : 409).json(draft);
}));

app.post('/api/rag/export', asyncRoute(async (req, res) => {
  res.json({ ok: true, ...rag.exportTo() });
}));

/* The shipped config (config/burp.json) is the contract the UI renders when
   Burp is not running yet: feature -> tool names, straight from the file. */
app.get('/api/burp/config', asyncRoute(async (req, res) => {
  const config = burpBridge.loadConfig();
  res.json({
    ok: true,
    configured: config.configured,
    endpoint: config.url || config.cmd || null,
    source: config.source,
    features: config.features || null,
  });
}));

app.get('/api/burp/status', asyncRoute(async (req, res) => {
  const bridge = burpBridge.bridge();
  const status = bridge.status();
  if (!status.configured) return res.json({ ok: true, ...status });
  try {
    await bridge.connect();
  } catch (err) {
    return res.json({ ok: true, ...bridge.status(), error: err.message });
  }
  res.json({ ok: true, ...bridge.status() });
}));

app.get('/api/burp/tools', asyncRoute(async (req, res) => {
  try {
    const tools = await burpBridge.bridge().listTools({ refresh: req.query.refresh === '1' });
    res.json({ ok: true, count: tools.length, tools, capabilities: burpBridge.capabilities(tools) });
  } catch (err) {
    const code = err.code === 'NOT_CONFIGURED' ? 409 : 502;
    res.status(code).json({ ok: false, error: err.code || 'BURP_ERROR', detail: clean(err.message) });
  }
}));

/* ---- Proxy -------------------------------------------------------------- */
/* History is paginated inside Burp; counts are passed straight through so the
   UI can page without inventing an offset scheme of its own. */
app.get('/api/burp/proxy/history', asyncRoute(async (req, res) => {
  const count = Math.min(Math.max(Number(req.query.count) || 50, 1), 200);
  const offset = Math.max(Number(req.query.offset) || 0, 0);
  const regex = typeof req.query.regex === 'string' ? req.query.regex.slice(0, 200) : '';
  const tool = regex ? burpBridge.TOOLS.proxy.historyRegex : burpBridge.TOOLS.proxy.history;
  try {
    const args = regex ? { regex, count, offset } : { count, offset };
    const result = await burpBridge.bridge().callTool(tool, args);
    res.json({ ok: true, tool, count, offset, regex: regex || null, entries: burpBridge.parseHistory(result), raw: result });
  } catch (err) {
    res.status(err.code === 'NOT_CONFIGURED' ? 409 : 502)
      .json({ ok: false, error: err.code || 'BURP_ERROR', detail: clean(err.message) });
  }
}));

app.post('/api/burp/proxy/intercept', asyncRoute(async (req, res) => {
  const intercepting = req.body?.intercepting;
  if (typeof intercepting !== 'boolean') {
    return res.status(400).json({ ok: false, error: 'BAD_REQUEST', detail: 'body needs { intercepting: true|false }' });
  }
  try {
    const result = await burpBridge.bridge().callTool(burpBridge.TOOLS.proxy.intercept, { intercepting });
    store.audit('burp.intercept', { intercepting });
    res.json({ ok: true, intercepting, result });
  } catch (err) {
    res.status(err.code === 'NOT_CONFIGURED' ? 409 : 502)
      .json({ ok: false, error: err.code || 'BURP_ERROR', detail: clean(err.message) });
  }
}));

/* ---- Repeater ----------------------------------------------------------- */
/* The raw-request shape Burp expects: request line, headers, blank line, body.
   Callers pass it verbatim; this route does not rewrite bytes. */
app.post('/api/burp/repeater', asyncRoute(async (req, res) => {
  const { content, targetHostname, targetPort, usesHttps, tabName, http2 } = req.body || {};
  if (typeof content !== 'string' || !content.trim()) {
    return res.status(400).json({ ok: false, error: 'BAD_REQUEST', detail: 'body needs { content: "<raw HTTP request>" }' });
  }
  if (!targetHostname || !targetPort) {
    return res.status(400).json({ ok: false, error: 'BAD_REQUEST', detail: 'targetHostname and targetPort are required' });
  }
  const tool = http2 ? burpBridge.TOOLS.repeater.http2 : burpBridge.TOOLS.repeater.http1;
  try {
    const args = { content, targetHostname, targetPort: Number(targetPort), usesHttps: Boolean(usesHttps), tabName: tabName || null };
    const result = await burpBridge.bridge().callTool(tool, args);
    store.audit('burp.repeater', { host: targetHostname, port: Number(targetPort), tab: tabName || null });
    res.json({ ok: true, tool, tab: tabName || null, result });
  } catch (err) {
    res.status(err.code === 'NOT_CONFIGURED' ? 409 : 502)
      .json({ ok: false, error: err.code || 'BURP_ERROR', detail: clean(err.message) });
  }
}));

/* ---- Intruder ----------------------------------------------------------- */
app.post('/api/burp/intruder', asyncRoute(async (req, res) => {
  const { content, targetHostname, targetPort, usesHttps, tabName } = req.body || {};
  if (typeof content !== 'string' || !content.trim()) {
    return res.status(400).json({ ok: false, error: 'BAD_REQUEST', detail: 'body needs { content: "<raw HTTP request>" }' });
  }
  if (!targetHostname || !targetPort) {
    return res.status(400).json({ ok: false, error: 'BAD_REQUEST', detail: 'targetHostname and targetPort are required' });
  }
  try {
    const args = { content, targetHostname, targetPort: Number(targetPort), usesHttps: Boolean(usesHttps), tabName: tabName || null };
    const result = await burpBridge.bridge().callTool(burpBridge.TOOLS.intruder.send, args);
    store.audit('burp.intruder', { host: targetHostname, port: Number(targetPort) });
    res.json({ ok: true, tool: burpBridge.TOOLS.intruder.send, result });
  } catch (err) {
    res.status(err.code === 'NOT_CONFIGURED' ? 409 : 502)
      .json({ ok: false, error: err.code || 'BURP_ERROR', detail: clean(err.message) });
  }
}));

app.post('/api/burp/call', asyncRoute(async (req, res) => {
  const { tool, args } = req.body || {};
  if (!tool || typeof tool !== 'string') {
    return res.status(400).json({ ok: false, error: 'MISSING_TOOL', detail: 'body needs { tool, args }' });
  }
  try {
    const result = await burpBridge.bridge().callTool(tool, args && typeof args === 'object' ? args : {});
    res.json({ ok: true, tool, result });
  } catch (err) {
    const code = err.code === 'NOT_CONFIGURED' ? 409 : 502;
    res.status(code).json({ ok: false, error: err.code || 'BURP_ERROR', detail: clean(err.message) });
  }
}));

/* ----------------------------- scan reference ---------------------------- *
 * lib/checklist.js is the "what do I test on this app" layer above the payload
 * forge: phases, classes, the confirmation gate and the false-positive to
 * reject. Read-only; it never sends traffic.
 * ------------------------------------------------------------------------ */

app.get('/api/checklist', (req, res) => {
  const rows = checklist.search({
    phase: req.query.phase,
    impact: req.query.impact,
    family: req.query.family,
    auth: req.query.auth === 'true' ? true : req.query.auth === 'false' ? false : undefined,
    q: req.query.q,
    limit: req.query.limit,
  });
  res.json({
    ok: true,
    counts: checklist.counts(),
    phases: checklist.phases(),
    sources: checklist.SOURCES,
    count: rows.length,
    classes: rows,
  });
});

app.get('/api/checklist/phases', (req, res) => {
  res.json({ ok: true, phases: checklist.phases(), counts: checklist.counts() });
});

app.get('/api/checklist/coverage', (req, res) => {
  const raw = req.query.families;
  const armed = Array.isArray(raw) ? raw : String(raw || '').split(',').map((s) => s.trim()).filter(Boolean);
  res.json({ ok: true, ...checklist.coverage(armed) });
});

app.get('/api/checklist/runbook', (req, res) => {
  const phase = typeof req.query.phase === 'string' ? req.query.phase : null;
  if (phase && !checklist.PHASES.some((p) => p.id === phase)) {
    return res.status(400).json({ ok: false, error: 'UNKNOWN_PHASE', detail: `phases: ${checklist.PHASES.map((p) => p.id).join(', ')}` });
  }
  const steps = checklist.runbook(phase);
  res.json({ ok: true, phase: phase || 'all', count: steps.length, steps });
});

app.get('/api/checklist/:id', (req, res) => {
  const row = checklist.classById(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'CLASS_NOT_FOUND' });
  const payloads = row.families.flatMap((family) => hunt.search({ family, limit: 60 }));
  res.json({ ok: true, class: row, payloads });
});

/* Pre-scan family readiness: which payload families the selected template tags
   can actually exercise, and whether each one loads. The console calls this
   before a scan starts, so a family that never ran is visible in the terminal
   instead of hiding inside a zero-finding run. `library=1` skips the tag gate
   and answers the payload page's question: is this family loaded and encodable
   at all. */
app.get('/api/families/preflight', (req, res) => {
  const libraryOnly = req.query.library === '1' || req.query.library === 'true';
  const tags = libraryOnly
    ? ''
    : String(req.query.tags ?? '').trim() || DEFAULT_SCAN_OPTIONS.includeTags;
  res.json({ ok: true, libraryOnly, ...familyPreflight(tags) });
});

/* Active probe: the payload injector. Nuclei matches known templates; this
   route puts a payload into every parameter it can see and grades the response
   with a detector specific to the family. Bounded and synchronous: the request
   budget is capped so a console call cannot turn into an unbounded scan. */
app.get('/api/inject/families', (req, res) => {
  res.json({
    ok: true,
    families: INJECT_FAMILIES.map((id) => ({ id, ...INJECT_META[id] })),
    scripts: FAMILY_SCRIPTS.list(),
  });
});

/* The 19 family scripts as first-class objects: identity, CWE, verifier
   description, payload count and whether an encoded retry is available. The
   console renders this list and the scan's probe stage writes its status. */
app.get('/api/families/scripts', (req, res) => {
  res.json({ ok: true, scripts: FAMILY_SCRIPTS.list() });
});

const familyRunHandler = asyncRoute(async (req, res) => {
  const body = req.body || {};
  const scanId = typeof body.scanId === 'string' && body.scanId ? body.scanId : null;
  let scan = null;
  let targetId = body.targetId ? Number(body.targetId) : null;
  let urls = [];
  let headers = {};

  if (scanId) {
    scan = store.getScan(scanId);
    if (!scan) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
    targetId = scan.target_id;
    const target = store.getTarget(scan.target_id);
    const file = path.join(LOG_DIR, `${scanId}.endpoints.txt`);
    if (!fs.existsSync(file)) {
      return res.status(404).json({ ok: false, error: 'NO_ENDPOINTS', detail: 'the scan has no endpoint artifact yet' });
    }
    urls = fs.readFileSync(file, 'utf8').split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    /* Reuse the authenticated session the scan already harvested. */
    const entry = browserSession.get(target?.apex_domain || '');
    if (entry) {
      for (const line of browserSession.scannerHeaders(entry)) {
        const at = line.indexOf(':');
        if (at > 0) headers[line.slice(0, at).trim()] = line.slice(at + 1).trim();
      }
    }
  } else if (Array.isArray(body.urls)) {
    urls = body.urls.map((u) => String(u));
  } else if (!Array.isArray(body.targets)) {
    return res.status(400).json({ ok: false, error: 'INVALID_TARGETS', detail: 'send scanId, urls[] or targets[]' });
  }

  if (body.headers && typeof body.headers === 'object') {
    for (const [name, value] of Object.entries(body.headers)) {
      if (!/^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/.test(name)) continue;
      if (/[\r\n]/.test(String(value))) continue;
      headers[name] = String(value);
    }
  }

  const requested = String(body.families ?? 'all').toLowerCase();
  const familyList = requested === 'all'
    ? INJECT_FAMILIES.slice()
    : requested.split(',').map((s) => s.trim()).filter(Boolean);
  const unknown = familyList.filter((family) => !INJECT_FAMILIES.includes(family));
  if (unknown.length) {
    return res.status(400).json({ ok: false, error: 'INVALID_FAMILIES', detail: unknown.join(', ') });
  }

  let targets;
  if (Array.isArray(body.targets)) {
    targets = body.targets;
  } else {
    const seen = new Set();
    targets = [];
    for (const raw of urls) {
      let url;
      try { url = new URL(raw); } catch (_) { continue; }
      const key = `${url.host}${url.pathname}|${[...url.searchParams.keys()].sort().join(',')}`;
      if (seen.has(key)) continue;
      seen.add(key);
      targets.push({ url: url.toString(), headers });
    }
    targets.sort((a, b) => {
      const count = (t) => { try { return [...new URL(t.url).searchParams.keys()].length; } catch (_) { return 0; } };
      return count(b) - count(a);
    });
  }
  if (!targets.length) {
    return res.status(400).json({ ok: false, error: 'INVALID_TARGETS', detail: 'no usable endpoint' });
  }

  const result = await runProbe({
    targets,
    families: familyList,
    maxRequests: Math.min(1000, Math.max(1, Number(body.maxRequests) || 800)),
    rateLimit: Math.min(50, Math.max(0, Number(body.rateLimit ?? 10))),
    perFamily: Math.min(10, Math.max(2, Number(body.perFamily) || 5)),
        maxTargets: Math.min(40, Math.max(1, Number(body.maxTargets) || 20)),
        targetsPerFamily: Math.min(20, Math.max(1, Number(body.targetsPerFamily) || 20)),
        timeoutMs: Math.min(15000, Math.max(1000, Number(body.timeoutMs) || 8000)),
    log: (line) => console.log(`[inject] ${line}`),
  });

  let persisted = 0;
  if (targetId && body.persist !== false) {
    for (const hit of result.findings) {
      store.addFinding({
        targetId,
        scanId,
        severity: hit.severity,
        title: `${INJECT_META[hit.family].title} · ${hit.family}`,
        endpoint: hit.endpoint,
        rawProof: JSON.stringify({ source: 'active-probe', ...hit }),
        templateId: `active-probe-${hit.family}`,
        tags: hit.family,
        matcher: `${hit.family}:${hit.param || ''}`,
      });
      persisted += 1;
    }
  }

  store.audit('inject.run', {
      scanId,
      targetId,
      requests: result.requests,
      findings: result.findings.length,
      persisted,
      byStatus: result.counts?.byStatus || {},
    });
    res.json({ ok: true, ...result, persisted });
  });

  /* The same handler, two names: /api/inject/run is the historical path used by
     the console's Active probe card; /api/families/run is the script-oriented
     name used by the family script list. Both return the per-script status rows. */
  app.post('/api/inject/run', familyRunHandler);
  app.post('/api/families/run', familyRunHandler);

/* ------------------------------- scripts ------------------------------- */

app.get('/api/scripts', (req, res) => {
  res.json({
    ok: true,
    scripts: scriptRegistry.list(),
    categories: scriptRegistry.categories(),
    active: [...activeScriptRuns.values()],
  });
});

/* Keep /runs before /:id: Express matches in order, and "runs" is a valid id
   shape as far as the router is concerned. */
app.get('/api/scripts/runs', (req, res) => {
  const limit = queryLimit(req.query.limit, 50, 200);
  res.json({ ok: true, runs: store.listScriptRuns(limit) });
});

app.get('/api/scripts/runs/:id', (req, res) => {
  const run = store.getScriptRun(req.params.id);
  if (!run) return res.status(404).json({ ok: false, error: 'NOT_FOUND' });
  res.json({ ok: true, run });
});

app.get('/api/scripts/:id', (req, res) => {
  const template = scriptRegistry.get(req.params.id);
  if (!template) return res.status(404).json({ ok: false, error: 'UNKNOWN_SCRIPT' });
  const { run, ...meta } = template;
  res.json({ ok: true, script: meta });
});

app.post('/api/scripts/run', asyncRoute(async (req, res) => {
  const body = req.body || {};
  const template = scriptRegistry.get(body.id);
  if (!template) return res.status(404).json({ ok: false, error: 'UNKNOWN_SCRIPT' });

  /* Intrusive templates change state (cache, credentials, race, shell). The
     operator has to say so explicitly; a checkbox in the UI maps to confirm. */
  if (template.intrusive && body.confirm !== true) {
    return res.status(400).json({
      ok: false,
      error: 'CONFIRM_REQUIRED',
      detail: `${template.name} is intrusive. Send confirm:true after reading the template description.`,
    });
  }

  /* Named identities for access-control templates. Validated before the run so
     a malformed role file is a 400, not a throw halfway through a request. The
     values are handed to the engine and never persisted or echoed. */
  let rolesInput;
  if (body.roles !== undefined && body.roles !== null && body.roles !== '') {
    const bytes = Buffer.byteLength(typeof body.roles === 'string' ? body.roles : JSON.stringify(body.roles));
    if (bytes > 16 * 1024) {
      return res.status(413).json({ ok: false, error: 'ROLES_TOO_LARGE', detail: 'roles payload above 16 KB' });
    }
    try {
      const parsed = scriptRoles.parseRoles(body.roles);
      if (!parsed.size) throw new Error('roles: no identity found');
      rolesInput = body.roles;
    } catch (err) {
      return res.status(400).json({ ok: false, error: 'INVALID_ROLES', detail: String(err.message || err).slice(0, 200) });
    }
  }

  let targetUrl;
  try {
    targetUrl = scriptEngine.normalizeTarget(body.target);
  } catch (err) {
    return res.status(400).json({ ok: false, error: 'INVALID_TARGET', detail: err.message });
  }

  const vet = await vetTarget(targetUrl.hostname);
  if (!vet.ok) {
    return res.status(403).json({ ok: false, error: vet.code, detail: vet.reason });
  }

  let targetRecord = vet.target;
  if (!targetRecord) {
    try {
      targetRecord = store.createTarget({ apexDomain: vet.domain });
    } catch (_) {
      targetRecord = store.getTargetByDomain(vet.domain);
    }
  }

  const params = body.params && typeof body.params === 'object' ? body.params : {};

  const options = {
    maxRequests: Math.min(1000, Math.max(1, Number(body.maxRequests) || 120)),
    timeoutMs: Math.min(60_000, Math.max(1000, Number(body.timeoutMs) || 12_000)),
    runTimeoutMs: Math.min(300_000, Math.max(5000, Number(body.runTimeoutMs) || 120_000)),
    cookie: typeof body.cookie === 'string' ? body.cookie.slice(0, 4096) : '',
    headers: body.headers && typeof body.headers === 'object' ? body.headers : {},
    roles: rolesInput,
    userAgent: typeof body.userAgent === 'string' ? body.userAgent.slice(0, 300) : '',
    delayMs: Math.min(5000, Math.max(0, Number(body.delayMs) || 0)),
    persist: body.persist !== false,
  };

  const started = await startScriptRun({
    template,
    target: targetUrl.toString(),
    params,
    options,
    targetRecord,
  });

  /* `wait:true` is for the CLI and tests. The console uses the WebSocket
     events and the run history instead of holding a request open. */
  if (body.wait === true) {
    const deadline = Date.now() + options.runTimeoutMs + 5000;
    while (Date.now() < deadline) {
      const run = store.getScriptRun(started.runId);
      if (run && run.status !== 'running') return res.json({ ok: true, run });
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
    return res.status(202).json({ ok: true, ...started, detail: 'still running' });
  }

  res.status(202).json({ ok: true, ...started });
}));

app.get('/api/hunt', (req, res) => {
  res.json({
    ok: true,
    version: require('./package.json').version,
    counts: hunt.counts(),
    families: hunt.families(),
    packs: hunt.packs().map((p) => ({
      id: p.id,
      label: p.label,
      intent: p.intent,
      severity: p.severity,
      tags: p.tags,
      excludeTags: p.excludeTags,
      scan: p.scan,
      skip: p.skip,
      manualCount: p.manualCount,
    })),
  });
});

app.get('/api/writeups', (req, res) => {
  const rows = writeups.search({
    q: req.query.q,
    class: req.query.class,
    severity: req.query.severity,
  }, req.query.limit);
  res.json({ ok: true, count: rows.length, counts: writeups.counts(), cases: rows });
});

/* The pre-filing gate. Registered BEFORE /:id, because Express matches in
   registration order and an id route would swallow the literal "fp". */
app.get('/api/writeups/fp', (req, res) => {
  const rows = writeups.falsePositive({
    q: req.query.q,
    closes: req.query.closes,
  }, req.query.limit);
  res.json({ ok: true, count: rows.length, counts: writeups.counts(), falsePositives: rows });
});

app.get('/api/writeups/fp/:id', (req, res) => {
  const entry = writeups.FALSE_POSITIVES.find((row) => row.id === String(req.params.id).toLowerCase());
  if (!entry) return res.status(404).json({ ok: false, error: 'FP_NOT_FOUND' });
  res.json({ ok: true, falsePositive: entry, gate: writeups.fpCheck(entry.id) });
});

app.get('/api/writeups/:id', (req, res) => {
  const entry = writeups.get(req.params.id);
  if (!entry) return res.status(404).json({ ok: false, error: 'CASE_NOT_FOUND' });
  const observed = typeof req.query.observed === 'string' ? req.query.observed : '';
  res.json({
    ok: true,
    case: entry,
    bypass: writeups.bypassesFor(entry.id, observed),
    brief: writeups.brief(entry.id),
  });
});

/* ----------------------------- program intake ---------------------------- *
 * A pasted policy becomes a scan profile. The parser is pure (no fetch), and
 * the configuration it returns is a patch the console can preview before it
 * applies anything. The library allowlist is computed here because it needs
 * the registry's shipped template list, which the parser deliberately does not
 * import.
 * ------------------------------------------------------------------------ */
function withProgramAllowlist(parsed) {
  if (!parsed.ok) return parsed;
  const blocked = new Set(parsed.profile.config?.blockedTemplates || []);
  const allowed = LIBRARY_TEMPLATES.filter((id) => !blocked.has(id));
  parsed.profile.config.libraryScripts = allowed.length ? allowed : ['exposed-files'];
  parsed.profile.config.libraryCount = allowed.length;
  return parsed;
}

function programBody(req) {
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const text = typeof body.text === 'string' ? body.text : '';
  if (!text.trim()) return { error: 'MISSING_POLICY_TEXT' };
  /* express.json is mounted with a 128 KB limit; reject here with the same
     number so the operator never sees a bare 413 from the body parser. */
  if (text.length > 120_000) return { error: 'POLICY_TOO_LARGE' };
  return { text, name: typeof body.name === 'string' ? body.name.slice(0, 80) : undefined, slug: typeof body.slug === 'string' ? body.slug.slice(0, 80) : undefined };
}

app.post('/api/program/intake', (req, res) => {
  const body = programBody(req);
  if (body.error) return res.status(400).json({ ok: false, error: body.error, detail: body.error === 'MISSING_POLICY_TEXT' ? 'paste the policy text first' : 'policy text is larger than 120 KB' });
  const parsed = withProgramAllowlist(programPolicy.parse(body.text, { name: body.name, slug: body.slug }));
  if (!parsed.ok) return res.status(400).json(parsed);
  res.json(parsed);
});

/* The full exclusion catalogue, so the intake UI can offer every class the
   parser knows about instead of only the ones a given policy text happened to
   trigger. Read-only and static. */
app.get('/api/program/classes', (req, res) => {
  const classes = (programPolicy.EXCLUSION_RULES || []).map((row) => ({ id: row.id, label: row.label }));
  res.json({ ok: true, classes, count: classes.length });
});

app.get('/api/program/profiles', (req, res) => {
  res.json({ ok: true, profiles: programPolicy.list(), dir: 'config/programs' });
});

app.post('/api/program/profiles', (req, res) => {
  const body = programBody(req);
  if (body.error) return res.status(400).json({ ok: false, error: body.error });
  const parsed = withProgramAllowlist(programPolicy.parse(body.text, { name: body.name, slug: body.slug }));
  if (!parsed.ok) return res.status(400).json(parsed);
  const stored = programPolicy.saveProfile(parsed.profile);
  store.audit('program.save', { slug: parsed.profile.slug, asset: parsed.profile.assets?.primaryAsset || '' });
  res.status(201).json({ ok: true, ...stored, profile: parsed.profile });
});

app.get('/api/program/profiles/:slug', (req, res) => {
  const loaded = programPolicy.load(req.params.slug);
  if (!loaded.ok) return res.status(404).json(loaded);
  res.json(loaded);
});

app.delete('/api/program/profiles/:slug', (req, res) => {
  const removed = programPolicy.remove(req.params.slug);
  if (!removed.ok) return res.status(404).json(removed);
  store.audit('program.remove', { slug: removed.removed });
  res.json(removed);
});

app.get('/api/payloads', (req, res) => {
  const rows = hunt.search({
    family: req.query.family,
    context: req.query.context,
    q: req.query.q,
    tag: req.query.tag,
    limit: req.query.limit,
  });
  res.json({ ok: true, count: rows.length, families: hunt.families(), payloads: rows });
});

app.post('/api/payloads/synthesize', (req, res) => {
  const { family, context, payload, encodings, limit } = req.body || {};
  if (!family && !payload) {
    return res.status(400).json({ ok: false, error: 'MISSING_FAMILY', detail: 'send family or payload' });
  }
  if (payload !== undefined && (typeof payload !== 'string' || payload.length > 2000)) {
    return res.status(400).json({ ok: false, error: 'INVALID_PAYLOAD' });
  }
  if (encodings !== undefined && (!Array.isArray(encodings) || encodings.length > 12)) {
    return res.status(400).json({ ok: false, error: 'INVALID_ENCODINGS' });
  }
  try {
    const result = hunt.synthesize({ family, context, payload, encodings, limit });
    res.json({ ok: true, ...result });
  } catch (err) {
    if (err.code === 'UNKNOWN_FAMILY') {
      return res.status(400).json({ ok: false, error: err.code, detail: err.message });
    }
    throw err;
  }
});

app.get('/api/rules', (req, res) => {
  const scanId = typeof req.query.scan === 'string' && req.query.scan ? req.query.scan : null;
  const findings = scanId ? store.findingsForScan(scanId) : [];
  const packs = hunt.packs().map((pack) => ({
    ...pack,
    hits: scanId ? packHits(pack, findings) : null,
  }));
  res.json({ ok: true, packs, scanId, counts: hunt.counts() });
});

app.get('/api/rules/:id', (req, res) => {
  const pack = hunt.packById(req.params.id);
  if (!pack) return res.status(404).json({ ok: false, error: 'PACK_NOT_FOUND' });
  res.json({ ok: true, pack, scanOptions: hunt.packToScanOptions(pack.id) });
});

app.post('/api/rules/:id/apply', (req, res) => {
  try {
    res.json({ ok: true, options: hunt.packToScanOptions(req.params.id) });
  } catch (err) {
    if (err.code === 'UNKNOWN_PACK') {
      return res.status(404).json({ ok: false, error: err.code, detail: err.message });
    }
    throw err;
  }
});

/** Checklist mode: several packs at once, merged conservatively. */
app.post('/api/rules/merge', (req, res) => {
  const { ids } = req.body || {};
  if (!Array.isArray(ids) || ids.length > 20) {
    return res.status(400).json({ ok: false, error: 'INVALID_SELECTION', detail: 'ids must be an array (max 20)' });
  }
  try {
    res.json({ ok: true, ...hunt.mergePacks(ids) });
  } catch (err) {
    if (err.code === 'EMPTY_SELECTION') return res.status(400).json({ ok: false, error: err.code });
    if (err.code === 'UNKNOWN_PACK') return res.status(400).json({ ok: false, error: err.code, detail: err.message });
    throw err;
  }
});

/* ------------------------------- WAF coverage ---------------------------- *
 * Reads config/waf-profile.json, generated from the operator's own BIG-IP and
 * Imperva exports. Every gap below points at a rule name or a counter in that
 * file; if the export changes, rebuild the profile and the numbers follow.
 * ------------------------------------------------------------------------ */

/* ========================================================================== *
 * 7b. Scan report · rule coverage · agent loop
 * ========================================================================== */

/**
 * Diff one scan against a baseline (default: the previous run on the target).
 *
 * Shared by GET /api/scans/:id/diff and the report payload so the two can never
 * disagree about what "new" means. Fingerprints are compared, never row ids.
 */
function scanDiffFor(scan, againstScanId = null) {
  const current = store.findingsWithFingerprint(scan.id);
  let baseline = null;
  let previous = [];

  if (againstScanId) {
    baseline = store.getScan(String(againstScanId));
    if (!baseline) return { ok: false, error: 'BASELINE_SCAN_NOT_FOUND' };
    previous = store.findingsWithFingerprint(baseline.id);
  } else {
    baseline = store.previousScan(scan.target_id, scan.id);
    previous = baseline ? store.findingsWithFingerprint(baseline.id) : [];
  }

  /* A fingerprint that was resolved at some point and is present again is a
     regression, not a new finding. Read from the store so a restart does not
     lose the distinction. */
  /* Only a resolution that happened *before this scan started* can make one of
     its findings a regression. Querying the whole lifecycle table counted
     resolutions from later scans, so comparing s2 to s1 marked a new s2 finding
     "regressed" because s3 had resolved it afterwards. */
  const scanStartedAt = new Date(scan.started_at).getTime();
  const resolvedHistory = new Set(
    store
      .findingsByLifecycle('resolved', 1000)
      .filter((row) => row.target_id === scan.target_id && row.fingerprint && row.resolved_at)
      .filter((row) => {
        const resolvedAt = new Date(row.resolved_at).getTime();
        return Number.isFinite(resolvedAt) && resolvedAt < scanStartedAt;
      })
      .map((row) => row.fingerprint)
  );

  return {
    ok: true,
    scanId: scan.id,
    baselineScanId: baseline ? baseline.id : null,
    target: store.getTarget(scan.target_id)?.apex_domain || null,
    ...lifecycleModule.diff(previous, current, { resolvedHistory }),
  };
}

/** One scan, assembled for a report view: counts, findings, stage timeline. */
async function buildScanReport(scanId) {
  const scan = store.getScan(scanId);
  if (!scan) return null;

  /* Stage shape and tail come from SQL, not from the first 8k event rows: a
     large crawl produces more katana lines than that before nuclei starts, so
     the old report timeline stopped at katana and looked like the scan never
     reached script/nuclei. */
  const stages = store.stageSummary(scan.id);
  const tail = store.tailEvents(scan.id, 60);
  const diagnoses = store.diagnosesForScan(scan.id);

  /* A scan persists candidates. Only a confirmed + eligible review is a
     reportable finding; everything else is carried as a candidate count so the
     report can say what it withheld instead of printing a scanner guess. */
  const allFindings = store.allFindingsForScan(scan.id);
  const findings = proofGate.reportable(allFindings);
  const counts = proofGate.severityCounts(findings);
  /* Withheld rows carry both halves: what the attempt recorded and what the
     review decided. `proven` alone is the scanner's signal, not a confirmation,
     and the report must not let the two be confused. */
  const scanExperiments = store.experimentsForScan(scan.id, 5000);
  const experimentsByFinding = new Map();
  for (const exp of scanExperiments) {
    if (!exp.finding_id) continue;
    const key = Number(exp.finding_id);
    if (!experimentsByFinding.has(key)) experimentsByFinding.set(key, []);
    experimentsByFinding.get(key).push(exp);
  }
  const live = activeScans.get(scan.id) || null;
  const startedAt = new Date(scan.started_at).getTime();
  const finishedAt = scan.finished_at ? new Date(scan.finished_at).getTime() : Date.now();

  let blockedFile = '';
  try {
    blockedFile = fs.readFileSync(path.join(LOG_DIR, `${scan.id}.blocked.txt`), 'utf8').trim();
  } catch (_) {
    blockedFile = '';
  }

  /* Last lines of the run, for the report appendix. Redacted like everything
     else that leaves the process. */
  const logTail = tail
    .map((e) => `[${e.stage}] ${redact(String(e.line || '')).text.slice(0, 400)}`);

  /* The same ledger the console renders, carried into the report payload so a
     writeup can state what was not tested instead of implying a clean result. */
  const coverageLedger = await scanCoverageLedger(scan.id);

  return {
    ok: true,
    version: require('./package.json').version,
    coverage: coverageLedger,
    logTail,
    rawLogPath: path.join(LOG_DIR, `${scan.id}.nuclei.jsonl`),
    scan,
    target: store.getTarget(scan.target_id),
    counts,
    total: counts.Critical + counts.High + counts.Med + counts.Low,
    /* The report answers two different questions: "what did this run find" and
       "how does that compare to the last look". counts/total cover the first,
       lifecycle/diff the second. */
    lifecycle: store.lifecycleCounts(scan.target_id, scan.id),
    diff: scanDiffFor(scan),
    findings,
    candidateTotal: Math.max(0, allFindings.length - findings.length),
    allTotal: allFindings.length,
    /* The withheld rows, carried with a proof-status label so the report can show
       what was found but not confirmed (TP / FP / candidate) instead of hiding it
       behind a bare "0 findings". Still never merged into the reportable list. */
    candidates: allFindings.filter((f) => !proofGate.isReportable(f)).map((f) => ({
      id: f.id,
      title: f.title,
      endpoint: f.endpoint,
      severity: f.severity,
      template_id: f.template_id,
      triage: f.triage || null,
      status: proofGate.statusLabel(f),
      evidence: evidenceSummary.summarise(f, experimentsByFinding.get(Number(f.id)) || []),
    })),
    stages,
    challenge: live?.challenge || null,
    blockedHosts: blockedFile ? blockedFile.split('\n').filter(Boolean) : [],
    diagnoses: diagnoses.map((e) => ({
      stage: e.stage,
      text: String(e.line || '').replace(/^\[nexus\] (diagnosis|challenge) · /, ''),
      at: e.created_at,
    })),
    durationMs: Math.max(0, finishedAt - startedAt),
  };
}

app.get('/api/scans/:id/report', asyncRoute(async (req, res) => {
  const data = await buildScanReport(req.params.id);
  if (!data) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
  res.json(data);
}));

/* Exports read the same model as the dashboard, so a deck can never disagree
   with the screen it was generated from. */
function sendExport(res, buffer, scanId, extension, contentType) {
  res.setHeader('Content-Type', contentType);
  res.setHeader('Content-Disposition', `attachment; filename="nexus-${scanId}.${extension}"`);
  res.setHeader('Content-Length', String(buffer.length));
  res.send(buffer);
}

app.get('/api/scans/:id/export.pdf', asyncRoute(async (req, res) => {
  const data = await buildScanReport(req.params.id);
  if (!data) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
  const buffer = await reportExport.pdf(data);
  store.audit('report.export', { scanId: req.params.id, format: 'pdf', bytes: buffer.length });
  sendExport(res, buffer, req.params.id, 'pdf', 'application/pdf');
}));

/* Bug-bounty writeup: the same report model, rendered against the required
   section list. A saved program profile (`?program=<slug>`) supplies that list,
   the video requirement and the excluded-class gate. */
async function writeupContext(req) {
  const data = await buildScanReport(req.params.id);
  if (!data) return { error: 'SCAN_NOT_FOUND', status: 404 };
  const slug = String(req.query.program || '').trim();
  if (!slug) return { data, program: null };
  const loaded = programPolicy.load(slug);
  if (!loaded.ok) return { error: loaded.error, detail: loaded.detail, status: 404 };
  return { data, program: loaded.profile };
}

function sendAttachment(res, buffer, filename, contentType) {
  res.setHeader('Content-Type', `${contentType}; charset=utf-8`);
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.setHeader('Content-Length', String(Buffer.byteLength(buffer)));
  res.send(buffer);
}

/**
 * The withheld-candidates appendix.
 *
 * A report is empty until triage, and an empty report on its own reads as "the
 * target is clean" - which is the one thing a scan must never imply. This is a
 * SEPARATE export listing what was found but not confirmed, with the reason each
 * row is withheld, so the operator can hand over an honest picture without
 * smuggling unverified rows into the findings report.
 *
 * Deliberately not merged into writeup.md: a bounty submission must contain only
 * verified + eligible findings. Mixing candidates in is how a scanner guess ends
 * up in front of a triager.
 */
app.get('/api/scans/:id/candidates.md', asyncRoute(async (req, res) => {
  const scan = store.getScan(req.params.id);
  if (!scan) return res.status(404).json({ ok: false, error: 'SCAN_NOT_FOUND' });
  const target = store.getTarget(scan.target_id);
  const all = store.allFindingsForScan(scan.id);
  const reportable = proofGate.reportable(all);
  const withheld = all.filter((f) => !proofGate.isReportable(f));
  const scanExperiments = store.experimentsForScan(scan.id, 5000);
  const experimentsByFinding = new Map();
  for (const exp of scanExperiments) {
    if (!exp.finding_id) continue;
    const key = Number(exp.finding_id);
    if (!experimentsByFinding.has(key)) experimentsByFinding.set(key, []);
    experimentsByFinding.get(key).push(exp);
  }
  const summaryOf = (f) => evidenceSummary.summarise(f, experimentsByFinding.get(Number(f.id)) || []);

  const why = (f) => {
    const state = proofGate.stateOf(f);
    const disposition = String(f.reporting_disposition || '').toLowerCase();
    if (state === 'candidate') {
      const triage = String(f.triage || '');
      if (triage.indexOf('closed:') === 0) return `closed by triage as hardening-only (${triage.slice(7)}) — real but not payable`;
      if (triage === 'needs-control') return 'unreviewed — needs a control before it can be verified';
      return 'unreviewed — no human verdict yet';
    }
    if (state === 'untestable') return 'inconclusive — the class could not be tested to a verdict';
    if (state === 'refuted') return `refuted${f.review_reason ? ` — ${f.review_reason}` : ''}`;
    if (state === 'verified' && disposition !== 'eligible') {
      return `technically confirmed but not reportable (${disposition || 'no disposition set'})`;
    }
    return state;
  };

  const lines = [
    `# Withheld candidates — ${target?.apex_domain || scan.target_id}`,
    '',
    `Scan \`${scan.id}\` · ${scan.status} · started ${scan.started_at}`,
    '',
    '> This appendix is **not a findings report**. Every row below was withheld',
    '> because it is unreviewed, inconclusive, refuted, or confirmed-but-excluded.',
    '> None of it should be submitted as a vulnerability without a human verdict.',
    '',
    `**Reportable findings:** ${reportable.length} · **Withheld:** ${withheld.length}`,
    '',
  ];

  if (!withheld.length) {
    lines.push('Nothing was withheld on this scan.', '');
  } else {
    const byReason = new Map();
    for (const f of withheld) {
      const key = proofGate.stateOf(f);
      byReason.set(key, (byReason.get(key) || 0) + 1);
    }
    lines.push('| State | Count |', '|---|---:|');
    for (const [state, n] of [...byReason.entries()].sort((a, b) => b[1] - a[1])) {
      lines.push(`| ${state} | ${n} |`);
    }
    lines.push('', '## Rows', '');
    lines.push('| # | Severity | Title | Endpoint | Attempt | Review | Why withheld |', '|---|---|---|---|---|---|---|');
    for (const f of withheld) {
      const cell = (v) => String(v ?? '').replace(/\|/g, '\\|').replace(/\s+/g, ' ').slice(0, 160);
      const summary = summaryOf(f);
      const attempt = summary.observation
        ? `${summary.observation.outcome}${summary.observation.response_class ? ` / ${summary.observation.response_class}` : ''}${summary.observation.has_control ? ' / control' : ' / no control'}`
        : 'no attempt';
      const review = `${summary.review.assessment} / ${summary.review.disposition}`;
      lines.push(`| ${f.id} | ${cell(f.severity)} | ${cell(f.title)} | ${cell(f.endpoint)} | ${cell(attempt)} | ${cell(review)} | ${cell(why(f))} |`);
    }
    lines.push('');
  }

  const markdown = lines.join('\n');
  store.audit('report.export', { scanId: scan.id, format: 'candidates.md', withheld: withheld.length, bytes: Buffer.byteLength(markdown) });
  sendAttachment(res, markdown, `nexus-${scan.id}-candidates.md`, 'text/markdown');
}));

app.get('/api/scans/:id/writeup.md', asyncRoute(async (req, res) => {
  const ctx = await writeupContext(req);
  if (ctx.error) return res.status(ctx.status || 400).json({ ok: false, error: ctx.error, detail: ctx.detail });
  const markdown = writeupExport.renderMarkdown(ctx.data, { program: ctx.program });
  store.audit('report.export', {
    scanId: req.params.id,
    format: 'writeup.md',
    program: ctx.program?.slug || null,
    bytes: Buffer.byteLength(markdown),
  });
  sendAttachment(res, markdown, `nexus-${req.params.id}-writeup.md`, 'text/markdown');
}));

app.get('/api/scans/:id/writeup.html', asyncRoute(async (req, res) => {
  const ctx = await writeupContext(req);
  if (ctx.error) return res.status(ctx.status || 400).json({ ok: false, error: ctx.error, detail: ctx.detail });
  const html = writeupExport.renderHtml(ctx.data, { program: ctx.program });
  store.audit('report.export', {
    scanId: req.params.id,
    format: 'writeup.html',
    program: ctx.program?.slug || null,
    bytes: Buffer.byteLength(html),
  });
  sendAttachment(res, html, `nexus-${req.params.id}-writeup.html`, 'text/html');
}));

/* PPTX export removed: no bounty platform or client workflow consumes a slide
   deck, the Markdown/PDF report already carries the same findings, and it was
   the only consumer of the pptxgenjs dependency. */

/**
 * Which rule packs actually hit in a scan.
 *
 * A finding carries the nuclei template tags; a pack is a tag selection, so the
 * intersection answers "did this intent produce anything". Without a scan id it
 * returns the pack definitions unchanged.
 */
function packHits(pack, findings) {
  const wanted = String(pack.tags)
    .split(',')
    .map((tag) => tag.trim().toLowerCase())
    .filter(Boolean);

  const matched = findings.filter((finding) => {
    const tags = String(finding.tags || '')
      .toLowerCase()
      .split(',')
      .map((tag) => tag.trim());
    if (wanted.some((tag) => tags.includes(tag))) return true;
    return Boolean(finding.template_id && String(finding.template_id).startsWith(pack.id));
  });

  const by = { Critical: 0, High: 0, Med: 0, Low: 0 };
  for (const finding of matched) by[finding.severity] = (by[finding.severity] || 0) + 1;

  return {
    total: matched.length,
    ...by,
    samples: matched.slice(0, 3).map((f) => ({
      title: f.title,
      severity: f.severity,
      endpoint: f.endpoint,
      templateId: f.template_id,
    })),
  };
}

/* ------------------------------------------------------------- agent loop *
 * A bounded decision loop, not an autonomous attacker: every iteration is a
 * normal orchestrator scan (same scope firewall, same budget), and the only
 * thing the loop adds is the decision about what to do with the result.
 * ------------------------------------------------------------------------ */

const AGENT_GOALS = {
  fast: {
    severity: 'critical,high',
    includeTags: 'cve,exposure,misconfig,default-login',
    maxEndpoints: 60,
    timeoutMinutes: 10,
    katanaDepth: 1,
    rateLimit: 120,
  },
  balanced: {
    severity: 'critical,high,medium',
    includeTags: 'cve,exposure,misconfig,default-login,tech,panel,api',
    maxEndpoints: 150,
    timeoutMinutes: 20,
    katanaDepth: 2,
    rateLimit: 100,
  },
  deep: {
    severity: 'critical,high,medium,low',
    includeTags: 'cve,exposure,misconfig,default-login,tech,panel,api,xss,injection,ssrf,oast',
    maxEndpoints: 300,
    timeoutMinutes: 30,
    katanaDepth: 3,
    rateLimit: 80,
  },
};

/**
 * Build one iteration's scan options.
 *
 * The loop used to return a fresh preset and blank `seedUrls`, `headers`,
 * `ports` and `proxy`, so the operator's session and egress vanished after the
 * first pass. It also never ran a script or library verifier: "deep" only meant
 * more Nuclei tags.
 *
 * Iteration 1 is discovery. Later iterations are planner-driven: the classes
 * the target's own history says are unproven/inconclusive/blocked are mapped to
 * their family verifiers, and only those run. Nuclei stays as the breadth pass.
 */
function agentOptions(goal, iteration, baseOptions = {}, plan = null) {
  const base = {
    ...DEFAULT_SCAN_OPTIONS,
    ...(AGENT_GOALS[goal] || AGENT_GOALS.balanced),
    ...(baseOptions && typeof baseOptions === 'object' ? baseOptions : {}),
  };
  const widen = iteration - 1;
  const options = {
    ...base,
    maxEndpoints: Math.min(2000, Number(base.maxEndpoints || 40) * (1 + widen * 0.6)),
    katanaDepth: Math.min(3, Number(base.katanaDepth || 2) + widen),
    timeoutMinutes: Math.min(60, Number(base.timeoutMinutes || 20) + widen * 5),
    includeTags: base.includeTags,
    excludeTags: 'intrusive,dos,fuzz',
    skipStages: Array.isArray(base.skipStages) ? base.skipStages : [],
    severity: base.severity,
    rateLimit: base.rateLimit,
  };

  if (iteration === 1) {
    /* Discovery first: no payload stages until there is a surface to aim at. */
    options.scriptStage = false;
    options.libraryStage = false;
    options.activeProbe = false;
    return options;
  }

  const plannedFamilies = [];
  for (const row of (plan && plan.order) || []) {
    const state = row.state;
    if (state === 'proven') continue; // already proven on this target
    for (const family of row.families || []) {
      if (!plannedFamilies.includes(family)) plannedFamilies.push(family);
    }
    if (plannedFamilies.length >= 8) break;
  }

  let registryIds = null;
  try {
    registryIds = new Set(require('./lib/scripts/registry').list().map((tpl) => tpl.id));
  } catch (_) { registryIds = null; }
  const familyTemplates = plannedFamilies
    .map((family) => `family-${family}`)
    .filter((id) => !registryIds || registryIds.has(id))
    .slice(0, 8);

  options.scriptStage = false; // the family templates are the same probes
  options.libraryStage = familyTemplates.length > 0;
  if (options.libraryStage) {
    options.libraryScripts = familyTemplates;
    options.libraryIntrusive = base.libraryIntrusive === true;
    options.libraryBudget = Math.max(200, Number(base.libraryBudget || base.scriptBudget) || 300);
  }
  options.activeProbe = false;
  return options;
}

async function waitForScan(scanId, deadline) {
  /* Poll the store, not the in-memory registry: the registry entry is the same
     object but the store survives a restart mid-run. */
  while (Date.now() < deadline) {
    const row = store.getScan(scanId);
    if (row && row.status !== 'running' && row.status !== 'queued') return row;
    await new Promise((resolve) => setTimeout(resolve, 2000));
  }
  return store.getScan(scanId);
}

async function runAgentLoop({ runId, target, goal, maxIterations, baseOptions = {} }) {
  let iteration = 0;
  let stopReason = 'max-iterations';
  const seen = [];
  let plan = null;

  try {
    while (iteration < maxIterations) {
      iteration += 1;
      /* Planner reads the target's own attempts, not a guess. It returns every
         class with a rationale; the agent uses it to pick the next verifiers. */
      try {
        const history = store.coverageForTarget(target.id);
        plan = planner.plan({
          target,
          experiments: history ? history.experiments : [],
          assets: history ? history.assets : [],
          options: { scriptBudget: baseOptions.scriptBudget },
          limit: 12,
        });
        store.audit('agent.plan', {
          runId,
          iteration,
          classes: (plan.order || []).slice(0, 6).map((row) => `${row.classId}:${row.state}`),
        });
      } catch (_) { plan = null; }
      const options = agentOptions(goal, iteration, baseOptions, plan);
      /* startScan returns { scanId, status }, not the scan row: reading .id
         here left the loop waiting on a scan that never existed. */
      const started = await startScan(target, options);
      const scanId = started.scanId || started.id;
      /* Record the dispatch immediately: a 20-minute first iteration with no
         visible step looks like a stuck loop. */
      store.addAgentStep({
        runId,
        iteration,
        scanId,
        decision: 'scanning',
        rationale: `Iteration ${iteration} dispatched · severity ${options.severity} · ${options.maxEndpoints} endpoints · depth ${options.katanaDepth} · ${options.timeoutMinutes}m budget.`,
        countIteration: false,
      });
      await waitForScan(scanId, Date.now() + options.timeoutMinutes * 60_000 + 180_000);
      const counts = store.severityCountsForScan(scanId);
      const hits = counts.Critical + counts.High + counts.Med + counts.Low;
      const challenge = (activeScans.get(scanId) || {}).challenge || null;

      let decision;
      let rationale;
      let next = false;

      if (challenge && challenge.blocked > 0 && hits === 0) {
        decision = 'stop-challenged';
        rationale =
          `${challenge.blocked}/${challenge.total} live URL(s) answered with a bot challenge (${challenge.vendors.join(', ')}). ` +
          'The scanner never reached the application, so another pass would only collect more 403s. ' +
          'Resolve access first: allowlist the egress IP, supply a session cookie, or run from an authorised host.';
        stopReason = 'challenge';
      } else if (counts.Critical > 0) {
        decision = 'escalate-verify';
        rationale = `${counts.Critical} critical and ${counts.High} high finding(s). Run again with a wider tag set to check whether the same class repeats on other hosts before writing it up.`;
        next = iteration < maxIterations;
        stopReason = next ? stopReason : 'verified';
      } else if (counts.High > 0) {
        decision = 'escalate-verify';
        rationale = `${counts.High} high finding(s) but nothing critical. A second pass with the deep tag set checks for a related critical on the same stack.`;
        next = iteration < maxIterations;
        stopReason = next ? stopReason : 'verified';
      } else if (hits === 0) {
        decision = 'broaden';
        rationale = 'No findings at this depth. Widen the budget (endpoints, crawl depth, tags) once before concluding the surface is clean.';
        next = iteration < maxIterations;
        stopReason = next ? stopReason : 'no-coverage';
      } else {
        decision = 'stop-covered';
        rationale = `Only ${counts.Med} medium and ${counts.Low} low finding(s); the current tag set already covers the obvious surface.`;
        stopReason = 'covered';
      }

      store.addAgentStep({
        runId,
        iteration,
        scanId,
        decision,
        rationale,
        hits,
        critical: counts.Critical,
        high: counts.High,
      });
      seen.push({ scanId, decision, hits, counts });

      broadcast(scanId, {
        type: 'agent-step',
        scanId,
        data: { runId, iteration, decision, rationale, hits, counts },
        ts: new Date().toISOString(),
      });

      if (!next) break;
    }

    const totals = seen.reduce(
      (acc, s) => ({
        hits: acc.hits + s.hits,
        critical: acc.critical + s.counts.Critical,
        high: acc.high + s.counts.High,
      }),
      { hits: 0, critical: 0, high: 0 }
    );
    store.finishAgentRun(
      runId,
      'completed',
      `Stopped after ${iteration} iteration(s) (${stopReason}) · ${totals.hits} finding(s) · ${totals.critical} critical · ${totals.high} high`
    );
  } catch (err) {
    store.finishAgentRun(runId, 'failed', `Loop error: ${clean(err.message)}`);
  }
}

app.post('/api/agent/loop', asyncRoute(async (req, res) => {
  const { target: rawTarget, goal = 'balanced', maxIterations = 3, options: baseOptions = {} } = req.body || {};
  const vetted = await vetTarget(rawTarget);
  if (!vetted.ok) return res.status(400).json({ ok: false, error: vetted.code, detail: vetted.reason });

  const iterations = Math.max(1, Math.min(5, Number(maxIterations) || 3));
  const target = vetted.target || store.createTarget({ apexDomain: vetted.domain });
  const runId = `agent_${Date.now().toString(36)}_${Math.random().toString(16).slice(2, 8)}`;

  store.createAgentRun({ id: runId, targetId: target.id, goal });
  store.audit('agent.loop.start', { runId, target: vetted.domain, goal, maxIterations: iterations });

  res.json({ ok: true, runId, goal, maxIterations: iterations, target: vetted.domain });

  runAgentLoop({ runId, target, goal, maxIterations: iterations, baseOptions }).catch((err) => {
    try {
      store.finishAgentRun(runId, 'failed', clean(err.message));
    } catch (_) {}
  });
}));

app.get('/api/agent/runs', (req, res) => {
  res.json({ ok: true, runs: store.listAgentRuns(queryLimit(req.query.limit, 20, 100)) });
});

app.get('/api/agent/runs/:id', (req, res) => {
  const run = store.getAgentRun(req.params.id);
  if (!run) return res.status(404).json({ ok: false, error: 'RUN_NOT_FOUND' });
  res.json({ ok: true, run });
});

/* ------------------------------------------------------- browser session */
app.get('/api/session', (req, res) => {
  res.json({
    ok: true,
    available: browserSession.available(),
    reason: browserSession.reason(),
    sessions: browserSession.list(),
  });
});

app.post('/api/session/harvest', asyncRoute(async (req, res) => {
  const { url, force = false } = req.body || {};
  let parsed;
  try {
    parsed = new URL(String(url || ''));
  } catch (_) {
    return res.status(400).json({ ok: false, error: 'INVALID_URL', detail: 'url must be absolute' });
  }
  /* Same egress guard as a scan: the browser must not be pointed at an
     internal address just because it is a different code path. */
  const allow = await assertPublicHost(parsed.hostname);
  if (!allow.ok) return res.status(400).json({ ok: false, error: 'BLOCKED_ADDRESS', detail: allow.reason });

  const result = await browserSession.harvest(parsed.href, { force: Boolean(force) });
  store.audit('session.harvest', { host: parsed.hostname, ok: result.ok, cleared: result.cleared, cookies: (result.cookies || []).length });
  res.status(result.ok ? 200 : 502).json({ ok: result.ok, ...result });
}));

app.delete('/api/session/:host', (req, res) => {
  browserSession.clear(req.params.host);
  res.json({ ok: true });
});

app.get('/api/waf', (req, res) => {
  res.json({ ok: true, summary: waf.summary(), gaps: waf.gaps() });
});

app.get('/api/waf/gaps/:id', (req, res) => {
  const gap = waf.gapById(req.params.id);
  if (!gap) return res.status(404).json({ ok: false, error: 'GAP_NOT_FOUND' });
  res.json({ ok: true, gap });
});

app.get('/api/waf/payloads', (req, res) => {
  const rows = waf.payloads({
    gap: req.query.gap,
    waf: req.query.waf,
    severity: req.query.severity,
  });
  res.json({ ok: true, count: rows.length, payloads: rows });
});

/* ---------------------------------- cve ---------------------------------- *
 * The feed is generated by tools/build-cve-feed.py and read-only here. Two
 * things matter for an honest report: what is actually being exploited (KEV),
 * and how much of it this template corpus can see. The second is reported
 * because a clean CVE sweep over a 71%-blind corpus is not a clean sweep.
 * ------------------------------------------------------------------------ */

app.get('/api/cve', (req, res) => {
  res.json({ ok: true, meta: cveFeed.meta(), sweep: cveFeed.sweepReality(), vendors: cveFeed.topVendors({ limit: 15 }) });
});

app.get('/api/cve/exploited', (req, res) => {
  const result = cveFeed.exploited({
    q: req.query.q,
    since: req.query.since,
    vendor: req.query.vendor,
    ransomwareOnly: req.query.ransomware === '1' || req.query.ransomware === 'true',
    limit: req.query.limit,
  });
  res.json({ ok: true, total: result.total, count: result.rows.length, rows: result.rows, meta: cveFeed.meta() });
});

app.get('/api/cve/recent', (req, res) => {
  const result = cveFeed.recent({
    q: req.query.q,
    severity: req.query.severity,
    since: req.query.since,
    limit: req.query.limit,
  });
  res.json({ ok: true, total: result.total, count: result.rows.length, rows: result.rows, meta: cveFeed.meta() });
});

/* ------------------------------ CVE library ------------------------------ *
 * The catalog answers "which probe tests this year band" without generating a
 * module per CVE. Declared before /api/cve/:id so "library" is not read as a
 * CVE id by the feed route.
 * ------------------------------------------------------------------------ */
app.get('/api/cve/library', (req, res) => {
  const doc = cveCatalog.describe();
  res.status(doc.ok ? 200 : 404).json(doc);
});

/* One row shape for the browser: the catalog row plus the family script that
   would actually run for it. A CVE with no family is deliberately `probe:null`
   - it is inventory, not coverage. */
function cveProbeFor(family) {
  const script = family ? FAMILY_SCRIPTS.get(family) : null;
  if (!script) return null;
  return {
    family: script.id,
    name: script.name,
    severity: script.severity,
    cwe: script.cwe,
    verify: script.verify,
    selector: script.selector,
    payloads: script.payloads,
    cost: script.cost,
    ladder: script.ladder,
    templateId: script.templateId,
    probeId: `family-${String(script.id).replace(/_/g, '-')}`,
    runnable: Number(script.payloads || 0) > 0,
  };
}

app.get('/api/cve/library/facets', asyncRoute(async (req, res) => {
  const result = await cveCatalog.facets();
  const status = result.ok ? 200 : (result.error === 'CATALOG_MISSING' ? 409 : 400);
  res.status(status).json(result);
}));

/* The unified library read: filter by year / type / id / severity / KEV and
   "can this repo probe it", with the probe attached to every row so the row
   can expand in place instead of opening a second library. */
app.get('/api/cve/library/rows', asyncRoute(async (req, res) => {
  const result = await cveCatalog.select({
    years: req.query.years,
    family: req.query.family,
    severity: req.query.severity,
    kevOnly: req.query.kevOnly === '1' || req.query.kevOnly === 'true',
    scannableOnly: req.query.scannable === '1' || req.query.scannable === 'true',
    q: req.query.q,
    limit: req.query.limit,
    offset: req.query.offset,
  });
  if (result.ok) {
    result.rows = result.rows.map((row) => ({ ...row, probe: cveProbeFor(row.family) }));
  }
  const status = result.ok ? 200 : (result.error === 'CATALOG_MISSING' ? 409 : 400);
  res.status(status).json(result);
}));

app.get('/api/cve/library/row/:id', asyncRoute(async (req, res) => {
  const found = await cveCatalog.lookup(req.params.id);
  if (!found.ok) {
    return res.status(found.error === 'CATALOG_MISSING' ? 409 : 404).json(found);
  }
  /* The NVD index carries the human-readable half (summary, CVSS metadata,
     CPE count). A missing index is not a failed lookup: the catalog row and
     the probe still answer the question. */
  let reference = null;
  try {
    reference = cveRef.lookup(found.id);
  } catch (err) {
    reference = { ok: false, error: 'REFERENCE_UNAVAILABLE', detail: String(err.message || err).slice(0, 200) };
  }
  const probe = cveProbeFor(found.row.family);
  res.json({
    ok: true,
    cve: {
      ...found.row,
      summary: reference?.cve?.summary || '',
      published: reference?.cve?.published || '',
      modified: reference?.cve?.modified || '',
    },
    kev: reference?.kev || null,
    reference: reference?.ok
      ? {
        primitive: reference.primitive,
        classifiedVia: reference.classifiedVia,
        proof: reference.proof,
        shapeNote: reference.shapeNote,
        probeHint: reference.probeHint,
      }
      : reference,
    probe,
    runnable: Boolean(probe && probe.runnable),
    catalogTotal: found.catalogTotal,
    catalogKev: found.catalogKev,
  });
}));

app.get('/api/cve/library/select', asyncRoute(async (req, res) => {
  const result = await cveCatalog.select({
    years: req.query.years,
    family: req.query.family,
    severity: req.query.severity,
    kevOnly: req.query.kevOnly === '1' || req.query.kevOnly === 'true',
    scannableOnly: req.query.scannable === '1' || req.query.scannable === 'true',
    q: req.query.q,
    limit: req.query.limit,
    offset: req.query.offset,
  });
  const status = result.ok ? 200 : (result.error === 'CATALOG_MISSING' ? 409 : 400);
  res.status(status).json(result);
}));

app.get('/api/cve/library/representatives', asyncRoute(async (req, res) => {
  const result = await cveCatalog.representatives({
    years: req.query.years,
    family: req.query.family,
    severity: req.query.severity,
    kevOnly: req.query.kevOnly === '1' || req.query.kevOnly === 'true',
    scannableOnly: req.query.scannable === '1' || req.query.scannable === 'true',
    maxFamilies: req.query.maxFamilies,
    perFamily: req.query.perFamily,
  });
  const status = result.ok ? 200 : (result.error === 'CATALOG_MISSING' ? 409 : 400);
  res.status(status).json(result);
}));

/* Rebuild on demand: the NVD index is rebuilt by tools/build-kb.py, and the
   catalog has to be derived from it before a band can answer honestly. */
app.post('/api/cve/library/build', asyncRoute(async (req, res) => {
  const result = await cveCatalog.buildCatalog({ log: (line) => console.log(line) });
  if (!result.ok) {
    return res.status(result.error === 'INDEX_MISSING' ? 409 : 500).json(result);
  }
  res.json({ ok: true, catalog: result.catalog, manifest: cveCatalog.describe() });
}));

app.get('/api/cve/:id', (req, res) => {
  const row = cveFeed.lookup(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'CVE_NOT_FOUND', detail: 'not in the KEV or NVD window of the current feed' });
  res.json({ ok: true, cve: row });
});

/* ------------------------------- knowledge base --------------------------- *
 * The four corpora built by tools/build-kb.py, joined per CWE. Read-only: the
 * build is a CLI step because it fetches ~300 MB and must be reproducible, not
 * something a GET can trigger.
 * ------------------------------------------------------------------------- */

app.get('/api/kb', (req, res) => {
  res.json({ ok: true, ...kbIndex.coverage() });
});

app.get('/api/kb/ask', (req, res) => {
  const q = String(req.query.q || '').trim();
  if (!q) return res.status(400).json({ ok: false, error: 'EMPTY_QUERY', detail: 'pass ?q=term' });
  const result = kbIndex.ask(q, { limit: Math.min(Number(req.query.limit) || 8, 50) });
  res.json(result);
});

app.get('/api/kb/primitive', (req, res) => {
  const name = String(req.query.name || '').trim();
  if (!name) return res.status(400).json({ ok: false, error: 'EMPTY_PRIMITIVE', detail: 'pass ?name=sqli' });
  const result = kbIndex.primitive(name, { limit: Math.min(Number(req.query.limit) || 12, 100) });
  res.status(result.ok ? 200 : 404).json(result);
});

/* Every CVE the corpus can classify, as one line per family — the console does
   not need 143k rows to show "what can I test". */
app.get('/api/kb/cves', (req, res) => {
  const family = req.query.family ? String(req.query.family) : null;
  if (family) {
    const result = cveRef.byFamily(family, {
      limit: Math.min(Number(req.query.limit) || 50, 500),
      exploitedOnly: req.query.exploited === '1',
    });
    return res.status(result.ok ? 200 : 404).json(result);
  }
  res.json({ ok: true, ...cveRef.coverage() });
});

app.get('/api/kb/cve/:id', (req, res) => {
  const result = cveRef.lookup(req.params.id);
  if (!result.ok) {
    return res.status(result.error === 'BAD_CVE_ID' ? 400 : 404).json(result);
  }
  res.json(result);
});

/* The generated module body, so the console can show/copy it without a rebuild. */
/* ------------------------------- proxy pool ------------------------------- *
 * The UI toggle calls /api/proxy/pool to scrape + verify on demand. Nothing
 * here is on the scan path: a scan with proxyMode=auto does its own resolve,
 * this is so the operator can see the pool and pick a manual exit.
 * ------------------------------------------------------------------------- */

app.get('/api/proxy/pool', (req, res) => {
  res.json({ ok: true, ...proxyPool.summary() });
});

app.post('/api/proxy/pool', asyncRoute(async (req, res) => {
  const body = req.body || {};
  try {
    const fetched = await proxyPool.fetchAll({ force: body.refresh === true });
    const verified = await proxyPool.verify({
      want: Math.min(Number(body.want) || 6, 25),
      timeoutMs: Math.min(Number(body.timeoutMs) || 6000, 20000),
    });
    res.json({
      ok: verified.ok,
      fetched,
      verified: { checked: verified.checked, proven: verified.proven },
      live: (verified.live || []).map((row) => ({ proxy: row.proxy, ip: row.ip, ms: row.ms })),
      error: verified.ok ? undefined : (verified.error || 'POOL_EMPTY'),
      warning: 'a public proxy sees every request and response that passes through it',
    });
  } catch (err) {
    res.status(502).json({ ok: false, error: 'POOL_FAILED', detail: String(err.message || err).slice(0, 300) });
  }
}));

/* Prove one operator-supplied proxy without starting a scan. */
app.post('/api/proxy/check', asyncRoute(async (req, res) => {
  const proxy = normaliseProxy((req.body || {}).proxy);
  if (proxy === null) return res.status(400).json({ ok: false, error: 'BAD_PROXY', detail: 'http(s):// or socks5://host:port' });
  if (!proxy) return res.status(400).json({ ok: false, error: 'NO_PROXY' });
  const result = await proxyPool.check(proxy);
  res.status(result.ok ? 200 : 502).json({
    ok: result.ok, ip: result.ip || '', ms: result.ms, error: result.error || undefined, proxy: proxyLabel(proxy),
  });
}));

app.delete('/api/proxy/pool', (req, res) => {
  proxyPool.reset();
  res.json({ ok: true, ...proxyPool.summary() });
});

app.get('/api/kb/cve/:id/template', (req, res) => {
  const result = cveRef.templateFor(req.params.id);
  if (!result.ok) {
    return res.status(result.error === 'NO_PROBE_FOR_PRIMITIVE' ? 422 : 404).json(result);
  }
  res.json(result);
});

/* -------------------------------- profile -------------------------------- *
 * Single-operator install: there is no account system, so "profile" is the
 * engagement banner shown in the console plus the guardrail snapshot. It is
 * written to config/operator.json and never holds a secret.
 * ------------------------------------------------------------------------ */

const OPERATOR_FILE = path.join(ROOT, 'config', 'operator.json');
const OPERATOR_FIELDS = {
  handle: 40,
  name: 80,
  role: 40,
  engagement: 80,
  program: 120,
  timezone: 40,
  notes: 400,
};
const DEFAULT_OPERATOR = {
  handle: 'operator',
  name: 'Local operator',
  role: 'Security engineer',
  engagement: 'Unassigned engagement',
  program: '—',
  timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
  notes: '',
};

function readOperator() {
  try {
    const raw = JSON.parse(fs.readFileSync(OPERATOR_FILE, 'utf8'));
    const clean = {};
    for (const [key, max] of Object.entries(OPERATOR_FIELDS)) {
      clean[key] = typeof raw[key] === 'string' ? raw[key].slice(0, max) : DEFAULT_OPERATOR[key];
    }
    return { ...DEFAULT_OPERATOR, ...clean };
  } catch (_) {
    return { ...DEFAULT_OPERATOR };
  }
}

function writeOperator(current, patch) {
  const next = { ...current };
  for (const [key, max] of Object.entries(OPERATOR_FIELDS)) {
    if (!(key in patch)) continue;
    const value = patch[key];
    if (typeof value !== 'string') {
      const err = new Error(`${key} must be a string`);
      err.code = 'INVALID_FIELD';
      throw err;
    }
    next[key] = clean(value).slice(0, max);
  }
  const tmp = `${OPERATOR_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(next, null, 2)}\n`, 'utf8');
  fs.renameSync(tmp, OPERATOR_FILE);
  return next;
}

app.get('/api/profile', (req, res) => {
  res.json({
    ok: true,
    operator: readOperator(),
    guardrails: {
      bind: `${BIND}:${PORT}`,
      loopbackOnly: ['127.0.0.1', '::1', 'localhost'].includes(BIND),
      outOfScope: SCOPE.outOfScope.length,
      blockedCidrs: SCOPE.blockedCidrs.length,
      redactionRules: REDACTION_RULES.length,
      shellExecution: false,
      maxConcurrentScans: MAX_CONCURRENT_SCANS,
      scanTimeoutMs: SCAN_TIMEOUT_MS,
      tokenRequired: Boolean(API_TOKEN),
    },
    storage: {
      database: { driver: store.driver, path: store.path },
      logs: LOG_DIR,
      reports: path.join(ROOT, 'security-reports'),
    },
    tools: toolReport(),
    counts: hunt.counts(),
    uptimeSec: Math.round(process.uptime()),
  });
});

app.patch('/api/profile', (req, res) => {
  const patch = req.body || {};
  const unknown = Object.keys(patch).filter((k) => !(k in OPERATOR_FIELDS));
  if (unknown.length) {
    return res.status(400).json({ ok: false, error: 'UNKNOWN_FIELD', detail: unknown.join(', ') });
  }
  try {
    const operator = writeOperator(readOperator(), patch);
    store.audit('profile.updated', { fields: Object.keys(patch) });
    res.json({ ok: true, operator });
  } catch (err) {
    if (err.code === 'INVALID_FIELD') {
      return res.status(400).json({ ok: false, error: err.code, detail: err.message });
    }
    throw err;
  }
});

/* ------------------------------- fallbacks ------------------------------ */

app.use('/api', (req, res) => res.status(404).json({ ok: false, error: 'NOT_FOUND' }));

app.use((err, req, res, next) => {
  const detail = clean(err.message || 'internal error');
  console.error(`[http] ${req.method} ${req.path} -> ${detail}`);
  store.audit('http.error', { path: req.path, error: detail });
  if (res.headersSent) return next(err);
  const status = err.type === 'entity.too.large' ? 413 : err.status || 500;
  res.status(status).json({ ok: false, error: 'INTERNAL_ERROR', detail: status === 500 ? 'see server log' : detail });
});

/* ========================================================================== *
 * 8. Boot + shutdown
 * ========================================================================== */

const LOOPBACK_BINDS = new Set(['127.0.0.1', '::1', 'localhost']);
if (!LOOPBACK_BINDS.has(BIND) && !API_TOKEN) {
  console.error(
    `\n  [fatal] NEXUS_BIND=${BIND} is not a loopback address and NEXUS_API_TOKEN is not set.\n` +
      '          Refusing to expose an unauthenticated scanner to the network.\n' +
      '          Either bind to 127.0.0.1, or set NEXUS_API_TOKEN first.\n'
  );
  process.exit(1);
}

/* A restart orphans in-flight loops: close them out instead of leaving a
   permanently "running" row in the UI. Scans need the same treatment as agent
   runs - a crash mid-pipeline otherwise leaves a phantom RUNNING row and an
   "active" count that no process backs. */
try {
  const reaped = store.reapAgentRuns();
  if (reaped) console.log(`[agent] closed ${reaped} interrupted run(s)`);
} catch (_) {}
try {
  const reapedScans = store.reapScans();
  if (reapedScans) console.log(`[scans] closed ${reapedScans} interrupted scan(s)`);
} catch (_) {}
try {
  const reapedScripts = store.reapScriptRuns();
  if (reapedScripts) console.log(`[scripts] closed ${reapedScripts} interrupted run(s)`);
} catch (_) {}

server.listen(PORT, BIND, () => {
  const url = `http://localhost:${PORT}`;
  console.log(`\n  NEXUS-BOUNTY backend ready  ->  ${url}`);
  console.log(`  bind        : ${BIND}:${PORT}${API_TOKEN ? ' (token required)' : ' (loopback, no token)'}`);
  console.log(`  database    : ${store.driver} @ ${store.path}`);
  if (store.driverNote) console.log(`  db note     : ${store.driverNote}`);
  console.log(`  ws terminal : ws://${BIND}:${PORT}/ws/terminal`);
  console.log(`  log dir     : ${LOG_DIR}`);
  console.log(`  guardrails  : shell=false, ${SCOPE.outOfScope.length} out-of-scope entries, ${SCOPE.blockedCidrs.length} blocked CIDRs`);
  for (const t of toolReport()) {
    const version = t.available ? (t.detail.match(/\((v[^)]+)\)/) || [])[1] || '' : t.detail;
    console.log(`  tool        : ${t.tool.padEnd(10)} ${(t.available ? 'ok' : 'MISSING').padEnd(7)} ${version}`);
  }
  console.log('');
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error(explainPortConflict(PORT));
  } else {
    console.error('[fatal]', err);
  }
  process.exit(1);
});

function shutdown(signal) {
  console.log(`\n[shutdown] ${signal} - terminating ${activeScans.size} tracked scan(s)`);
  for (const scan of activeScans.values()) {
    if (scan.pid) killTree(scan.pid);
    if (scan.status === 'running') store.finishScan(scan.id, 'killed', scan.stage, `signal:${signal}`);
  }
  clearInterval(heartbeat);
  try {
    for (const client of wss.clients) client.terminate();
    wss.close();
  } catch (_) {}
  server.close(() => {
    store.close();
    process.exit(0);
  });
  setTimeout(() => {
    store.close();
    process.exit(0);
  }, 3000).unref();
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('unhandledRejection', (err) => {
  console.error('[unhandled]', err);
  store.audit('unhandled.rejection', { error: clean(String(err?.message || err)) });
});

module.exports = { app, server, detectChallenge: challengeDetect.detectChallenge, edgeBodyVendor: challengeDetect.edgeBodyVendor, redact, validateDomain, parseScanTarget, isOutOfScope, vetTarget, killTree, recommendFor, parseProof, familiesForTags, normaliseScanOptions, agentOptions, mineJsEndpoints };