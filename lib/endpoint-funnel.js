'use strict';

/**
 * NEXUS-BOUNTY :: Endpoint Scoring, Deduplication, Nuclei Budget & Stage Timing
 * Extracted from server.js (Phase 3B).
 */

const fs = require('node:fs');
const { spawn } = require('node:child_process');

function createEndpointFunnel({ killTree, NUCLEI_INTERACTSH = false }) {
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

  return {
    STAGE_TIME_SHARE,
    STAGE_MIN_MS,
    stripAnsi,
    parseDnsxRecord,
    readLines,
    parseNucleiStats,
    endpointScore,
    normaliseEndpoint,
    isStaticEndpoint,
    rankNucleiEndpoints,
    endpointSelectionStats,
    countNucleiTemplates,
    fitEndpointsToBudget,
    planStageTimeout,
    humanDuration,
    stageTimeInfo,
  };
}

module.exports = { createEndpointFunnel };
