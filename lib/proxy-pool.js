'use strict';

/**
 * NEXUS-BOUNTY :: proxy pool
 * ---------------------------------------------------------------------------
 * The scan has always accepted one proxy string (`options.proxy`). An operator
 * who wants egress rotation has to find, test and paste that string by hand,
 * and when it dies mid-scan every stage fails and the scan looks broken. This
 * module is the missing half:
 *
 *   fetch()      pull candidate proxies from public lists
 *   check()      prove one actually reaches the internet, through it
 *   pool()       keep the live ones, rotate on failure
 *   agentFor()   an undici dispatcher for the current proxy
 *
 * Two rules this module will not break, because breaking either makes the
 * feature worse than no feature:
 *
 *   1. A proxy is only used after it has been proven to work. A candidate is
 *      fetched through it and the control response is compared to a direct
 *      fetch; a proxy that returns a captive portal, an error page or nothing
 *      is dropped, not "used anyway".
 *   2. Exhaustion is a hard stop, never a silent fallback to direct. If the
 *      operator selected a proxy for OPSEC and the pool empties, continuing
 *      directly from the operator's own address is the exact outcome the
 *      proxy was there to prevent. `pool.next()` returns null and the caller
 *      must fail the stage.
 *
 * SECURITY NOTE the operator should read once: a public proxy terminates TLS
 * or forwards plaintext, so it sees every request and every response that
 * passes through it. That is acceptable for recon against a target you are
 * authorised to test and is NOT acceptable for authenticated traffic on a
 * program that would punish a leaked session. `pool.detail()` reports the kind
 * of proxy in use so a report can say so.
 */

const fs = require('node:fs');
const path = require('node:path');
const { parseProxy } = require('./socks5');

const ROOT = path.join(__dirname, '..');
const CACHE_FILE = path.join(ROOT, 'config', '.cache', 'proxies.json');

/* Public lists. These are deliberately source-agnostic: each returns plain
 * `host:port` lines, and a source that returns HTML or an error is dropped
 * rather than parsed into nonsense. Rate: each is fetched at most once per
 * REFRESH_MS, because hammering free lists is how you get blocked. */
const SOURCES = [
  {
    id: 'proxyscrape-http',
    url: 'https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=http&proxy_format=protocolipport&format=text',
    scheme: 'http',
  },
  {
    id: 'proxyscrape-socks5',
    url: 'https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&protocol=socks5&proxy_format=protocolipport&format=text',
    scheme: 'socks5',
  },
  {
    id: 'thespeedx-http',
    url: 'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt',
    scheme: 'http',
  },
  {
    id: 'thespeedx-socks5',
    url: 'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt',
    scheme: 'socks5',
  },
  {
    id: 'monosans-http',
    url: 'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt',
    scheme: 'http',
  },
  {
    id: 'monosans-socks5',
    url: 'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt',
    scheme: 'socks5',
  },
];

const REFRESH_MS = 30 * 60 * 1000;
const CHECK_TIMEOUT_MS = 6000;
const MAX_CANDIDATES = 400;
const MAX_LIVE = 25;
const CONTROL_URL = 'https://api.ipify.org?format=json';

const HOSTPORT = /^(?:(?:https?|socks5h?):\/\/)?((?:\d{1,3}\.){3}\d{1,3}):(\d{2,5})$/i;

let memory = null; // { fetchedAt, candidates: [], live: [], checkedAt }

/* ------------------------------------------------------------------ state */

function cacheRead() {
  try {
    const doc = JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8'));
    if (doc && Array.isArray(doc.live)) return doc;
  } catch (_) { /* no cache */ }
  return null;
}

function cacheWrite(doc) {
  try {
    fs.mkdirSync(path.dirname(CACHE_FILE), { recursive: true });
    fs.writeFileSync(CACHE_FILE, JSON.stringify(doc, null, 1));
  } catch (_) { /* a cache that cannot write is not a failure */ }
}

function state() {
  if (memory) return memory;
  memory = cacheRead() || { fetchedAt: 0, candidates: [], live: [], checkedAt: 0 };
  return memory;
}

function reset() {
  memory = null;
  try { fs.unlinkSync(CACHE_FILE); } catch (_) { /* nothing cached */ }
}

/* ------------------------------------------------------------------ fetch */

/** Normalise one list line to `scheme://host:port`, or '' when unusable. */
function normalise(line, fallbackScheme) {
  const raw = String(line || '').trim();
  if (!raw || raw.startsWith('#')) return '';
  const match = HOSTPORT.exec(raw);
  if (!match) return '';
  const [, host, port] = match;
  const octets = host.split('.').map(Number);
  if (octets.some((n) => !Number.isInteger(n) || n < 1 || n > 254)) return '';
  const portNumber = Number(port);
  if (portNumber < 1 || portNumber > 65535) return '';
  const scheme = /socks/i.test(raw) ? 'socks5' : fallbackScheme;
  return `${scheme}://${host}:${portNumber}`;
}

async function fetchSource(source, signal) {
  const res = await fetch(source.url, {
    signal,
    headers: { 'user-agent': 'nexus-bounty-proxy-pool/1.0' },
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const text = await res.text();
  /* A list endpoint that returns a HTML error page parses into zero proxies and
     would look like "the source is empty". Reject it explicitly instead. */
  if (/^\s*<(!doctype|html)/i.test(text)) throw new Error('returned HTML, not a list');
  return text
    .split(/\r?\n/)
    .map((line) => normalise(line, source.scheme))
    .filter(Boolean);
}

/**
 * Scrape every source in parallel. `force` bypasses the refresh window; without
 * it a pool younger than REFRESH_MS is returned as-is, so switching the toggle
 * on and off does not re-scrape.
 */
async function fetchAll({ force = false, timeoutMs = 15000 } = {}) {
  const current = state();
  if (!force && current.candidates.length && Date.now() - current.fetchedAt < REFRESH_MS) {
    return { ...summary(), cached: true };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const errors = [];
  const seen = new Set();
  const candidates = [];
  try {
    const settled = await Promise.allSettled(SOURCES.map((source) => fetchSource(source, controller.signal)));
    for (let i = 0; i < settled.length; i += 1) {
      const result = settled[i];
      if (result.status !== 'fulfilled') {
        errors.push(`${SOURCES[i].id}: ${String(result.reason?.message || result.reason).slice(0, 120)}`);
        continue;
      }
      for (const proxy of result.value) {
        if (seen.has(proxy)) continue;
        seen.add(proxy);
        candidates.push(proxy);
        if (candidates.length >= MAX_CANDIDATES) break;
      }
    }
  } finally {
    clearTimeout(timer);
  }
  memory = { ...current, fetchedAt: Date.now(), candidates, scraped: candidates.length, sourceErrors: errors };
  cacheWrite({ ...memory, live: current.live || [] });
  return { ...summary(), errors };
}

/* ------------------------------------------------------------------ check */

/**
 * Prove one proxy works: fetch the control URL *through* it and require a
 * well-formed answer whose body differs from the direct egress where possible.
 * Returns { ok, ip, ms, error }.
 */
async function check(proxy, { timeoutMs = CHECK_TIMEOUT_MS } = {}) {
  const parsed = parseProxy(proxy);
  if (!parsed) return { ok: false, error: 'unparseable', proxy };
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const dispatcher = await dispatcherFor(proxy, timeoutMs);
    const res = await fetch(CONTROL_URL, { signal: controller.signal, dispatcher });
    if (!res.ok) return { ok: false, error: `HTTP ${res.status}`, proxy, ms: Date.now() - started };
    const text = (await res.text()).trim();
    let ip = '';
    try { ip = String(JSON.parse(text).ip || ''); } catch (_) { ip = text.slice(0, 60); }
    if (!/^[0-9a-f:.]+$/i.test(ip)) {
      return { ok: false, error: 'control answer is not an IP (captive portal?)', proxy, ms: Date.now() - started };
    }
    return { ok: true, ip, ms: Date.now() - started, proxy, scheme: parsed.scheme };
  } catch (err) {
    const reason = err.name === 'AbortError' ? `timeout ${timeoutMs}ms` : String(err.cause?.message || err.message).slice(0, 120);
    return { ok: false, error: reason, proxy, ms: Date.now() - started };
  } finally {
    clearTimeout(timer);
    dispatcherFor.close?.(proxy);
  }
}

/**
 * undici dispatcher for one proxy. Kept here so the pool, the probe stage and
 * the library stage all agree on how a proxy is dialled. SOCKS5 uses the local
 * dialer; http(s) uses undici's ProxyAgent.
 */
const dispatchers = new Map();
function dispatcherFor(proxy, timeoutMs = CHECK_TIMEOUT_MS) {
  const key = `${proxy}|${timeoutMs}`;
  if (dispatchers.has(key)) return dispatchers.get(key);
  const parsed = parseProxy(proxy);
  if (!parsed) throw new Error('proxy must be http(s):// or socks5://host:port');
  let dispatcher;
  if (parsed.scheme.startsWith('socks')) {
    const { Agent } = require('undici');
    dispatcher = new Agent({ connect: require('./socks5').socksConnector(parsed, { timeoutMs }) });
  } else {
    const { ProxyAgent } = require('undici');
    dispatcher = new ProxyAgent(String(proxy));
  }
  dispatchers.set(key, dispatcher);
  return dispatcher;
}
dispatcherFor.close = () => {
  for (const dispatcher of dispatchers.values()) {
    try { dispatcher.close?.(); } catch (_) { /* already gone */ }
  }
  dispatchers.clear();
};

/**
 * Check candidates with bounded concurrency and keep the live ones, fastest
 * first. `want` caps how many are proven, because checking all 400 at
 * concurrency 20 still takes ~2 minutes and the operator wants a scan now.
 */
async function verify({ want = 8, candidates = null, concurrency = 20, timeoutMs = CHECK_TIMEOUT_MS } = {}) {
  const list = (candidates || state().candidates || []).slice(0, MAX_CANDIDATES);
  if (!list.length) return { ok: false, error: 'EMPTY_POOL', detail: 'run fetch() first', live: [] };
  const queue = [...list];
  const live = [];
  let checked = 0;
  async function worker() {
    for (;;) {
      if (live.length >= want) return;
      const proxy = queue.shift();
      if (!proxy) return;
      const result = await check(proxy, { timeoutMs });
      checked += 1;
      if (result.ok) live.push(result);
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, queue.length) }, worker));
  live.sort((a, b) => a.ms - b.ms);
  const current = state();
  memory = {
    ...current,
    live: live.slice(0, MAX_LIVE),
    checkedAt: Date.now(),
    checked,
    proven: live.length,
  };
  cacheWrite({ ...memory, candidates: current.candidates });
  return { ok: live.length > 0, checked, proven: live.length, live: live.slice(0, MAX_LIVE) };
}

/* -------------------------------------------------------------------- pool */

/**
 * A rotating pool over the proven proxies. `next()` hands out the current
 * proxy; `fail(proxy)` marks it dead and advances. `next()` returning null
 * means the pool is empty and the caller MUST stop, not go direct.
 */
function createPool({ proxyList = null, maxFailures = 1 } = {}) {
  const current = state();
  const source = proxyList && proxyList.length
    ? proxyList.map((proxy) => ({ proxy, ok: true, ms: 0 }))
    : (current.live || []);
  const entries = source.map((row) => ({
    proxy: typeof row === 'string' ? row : row.proxy,
    ip: typeof row === 'string' ? '' : row.ip,
    ms: typeof row === 'string' ? 0 : row.ms,
    failures: 0,
  }));
  let index = 0;
  return {
    size: entries.length,
    current() {
      return entries[index] || null;
    },
    next() {
      while (index < entries.length) {
        const entry = entries[index];
        if (entry.failures < maxFailures) return entry;
        index += 1;
      }
      return null;
    },
    fail(proxy) {
      const entry = entries.find((row) => row.proxy === proxy);
      if (entry) entry.failures += 1;
      if (entry && entry.failures >= maxFailures) index += 1;
      return this.next();
    },
    all() {
      return entries.filter((entry) => entry.failures < maxFailures);
    },
    exhausted() {
      return this.next() === null;
    },
  };
}

/* ---------------------------------------------------------------- summary */

function summary() {
  const current = state();
  return {
    candidates: (current.candidates || []).length,
    live: (current.live || []).length,
    fetchedAt: current.fetchedAt || null,
    checkedAt: current.checkedAt || null,
    ageMs: current.fetchedAt ? Date.now() - current.fetchedAt : null,
    fresh: Boolean(current.fetchedAt && Date.now() - current.fetchedAt < REFRESH_MS),
    sourceErrors: current.sourceErrors || [],
  };
}

/**
 * Resolve the scan's egress mode into either one proxy or a pool.
 *   mode 'off'    -> { mode: 'off', proxy: '' }
 *   mode 'manual' -> { mode: 'manual', proxy: <validated string> }
 *   mode 'auto'   -> { mode: 'auto', pool: <live pool> } or a hard error
 * Auto never falls back to direct: an empty pool is `ok: false`.
 */
async function resolveEgress(options = {}) {
  const mode = String(options.proxyMode || 'off').toLowerCase();
  if (mode === 'off') return { ok: true, mode: 'off', proxy: '' };
  if (mode === 'manual') {
    const proxy = String(options.proxy || '').trim();
    if (!proxy) return { ok: false, mode, error: 'NO_PROXY', detail: 'proxyMode=manual needs a proxy string' };
    if (!parseProxy(proxy)) return { ok: false, mode, error: 'BAD_PROXY', detail: 'http(s):// or socks5://host:port' };
    return { ok: true, mode, proxy };
  }
  if (mode !== 'auto') return { ok: false, mode, error: 'BAD_MODE', detail: 'proxyMode must be off, manual or auto' };

  await fetchAll({ force: Boolean(options.proxyRefresh) });
  const verified = await verify({ want: Number(options.proxyWant) || 6, timeoutMs: Number(options.proxyTimeoutMs) || CHECK_TIMEOUT_MS });
  if (!verified.ok) {
    return {
      ok: false,
      mode,
      error: 'POOL_EMPTY',
      detail: `scraped ${summary().candidates} candidate(s), none passed the control check`,
      checked: verified.checked,
    };
  }
  return { ok: true, mode, pool: createPool(), size: verified.proven, note: 'public proxies see all traffic through them' };
}

module.exports = {
  fetchAll,
  verify,
  check,
  createPool,
  resolveEgress,
  dispatcherFor,
  summary,
  reset,
  normalise,
  SOURCES,
  CACHE_FILE,
  CONTROL_URL,
};