'use strict';

/**
 * NEXUS-BOUNTY :: script execution engine
 * ---------------------------------------------------------------------------
 * One template run is one target, one budget, one timeout, and a stream of
 * structured findings. Templates are trusted code from this repository; they
 * are not user-supplied, so they run in-process. What is *not* trusted is the
 * target: every request goes through the scope gate before a socket opens.
 *
 * Design rules:
 *   - A template never touches fetch directly. `ctx.http` gives it a bounded,
 *     timeout-controlled, redirect-manual client and enforces same-host by
 *     default.
 *   - A request that times out returns `{ ok:false, error:'timeout' }` instead
 *     of throwing, so a blind spot becomes evidence rather than a dead run.
 *   - The budget is a hard cap. `ctx.http` throws BUDGET and the engine keeps
 *     the findings collected so far.
 */

const crypto = require('node:crypto');
const httpModule = require('node:http');
const httpsModule = require('node:https');
const registry = require('./registry');

const MAX_BODY = 512 * 1024;
const DEFAULT_TIMEOUT_MS = 12_000;
const DEFAULT_RUN_TIMEOUT_MS = 120_000;
const DEFAULT_BUDGET = 120;
const DEFAULT_UA =
  process.env.NEXUS_SCRIPT_UA ||
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const SEVERITY_MAP = { critical: 'Critical', high: 'High', medium: 'High', med: 'Med', low: 'Low', info: 'Low' };

function normalizeTarget(input) {
  let raw = String(input || '').trim();
  if (!raw) throw new Error('target is required');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = `https://${raw}`;
  const url = new URL(raw);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('target must be http(s)');
  }
  url.hash = '';
  return url;
}

function coerce(value, type) {
  if (type === 'number') {
    const n = Number(value);
    return Number.isFinite(n) ? n : 0;
  }
  if (type === 'boolean') return value === true || value === 'true' || value === '1' || value === 'on';
  return value === undefined || value === null ? '' : String(value);
}

function mergeParams(template, input = {}) {
  const params = {};
  for (const spec of template.params || []) {
    const has = Object.prototype.hasOwnProperty.call(input, spec.name);
    const raw = has ? input[spec.name] : spec.default;
    params[spec.name] = coerce(raw, spec.type || 'string');
    if (spec.required && (params[spec.name] === '' || params[spec.name] === undefined)) {
      throw new Error(`parameter "${spec.label || spec.name}" is required`);
    }
  }
  /* Keep operator-supplied params the template did not declare, so a future
     template can accept an experimental knob without a registry change. */
  for (const [key, value] of Object.entries(input || {})) {
    if (!(key in params) && /^[a-zA-Z][a-zA-Z0-9_]*$/.test(key)) params[key] = value;
  }
  return params;
}

function createContext({ template, target, params, options, emit }) {
  const base = normalizeTarget(target);
  const budget = { used: 0, max: Math.max(1, Math.min(1000, Number(options.maxRequests) || DEFAULT_BUDGET)) };
  const findings = [];
  const logs = [];
  const errors = [];
  const headers = {
    'User-Agent': options.userAgent || DEFAULT_UA,
    Accept: options.accept || '*/*',
  };
  if (options.cookie) headers.Cookie = String(options.cookie);
  for (const [key, value] of Object.entries(options.headers || {})) {
    if (/^[a-zA-Z0-9-]+$/.test(key)) headers[key] = String(value);
  }

  const emitEvent = (type, data) => {
    if (typeof emit !== 'function') return;
    try { emit({ type, data }); } catch (_) { /* a dead socket must not kill the run */ }
  };

  const log = (message) => {
    const line = String(message ?? '');
    logs.push(line);
    if (logs.length > 500) logs.shift();
    emitEvent('log', { line });
  };

  const finding = (input = {}) => {
    const severity = SEVERITY_MAP[String(input.severity || template.severity).toLowerCase()] || 'Med';
    const item = {
      severity,
      title: String(input.title || template.name).slice(0, 300),
      endpoint: String(input.endpoint || base.toString()).slice(0, 2048),
      param: input.param ? String(input.param).slice(0, 120) : '',
      payload: input.payload ? String(input.payload).slice(0, 500) : '',
      confidence: ['confirmed', 'likely', 'heuristic'].includes(input.confidence)
        ? input.confidence
        : 'likely',
      evidence: input.evidence ?? '',
      note: input.note ? String(input.note).slice(0, 1000) : '',
      at: new Date().toISOString(),
    };
    findings.push(item);
    emitEvent('finding', item);
    return item;
  };

  const url = (pathOrUrl, query) => {
    const next = new URL(pathOrUrl, base);
    if (query && typeof query === 'object') {
      for (const [key, value] of Object.entries(query)) {
        if (value === undefined || value === null) continue;
        next.searchParams.set(key, String(value));
      }
    }
    return next.toString();
  };

  async function http(pathOrUrl, opts = {}) {
    if (budget.used >= budget.max) {
      const err = new Error(`request budget exhausted (${budget.max})`);
      err.code = 'BUDGET';
      throw err;
    }
    const targetUrl = new URL(pathOrUrl, base);
    if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:') {
      return { ok: false, status: 0, error: 'non-http scheme', url: targetUrl.toString(), timeMs: 0 };
    }
    if (!opts.allowCrossHost && targetUrl.hostname !== base.hostname) {
      return {
        ok: false,
        status: 0,
        error: `cross-host request blocked: ${targetUrl.hostname}`,
        url: targetUrl.toString(),
        timeMs: 0,
      };
    }

    budget.used += 1;
    const method = String(opts.method || 'GET').toUpperCase();
    const timeoutMs = Math.max(500, Math.min(60_000, Number(opts.timeoutMs) || Number(options.timeoutMs) || DEFAULT_TIMEOUT_MS));
    if (options.delayMs) await sleep(options.delayMs);

    const requestHeaders = { 'Accept-Encoding': 'identity', ...headers, ...(opts.headers || {}) };
    let body = opts.body;
    if (body && typeof body === 'object' && !(body instanceof Buffer)) {
      body = JSON.stringify(body);
      if (!Object.keys(requestHeaders).some((key) => key.toLowerCase() === 'content-type')) {
        requestHeaders['Content-Type'] = 'application/json';
      }
    }

    /* fetch() strips Origin, Host and Cookie as forbidden header names, which
       makes CORS, host-header and cache-poisoning probes silently test nothing.
       node:http does not have that restriction, so the engine uses it directly
       and keeps redirects manual. */
    return new Promise((resolve) => {
      const started = Date.now();
      let settled = false;
      const finish = (value) => {
        if (settled) return;
        settled = true;
        resolve(value);
      };
      const lib = targetUrl.protocol === 'https:' ? httpsModule : httpModule;
      const request = lib.request({
        protocol: targetUrl.protocol,
        hostname: targetUrl.hostname,
        port: targetUrl.port || (targetUrl.protocol === 'https:' ? 443 : 80),
        path: `${targetUrl.pathname}${targetUrl.search}`,
        method,
        headers: requestHeaders,
        rejectUnauthorized: !opts.insecure,
      }, (response) => {
        const chunks = [];
        let size = 0;
        let truncated = false;
        response.on('data', (chunk) => {
          size += chunk.length;
          if (size <= MAX_BODY) chunks.push(chunk);
          else {
            truncated = true;
            response.destroy();
          }
        });
        response.on('end', () => {
          const responseHeaders = {};
          for (const [key, value] of Object.entries(response.headers)) {
            responseHeaders[key.toLowerCase()] = Array.isArray(value) ? value.join(', ') : value;
          }
          finish({
            ok: true,
            status: response.statusCode || 0,
            headers: responseHeaders,
            setCookie: response.headers['set-cookie'] || [],
            body: Buffer.concat(chunks).toString('utf8').slice(0, MAX_BODY),
            truncated,
            timeMs: Date.now() - started,
            url: targetUrl.toString(),
            location: responseHeaders.location || '',
          });
        });
        response.on('error', (err) => finish({
          ok: false, status: 0, error: String(err.message || err), timeMs: Date.now() - started, url: targetUrl.toString(),
        }));
      });
      request.on('error', (err) => {
        const message = err && err.message === 'timeout' ? 'timeout' : String(err.message || err);
        finish({ ok: false, status: 0, error: message, timeMs: Date.now() - started, url: targetUrl.toString() });
      });
      request.setTimeout(timeoutMs, () => request.destroy(new Error('timeout')));
      if (body && method !== 'GET' && method !== 'HEAD') request.write(body);
      request.end();
    });
  }

  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, Math.max(0, Math.min(30_000, ms))));

  return {
    template,
    target: base.toString(),
    base,
    params,
    options,
    budget,
    findings,
    logs,
    errors,
    http,
    url,
    log,
    finding,
    sleep,
    marker: (prefix = 'nx') => `${prefix}${crypto.randomBytes(4).toString('hex')}`,
    encode: encodeURIComponent,
    decode: decodeURIComponent,
  };
}

async function runTemplate(template, input = {}) {
  if (!template) throw new Error('unknown script template');
  const params = mergeParams(template, input.params || {});
  const options = {
    maxRequests: input.maxRequests,
    timeoutMs: input.timeoutMs,
    runTimeoutMs: input.runTimeoutMs,
    userAgent: input.userAgent,
    cookie: input.cookie,
    headers: input.headers,
    accept: input.accept,
  };
  const events = [];
  const ctx = createContext({
    template,
    target: input.target,
    params,
    options,
    emit: (event) => {
      events.push(event);
      if (typeof input.onEvent === 'function') input.onEvent(event);
    },
  });

  const startedAt = Date.now();
  const runTimeoutMs = Math.max(1000, Math.min(300_000, Number(options.runTimeoutMs) || DEFAULT_RUN_TIMEOUT_MS));
  let timer;
  try {
    await Promise.race([
      Promise.resolve(template.run(ctx)),
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          const err = new Error(`script timed out after ${Math.round(runTimeoutMs / 1000)}s`);
          err.code = 'TIMEOUT';
          reject(err);
        }, runTimeoutMs);
        timer.unref?.();
      }),
    ]);
    return {
      ok: true,
      scriptId: template.id,
      name: template.name,
      target: ctx.target,
      findings: ctx.findings,
      logs: ctx.logs,
      requests: ctx.budget.used,
      durationMs: Date.now() - startedAt,
    };
  } catch (err) {
    return {
      ok: false,
      scriptId: template.id,
      name: template.name,
      target: ctx.target,
      error: err.code === 'BUDGET' ? 'request budget exhausted' : String(err.message || err),
      findings: ctx.findings,
      logs: ctx.logs,
      requests: ctx.budget.used,
      durationMs: Date.now() - startedAt,
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function runScript(id, input = {}) {
  const template = registry.get(id);
  if (!template) {
    const err = new Error(`unknown script "${id}"`);
    err.code = 'UNKNOWN_SCRIPT';
    throw err;
  }
  return runTemplate(template, input);
}

module.exports = {
  runTemplate,
  runScript,
  normalizeTarget,
  mergeParams,
  MAX_BODY,
  DEFAULT_BUDGET,
};