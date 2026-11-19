'use strict';

/**
 * NEXUS-BOUNTY :: injectable-surface extraction
 * ---------------------------------------------------------------------------
 * A URL crawl answers "which pages exist". It does not answer "where can I put
 * a payload", and on a modern SPA those are very different questions.
 *
 * Measured on a live Next.js target: 3,329 crawled URLs, of which 4 carried a
 * query parameter. The crawler was not broken — the injectable surface simply
 * is not in the links. It is in:
 *
 *   - form fields, including ones never submitted during the crawl;
 *   - JSON request bodies sent by XHR/fetch (the API the SPA actually calls);
 *   - GraphQL operation variables;
 *   - path segments that are really identifiers (/api/orders/123).
 *
 * This module turns captured traffic and page HTML into a list of *injection
 * points*, each naming the exact parameter, where it lives and how to send it.
 *
 * It is discovery, not scanning. No payload is generated and no request is
 * made here. Every function is pure so the extraction can be tested without a
 * browser, and the caller applies its own scope gate before using any result.
 */

const MAX_BODY_BYTES = 64 * 1024;
const MAX_PARAMS_PER_REQUEST = 40;
const MAX_DEPTH = 6;

/* Keys that are never a useful injection point: framework noise and tokens
   whose value must stay valid for the request to be accepted at all. */
const SKIP_KEYS = /^(?:__proto__|constructor|prototype|(?:_?csrf|xsrf)(?:[_-]?token)?|_token|authenticity[_-]?token|nonce|g-recaptcha-response|recaptcha|captcha|signature|sig|hmac)$/i;

const GRAPHQL_HINT = /\/graphql(?:$|[/?])/i;

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** Flatten a JSON body into dotted leaf paths. Arrays use [0] for the first item. */
function jsonLeaves(value, prefix = '', depth = 0, out = []) {
  if (out.length >= MAX_PARAMS_PER_REQUEST || depth > MAX_DEPTH) return out;
  if (Array.isArray(value)) {
    if (value.length) jsonLeaves(value[0], `${prefix}[0]`, depth + 1, out);
    return out;
  }
  if (isPlainObject(value)) {
    for (const [key, child] of Object.entries(value)) {
      if (SKIP_KEYS.test(key)) continue;
      const path = prefix ? `${prefix}.${key}` : key;
      jsonLeaves(child, path, depth + 1, out);
      if (out.length >= MAX_PARAMS_PER_REQUEST) break;
    }
    return out;
  }
  /* A leaf: string, number, boolean or null. All are replaceable. */
  if (prefix) out.push({ path: prefix, value: value === null ? '' : String(value).slice(0, 120) });
  return out;
}

/** Parse a urlencoded body into key/value pairs. */
function formLeaves(body) {
  const out = [];
  try {
    const params = new URLSearchParams(String(body));
    for (const [key, value] of params.entries()) {
      if (SKIP_KEYS.test(key)) continue;
      out.push({ path: key, value: String(value).slice(0, 120) });
      if (out.length >= MAX_PARAMS_PER_REQUEST) break;
    }
  } catch (_) { /* not a form body */ }
  return out;
}

/** Query parameters, minus the volatile ones that carry no identity. */
function queryLeaves(url) {
  let parsed;
  try { parsed = new URL(String(url)); } catch (_) { return []; }
  const out = [];
  for (const [key, value] of parsed.searchParams.entries()) {
    if (SKIP_KEYS.test(key)) continue;
    out.push({ path: key, value: String(value).slice(0, 120) });
    if (out.length >= MAX_PARAMS_PER_REQUEST) break;
  }
  return out;
}

/**
 * GraphQL variables. The operation name matters: two mutations on the same
 * /graphql URL are different endpoints, and collapsing them loses the surface.
 */
function graphqlLeaves(body) {
  let parsed;
  try { parsed = JSON.parse(String(body)); } catch (_) { return { operation: null, leaves: [] }; }
  const items = Array.isArray(parsed) ? parsed : [parsed];
  const first = items[0] || {};
  const operation = String(first.operationName || '').slice(0, 80) || null;
  const leaves = jsonLeaves(first.variables || {}, '', 0, []);
  return { operation, leaves, query: String(first.query || '').slice(0, 200) };
}

/**
 * Numeric or opaque-id path segments: /api/orders/123 → the id is an injection
 * point for IDOR/BOLA even though the URL has no query string.
 */
function pathSegments(url) {
  let parsed;
  try { parsed = new URL(String(url)); } catch (_) { return []; }
  const parts = parsed.pathname.split('/').filter(Boolean);
  const out = [];
  parts.forEach((segment, index) => {
    const numeric = /^\d+$/.test(segment);
    const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(segment);
    const opaque = /^[0-9a-f]{16,}$/i.test(segment) || /^[A-Za-z0-9_-]{20,}$/.test(segment);
    if (!numeric && !uuid && !opaque) return;
    out.push({
      index,
      segment,
      kind: numeric ? 'numeric-id' : uuid ? 'uuid' : 'opaque-id',
      template: `/${parts.map((p, i) => (i === index ? `{${p}}` : p)).join('/')}`,
    });
  });
  return out;
}

/**
 * Extract injection points from one captured request.
 *
 * @param {object} req { url, method, postData, contentType }
 * @returns {Array<{url,method,param,in,contentType,sample,operation?}>}
 */
function fromRequest(req = {}) {
  const url = String(req.url || '');
  if (!url) return [];
  const method = String(req.method || 'GET').toUpperCase();
  const contentType = String(req.contentType || '').toLowerCase();
  const body = req.postData ? String(req.postData).slice(0, MAX_BODY_BYTES) : '';
  const points = [];

  for (const leaf of queryLeaves(url)) {
    points.push({ url, method, param: leaf.path, in: 'query', contentType: '', sample: leaf.value });
  }

  if (body && method !== 'GET' && method !== 'HEAD') {
    if (GRAPHQL_HINT.test(url)) {
      const g = graphqlLeaves(body);
      for (const leaf of g.leaves) {
        points.push({
          url, method, param: leaf.path, in: 'graphql-variables',
          contentType: 'application/json', sample: leaf.value, operation: g.operation,
        });
      }
      /* With no variables the query string itself is the surface. */
      if (!g.leaves.length && g.query) {
        points.push({ url, method, param: 'query', in: 'graphql-query', contentType: 'application/json', sample: g.query, operation: g.operation });
      }
    } else if (contentType.includes('json') || /^\s*[{[]/.test(body)) {
      let parsed = null;
      try { parsed = JSON.parse(body); } catch (_) { parsed = null; }
      if (parsed !== null) {
        for (const leaf of jsonLeaves(parsed)) {
          points.push({ url, method, param: leaf.path, in: 'body-json', contentType: 'application/json', sample: leaf.value });
        }
      }
    } else if (contentType.includes('x-www-form-urlencoded') || /^[^=&\s]+=[^&]*(&|$)/.test(body)) {
      for (const leaf of formLeaves(body)) {
        points.push({ url, method, param: leaf.path, in: 'body-form', contentType: 'application/x-www-form-urlencoded', sample: leaf.value });
      }
    }
  }

  for (const seg of pathSegments(url)) {
    points.push({ url, method, param: seg.template, in: seg.kind, contentType: '', sample: seg.segment });
  }

  return points;
}

/**
 * Form fields from page HTML — including forms the crawl never submitted.
 * A login form's `username` is an injection point whether or not anyone logged in.
 */
function fromHtml(html, pageUrl) {
  const text = String(html || '');
  let base;
  try { base = new URL(String(pageUrl)); } catch (_) { return []; }
  const points = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let form;
  while ((form = formRe.exec(text)) !== null) {
    const attrs = form[1] || '';
    const inner = form[2] || '';
    const action = (/action\s*=\s*["']([^"']*)["']/i.exec(attrs) || [])[1] || '';
    const method = ((/method\s*=\s*["']([^"']*)["']/i.exec(attrs) || [])[1] || 'GET').toUpperCase();
    let target;
    try { target = new URL(action || base.href, base).href; } catch (_) { target = base.href; }
    const fieldRe = /<(?:input|textarea|select)\b([^>]*)>/gi;
    let field;
    while ((field = fieldRe.exec(inner)) !== null) {
      const fa = field[1] || '';
      const name = (/name\s*=\s*["']([^"']+)["']/i.exec(fa) || [])[1];
      if (!name || SKIP_KEYS.test(name)) continue;
      const type = ((/type\s*=\s*["']([^"']+)["']/i.exec(fa) || [])[1] || 'text').toLowerCase();
      if (['submit', 'button', 'image', 'reset', 'hidden'].includes(type)) continue;
      const value = (/value\s*=\s*["']([^"']*)["']/i.exec(fa) || [])[1] || '';
      points.push({
        url: target, method, param: name,
        in: method === 'GET' ? 'query' : 'body-form',
        contentType: method === 'GET' ? '' : 'application/x-www-form-urlencoded',
        sample: value.slice(0, 120), source: 'form', inputType: type,
      });
      if (points.length >= MAX_PARAMS_PER_REQUEST * 4) return points;
    }
  }
  return points;
}

/**
 * Next.js data routes. `/_next/data/<buildId>/path.json` mirrors a page's
 * server-side props and often accepts the same parameters the page does.
 */
function nextDataRoutes(html, pageUrl) {
  const text = String(html || '');
  const buildId = (/"buildId"\s*:\s*"([^"]+)"/.exec(text) || [])[1];
  if (!buildId) return [];
  let base;
  try { base = new URL(String(pageUrl)); } catch (_) { return []; }
  const path = base.pathname.replace(/\/+$/, '') || '/index';
  return [`${base.origin}/_next/data/${buildId}${path}.json`];
}

/** Dedupe by (url, method, param, in) and cap the total. */
function dedupe(points, cap = 400) {
  const seen = new Set();
  const out = [];
  for (const p of points) {
    const key = `${p.method} ${p.url} ${p.in} ${p.param}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(p);
    if (out.length >= cap) break;
  }
  return out;
}

/**
 * Build the injectable surface from captured traffic and page HTML.
 *
 * @param {object} input
 * @param {Array} input.requests  captured { url, method, postData, contentType }
 * @param {Array} input.pages     { url, html }
 * @param {Function} [input.allowUrl] scope gate applied to every result
 */
function surface({ requests = [], pages = [], allowUrl = null, cap = 400 } = {}) {
  const points = [];
  for (const req of requests) {
    if (allowUrl && !allowUrl(req.url)) continue;
    points.push(...fromRequest(req));
  }
  for (const page of pages) {
    if (allowUrl && !allowUrl(page.url)) continue;
    for (const p of fromHtml(page.html, page.url)) {
      if (allowUrl && !allowUrl(p.url)) continue;
      points.push(p);
    }
  }
  const extraUrls = [];
  for (const page of pages) {
    for (const u of nextDataRoutes(page.html, page.url)) {
      if (allowUrl && !allowUrl(u)) continue;
      extraUrls.push(u);
    }
  }
  const all = dedupe(points, cap);
  /* A URL with at least one injection point is a probeable endpoint. */
  const byUrl = new Map();
  for (const p of all) {
    if (!byUrl.has(p.url)) byUrl.set(p.url, []);
    byUrl.get(p.url).push(p);
  }
  return {
    points: all,
    urls: [...byUrl.keys()],
    extraUrls: [...new Set(extraUrls)],
    byUrl: Object.fromEntries(byUrl),
    counts: {
      points: all.length,
      urls: byUrl.size,
      query: all.filter((p) => p.in === 'query').length,
      bodyJson: all.filter((p) => p.in === 'body-json').length,
      bodyForm: all.filter((p) => p.in === 'body-form').length,
      graphql: all.filter((p) => p.in.startsWith('graphql')).length,
      pathIds: all.filter((p) => /-id$|^uuid$/.test(p.in)).length,
      forms: all.filter((p) => p.source === 'form').length,
    },
  };
}

module.exports = {
  surface, fromRequest, fromHtml, nextDataRoutes, dedupe,
  jsonLeaves, formLeaves, queryLeaves, graphqlLeaves, pathSegments,
  MAX_PARAMS_PER_REQUEST,
};