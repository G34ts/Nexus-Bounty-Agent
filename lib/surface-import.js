'use strict';

/**
 * NEXUS-BOUNTY :: Authenticated .HAR & OpenAPI / Swagger Surface Importer
 * -----------------------------------------------------------------------
 * Parses browser-exported HAR 1.2 recordings or OpenAPI 3.x / Swagger 2.0
 * JSON specifications into strictly scope-gated API endpoints, parameter
 * shapes, and optional in-memory auth role candidates (never persisted or
 * logged to disk).
 */

const STATIC_EXT_RE = /\.(?:png|jpe?g|gif|webp|ico|svg|bmp|tiff?|woff2?|ttf|otf|eot|css|map|mp4|webm|mp3|wav|pdf|zip|gz|br|mjs)$/i;
const TRACKER_HOST_RE = /(?:^|\.)(?:google-analytics\.com|googletagmanager\.com|doubleclick\.net|facebook\.net|connect\.facebook\.net|hotjar\.com|sentry\.io|datadoghq\.com|segment\.io|segment\.com|mixpanel\.com|amplitude\.com|intercom\.io|intercomcdn\.com|cloudflareinsights\.com|newrelic\.com|nr-data\.net|clarity\.ms|fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com)$/i;
const VALID_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

function safeJsonParse(raw) {
  if (raw && typeof raw === 'object') return raw;
  if (typeof raw !== 'string') return null;
  try {
    return JSON.parse(raw);
  } catch (_) {
    return null;
  }
}

function normalizePathShape(pathname) {
  return String(pathname || '/')
    .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, '/{uuid}')
    .replace(/\/[0-9a-f]{24}(?=\/|$)/gi, '/{oid}')
    .replace(/\/\d{2,}(?=\/|$)/g, '/{id}')
    .replace(/\/+$/, '') || '/';
}

function collectJsonKeys(obj, prefix = '', out = new Set(), depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 2 || out.size >= 40) return out;
  if (Array.isArray(obj)) {
    if (obj.length && typeof obj[0] === 'object') collectJsonKeys(obj[0], prefix, out, depth + 1);
    return out;
  }
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k;
    out.add(key);
    if (v && typeof v === 'object' && !Array.isArray(v) && depth < 2) {
      collectJsonKeys(v, key, out, depth + 1);
    }
    if (out.size >= 40) break;
  }
  return out;
}

function extractBodyKeys(postData) {
  if (!postData || typeof postData !== 'object') return [];
  const keys = new Set();
  if (Array.isArray(postData.params)) {
    for (const p of postData.params) {
      if (p && p.name) keys.add(String(p.name).slice(0, 80));
    }
  }
  const text = typeof postData.text === 'string' ? postData.text.trim() : '';
  if (text.startsWith('{') || text.startsWith('[')) {
    const parsed = safeJsonParse(text);
    if (parsed) collectJsonKeys(parsed, '', keys, 0);
  } else if (text && text.includes('=') && (!postData.mimeType || /x-www-form-urlencoded/i.test(postData.mimeType))) {
    try {
      const sp = new URLSearchParams(text);
      for (const k of sp.keys()) keys.add(String(k).slice(0, 80));
    } catch (_) { /* ignore */ }
  }
  return [...keys].slice(0, 25);
}

function checkHostAllowed(rawUrl, { isOutOfScope, allowUrl } = {}) {
  let u;
  try {
    u = new URL(rawUrl);
  } catch (_) {
    return { ok: false, reason: 'invalid_url' };
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return { ok: false, reason: 'unsupported_scheme' };
  }
  const host = u.hostname.toLowerCase();
  if (TRACKER_HOST_RE.test(host)) {
    return { ok: false, reason: 'third_party_tracker' };
  }
  if (typeof isOutOfScope === 'function' && isOutOfScope(host)) {
    return { ok: false, reason: 'out_of_scope' };
  }
  if (typeof allowUrl === 'function') {
    const verdict = allowUrl(u.toString());
    if (verdict === false || (verdict && verdict.ok === false)) {
      return { ok: false, reason: (verdict && verdict.reason) || 'scope_target_gate' };
    }
  }
  return { ok: true, url: u };
}

function buildSuggestedFocus(endpoints, hosts) {
  if (!endpoints.length) return '';
  const prefixCounts = new Map();
  for (const ep of endpoints) {
    const segs = String(ep.pathShape || '/').split('/').filter(Boolean);
    const prefix = segs.length >= 2 ? `/${segs[0]}/${segs[1]}/*` : (segs.length === 1 ? `/${segs[0]}/*` : '/');
    prefixCounts.set(prefix, (prefixCounts.get(prefix) || 0) + 1);
  }
  const topPrefixes = [...prefixCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([p]) => p);
  const hostList = hosts.slice(0, 3).join(', ');
  return `Focus strictly on imported authenticated API routes (${topPrefixes.join(', ')}) on ${hostList}. Prioritize BOLA/IDOR, BFLA, and multi-step business-logic checks using captured parameters.`;
}

function parseHar(doc, { isOutOfScope, allowUrl, includeAuth = false, maxEndpoints = 250 } = {}) {
  const entries = (doc && doc.log && Array.isArray(doc.log.entries)) ? doc.log.entries : [];
  const byKey = new Map();
  const hosts = new Set();
  const authByHost = new Map();
  let droppedStatic = 0;
  let droppedOutOfScope = 0;

  for (const entry of entries) {
    const req = entry && entry.request;
    if (!req || !req.url) continue;
    const method = String(req.method || 'GET').toUpperCase();
    if (!VALID_METHODS.has(method) || method === 'OPTIONS') continue;

    const checked = checkHostAllowed(req.url, { isOutOfScope, allowUrl });
    if (!checked.ok) {
      droppedOutOfScope += 1;
      continue;
    }
    const u = checked.url;
    if (STATIC_EXT_RE.test(u.pathname)) {
      droppedStatic += 1;
      continue;
    }

    const respMime = String(entry.response && entry.response.content && entry.response.content.mimeType || '').toLowerCase();
    if (/^(?:image|font|audio|video)\/|text\/css/.test(respMime)) {
      droppedStatic += 1;
      continue;
    }

    const host = u.hostname.toLowerCase();
    hosts.add(host);
    const pathShape = normalizePathShape(u.pathname);
    const dedupKey = `${method} ${u.origin}${pathShape}`;

    const queryKeys = new Set();
    for (const k of u.searchParams.keys()) queryKeys.add(String(k).slice(0, 80));
    const bodyKeys = extractBodyKeys(req.postData);

    const headers = Array.isArray(req.headers) ? req.headers : [];
    const reqMime = String((req.postData && req.postData.mimeType) || '').split(';')[0].trim();

    if (includeAuth && !authByHost.has(host)) {
      let authorization = '';
      let cookie = '';
      for (const h of headers) {
        if (!h || !h.name || !h.value) continue;
        const n = String(h.name).toLowerCase();
        if (n === 'authorization' && !authorization) authorization = String(h.value).trim();
        else if (n === 'cookie' && !cookie) cookie = String(h.value).trim();
      }
      if (authorization || cookie) {
        authByHost.set(host, {
          host,
          hasAuthorization: Boolean(authorization),
          hasCookie: Boolean(cookie),
          ...(authorization ? { authorization } : {}),
          ...(cookie ? { cookie } : {}),
        });
      }
    }

    const existing = byKey.get(dedupKey);
    if (existing) {
      for (const qk of queryKeys) existing.queryKeys.add(qk);
      for (const bk of bodyKeys) existing.bodyKeys.add(bk);
      existing.hits += 1;
    } else if (byKey.size < maxEndpoints) {
      const cleanUrl = `${u.origin}${u.pathname}${u.search ? u.search.slice(0, 180) : ''}`;
      byKey.set(dedupKey, {
        method,
        url: cleanUrl,
        origin: u.origin,
        host,
        path: u.pathname,
        pathShape,
        status: Number(entry.response && entry.response.status) || 0,
        contentType: reqMime || respMime.split(';')[0].trim(),
        queryKeys,
        bodyKeys: new Set(bodyKeys),
        hits: 1,
      });
    }
  }

  const endpoints = [...byKey.values()].map((ep) => ({
    method: ep.method,
    url: ep.url,
    origin: ep.origin,
    host: ep.host,
    path: ep.path,
    pathShape: ep.pathShape,
    status: ep.status,
    contentType: ep.contentType,
    queryKeys: [...ep.queryKeys].slice(0, 20),
    bodyKeys: [...ep.bodyKeys].slice(0, 25),
    hits: ep.hits,
  }));

  const hostArr = [...hosts];
  return {
    ok: true,
    format: 'har',
    totalParsed: entries.length,
    inScopeCount: endpoints.length,
    droppedStatic,
    droppedOutOfScope,
    hosts: hostArr,
    endpoints,
    authCandidates: includeAuth ? [...authByHost.values()] : [],
    suggestedFocus: buildSuggestedFocus(endpoints, hostArr),
  };
}

function extractSchemaProps(schema, out = new Set(), depth = 0) {
  if (!schema || typeof schema !== 'object' || depth > 2 || out.size >= 30) return out;
  if (schema.properties && typeof schema.properties === 'object') {
    for (const [k, v] of Object.entries(schema.properties)) {
      out.add(String(k).slice(0, 80));
      if (v && typeof v === 'object' && v.properties && depth < 2) {
        extractSchemaProps(v, out, depth + 1);
      }
      if (out.size >= 30) break;
    }
  }
  if (Array.isArray(schema.allOf)) {
    for (const sub of schema.allOf) extractSchemaProps(sub, out, depth + 1);
  }
  return out;
}

function parseOpenApi(doc, { baseUrl = '', isOutOfScope, allowUrl, maxEndpoints = 250 } = {}) {
  let originBase = String(baseUrl || '').trim().replace(/\/+$/, '');
  if (!originBase) {
    if (Array.isArray(doc.servers) && doc.servers[0] && typeof doc.servers[0].url === 'string') {
      originBase = doc.servers[0].url.trim().replace(/\/+$/, '');
    } else if (doc.host) {
      const scheme = (Array.isArray(doc.schemes) && doc.schemes[0]) || 'https';
      const bp = String(doc.basePath || '').replace(/\/+$/, '');
      originBase = `${scheme}://${doc.host}${bp}`;
    }
  }
  if (!originBase || !/^https?:\/\//i.test(originBase)) {
    return {
      ok: false,
      error: 'OPENAPI_BASE_URL_REQUIRED',
      detail: 'OpenAPI spec has no absolute servers/host URL — supply a Base URL (e.g. https://api.example.com).',
    };
  }

  const paths = (doc && doc.paths && typeof doc.paths === 'object') ? doc.paths : {};
  const endpoints = [];
  const hosts = new Set();
  let totalParsed = 0;
  let droppedOutOfScope = 0;

  for (const [rawPath, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== 'object') continue;
    const sharedParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];
    for (const [mKey, op] of Object.entries(pathItem)) {
      const method = String(mKey || '').toUpperCase();
      if (!VALID_METHODS.has(method) || !op || typeof op !== 'object') continue;
      totalParsed += 1;

      const relPath = rawPath.startsWith('/') ? rawPath : `/${rawPath}`;
      const samplePath = relPath.replace(/\{[^}]+\}/g, '1');
      const fullUrl = `${originBase}${samplePath}`;
      const checked = checkHostAllowed(fullUrl, { isOutOfScope, allowUrl });
      if (!checked.ok) {
        droppedOutOfScope += 1;
        continue;
      }
      const u = checked.url;
      hosts.add(u.hostname.toLowerCase());

      const queryKeys = new Set();
      const bodyKeys = new Set();
      const allParams = [...sharedParams, ...(Array.isArray(op.parameters) ? op.parameters : [])];
      for (const p of allParams) {
        if (!p || !p.name) continue;
        if (p.in === 'query') queryKeys.add(String(p.name).slice(0, 80));
        else if (p.in === 'body' && p.schema) extractSchemaProps(p.schema, bodyKeys);
        else if (p.in === 'formData') bodyKeys.add(String(p.name).slice(0, 80));
      }
      if (op.requestBody && op.requestBody.content && typeof op.requestBody.content === 'object') {
        const jsonMedia = op.requestBody.content['application/json']
          || Object.values(op.requestBody.content)[0];
        if (jsonMedia && jsonMedia.schema) extractSchemaProps(jsonMedia.schema, bodyKeys);
      }

      const basePathname = (() => {
        try { return new URL(originBase).pathname.replace(/\/+$/, ''); } catch (_) { return ''; }
      })();
      if (endpoints.length < maxEndpoints) {
        const fullShape = `${basePathname}${relPath}`;
        endpoints.push({
          method,
          url: `${u.origin}${u.pathname}`,
          origin: u.origin,
          host: u.hostname.toLowerCase(),
          path: fullShape,
          pathShape: fullShape,
          status: 0,
          contentType: op.requestBody ? 'application/json' : '',
          queryKeys: [...queryKeys].slice(0, 20),
          bodyKeys: [...bodyKeys].slice(0, 25),
          summary: String(op.summary || op.operationId || '').slice(0, 140),
          hits: 1,
        });
      }
    }
  }

  const hostArr = [...hosts];
  return {
    ok: true,
    format: doc.openapi ? 'openapi3' : 'swagger2',
    totalParsed,
    inScopeCount: endpoints.length,
    droppedStatic: 0,
    droppedOutOfScope,
    hosts: hostArr,
    endpoints,
    authCandidates: [],
    suggestedFocus: buildSuggestedFocus(endpoints, hostArr),
  };
}

function parseGraphQlIntrospection(doc, { baseUrl = '', isOutOfScope, allowUrl, maxEndpoints = 250 } = {}) {
  const schema = (doc && doc.__schema) || (doc && doc.data && doc.data.__schema) || null;
  if (!schema || !Array.isArray(schema.types)) {
    return { ok: false, error: 'INVALID_GRAPHQL_SCHEMA', detail: 'Missing __schema.types in GraphQL introspection JSON.' };
  }
  const gqlUrl = String(baseUrl || '').trim();
  let u = null;
  if (gqlUrl) {
    const checked = checkHostAllowed(gqlUrl, { isOutOfScope, allowUrl });
    if (!checked.ok) {
      return {
        ok: false,
        error: 'OUT_OF_SCOPE_GRAPHQL_URL',
        detail: `GraphQL Base URL blocked by scope gate (${checked.reason}).`,
      };
    }
    u = checked.url;
  }

  const queryTypeName = (schema.queryType && schema.queryType.name) || 'Query';
  const mutationTypeName = (schema.mutationType && schema.mutationType.name) || 'Mutation';
  const typeByName = new Map(schema.types.filter((t) => t && t.name).map((t) => [t.name, t]));
  const endpoints = [];
  const mutations = [];
  const queries = [];

  for (const [opKind, typeName] of [['MUTATION', mutationTypeName], ['QUERY', queryTypeName]]) {
    const tObj = typeByName.get(typeName);
    if (!tObj || !Array.isArray(tObj.fields)) continue;
    for (const f of tObj.fields) {
      if (!f || !f.name || f.name.startsWith('__')) continue;
      const args = Array.isArray(f.args) ? f.args.map((a) => String(a.name || '').slice(0, 80)).filter(Boolean) : [];
      if (opKind === 'MUTATION') mutations.push(f.name);
      else queries.push(f.name);
      if (endpoints.length < maxEndpoints) {
        endpoints.push({
          method: 'POST',
          url: u ? u.toString() : '/graphql',
          origin: u ? u.origin : '',
          host: u ? u.hostname.toLowerCase() : '',
          path: `${u ? u.pathname : '/graphql'}#${opKind.toLowerCase()}:${f.name}`,
          pathShape: `${opKind.toLowerCase()}:${f.name}`,
          status: 0,
          contentType: 'application/json',
          queryKeys: [],
          bodyKeys: args.slice(0, 25),
          summary: String(f.description || `${opKind} ${f.name}(${args.join(', ')})`).slice(0, 140),
          hits: 1,
        });
      }
    }
  }

  const priorityRe = /(?:admin|role|perm|org|team|tenant|member|invite|billing|plan|pay|token|key|secret|user|account|delete|update|create|transfer|withdraw|export)/i;
  const topOps = [
    ...mutations.filter((m) => priorityRe.test(m)),
    ...mutations.filter((m) => !priorityRe.test(m)),
    ...queries.filter((q) => priorityRe.test(q)),
  ].slice(0, 8);
  const hostList = u ? [u.hostname.toLowerCase()] : [];
  const suggestedFocus = topOps.length
    ? `Focus on GraphQL authorization & BOLA/BFLA across high-value operations (${topOps.join(', ')})${u ? ` at ${u.toString()}` : ''}. Test cross-tenant IDs, unprivileged mutation execution, and mass-assignment input fields.`
    : '';

  return {
    ok: true,
    format: 'graphql',
    totalParsed: mutations.length + queries.length,
    inScopeCount: endpoints.length,
    droppedStatic: 0,
    droppedOutOfScope: 0,
    hosts: hostList,
    endpoints,
    mutationsCount: mutations.length,
    queriesCount: queries.length,
    authCandidates: [],
    suggestedFocus,
  };
}

function importSurface(rawInput, opts = {}) {
  const doc = safeJsonParse(rawInput);
  if (!doc || typeof doc !== 'object') {
    return { ok: false, error: 'INVALID_JSON', detail: 'Input must be valid JSON (.har, OpenAPI/Swagger, or GraphQL introspection JSON).' };
  }
  if (doc.log && Array.isArray(doc.log.entries)) {
    return parseHar(doc, opts);
  }
  if (doc.paths && typeof doc.paths === 'object' && (doc.openapi || doc.swagger)) {
    return parseOpenApi(doc, opts);
  }
  if ((doc.__schema && Array.isArray(doc.__schema.types)) || (doc.data && doc.data.__schema && Array.isArray(doc.data.__schema.types))) {
    return parseGraphQlIntrospection(doc, opts);
  }
  return {
    ok: false,
    error: 'UNSUPPORTED_FORMAT',
    detail: 'Unrecognized JSON format. Export a browser .har file, OpenAPI 3.x / Swagger 2.0 JSON, or GraphQL introspection JSON (__schema).',
  };
}

module.exports = {
  importSurface,
  parseHar,
  parseOpenApi,
  parseGraphQlIntrospection,
  normalizePathShape,
};
