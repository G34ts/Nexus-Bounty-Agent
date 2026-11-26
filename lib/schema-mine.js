'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.4 OpenAPI / Swagger / GraphQL Schema Extractor
 * ---------------------------------------------------------------------------
 * Parses OpenAPI 3.x, Swagger 2.0, and GraphQL Introspection JSON payloads
 * into structured API operations with explicit BOLA/IDOR candidate flags, so
 * Nexus surface ledgers and ARTEX (`nexus_scan_surface`) know exact HTTP
 * methods, paths, body schemas, and object-ID parameters without guessing.
 *
 * Security boundaries:
 *   - Strict payload size cap (MAX_SCHEMA_BYTES = 2 MB).
 *   - Safe URL fetcher enforces http(s) scheme, scope check, and
 *     assertPublicHost (SSRF firewall) before fetching.
 *   - All extracted strings are scrubbed via lib/redact.js.
 */

const redactor = require('./redact');

const MAX_SCHEMA_BYTES = 2 * 1024 * 1024;
const MAX_OPERATIONS = 200;
const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options']);
const SCHEMA_URL_RE = /(?:openapi|swagger)[^/]*\.json|\/v[23]\/api-docs|\/api-docs\.json|\/graphql(?:\/?|\?|$)/i;
const OBJECT_ID_PARAM_RE = /(?:^|[_-])(id|uuid|guid|uid|userid|accountid|orgid|tenantid|orderid|invoiceid|projectid|fileid|docid|memberid|customerid|slug|handle)$/i;
const PATH_PARAM_RE = /\{([^}]+)\}|:([a-zA-Z_][a-zA-Z0-9_-]*)/g;

function isSchemaCandidateUrl(rawUrl) {
  return SCHEMA_URL_RE.test(String(rawUrl || ''));
}

function isObjectIdName(name) {
  const s = String(name || '').trim();
  if (!s) return false;
  return OBJECT_ID_PARAM_RE.test(s) || /id$/i.test(s);
}

function extractPathParams(routePath) {
  const params = [];
  const s = String(routePath || '');
  for (const m of s.matchAll(PATH_PARAM_RE)) {
    const p = (m[1] || m[2] || '').trim();
    if (p) params.push(p);
  }
  return [...new Set(params)];
}

function resolveRef(doc, ref) {
  if (!doc || typeof ref !== 'string' || !ref.startsWith('#/')) return null;
  const parts = ref.slice(2).split('/').map((p) => p.replace(/~1/g, '/').replace(/~0/g, '~'));
  let cur = doc;
  for (const part of parts) {
    if (!cur || typeof cur !== 'object') return null;
    cur = cur[part];
  }
  return cur && typeof cur === 'object' ? cur : null;
}

function extractSchemaFields(doc, schema, depth = 0) {
  if (!schema || typeof schema !== 'object' || depth > 3) return [];
  const target = schema.$ref ? resolveRef(doc, schema.$ref) : schema;
  if (!target || typeof target !== 'object') return [];

  const fields = [];
  if (target.properties && typeof target.properties === 'object') {
    for (const [k, v] of Object.entries(target.properties).slice(0, 40)) {
      const prop = v && v.$ref ? resolveRef(doc, v.$ref) : v;
      fields.push({
        name: String(k).slice(0, 80),
        type: String((prop && prop.type) || 'any').slice(0, 32),
        required: Array.isArray(target.required) && target.required.includes(k),
      });
    }
  } else if (Array.isArray(target.allOf)) {
    for (const part of target.allOf.slice(0, 5)) {
      fields.push(...extractSchemaFields(doc, part, depth + 1));
    }
  } else if (target.type === 'array' && target.items) {
    fields.push(...extractSchemaFields(doc, target.items, depth + 1));
  }
  return fields.slice(0, 40);
}

function parseOpenApiOrSwagger(doc, { baseUrl = '' } = {}) {
  if (!doc || typeof doc !== 'object' || !doc.paths || typeof doc.paths !== 'object') {
    return null;
  }
  const isOpenApi3 = typeof doc.openapi === 'string' && doc.openapi.startsWith('3.');
  const isSwagger2 = typeof doc.swagger === 'string' && doc.swagger.startsWith('2.');
  if (!isOpenApi3 && !isSwagger2) return null;

  let basePath = '';
  if (isOpenApi3 && Array.isArray(doc.servers) && doc.servers[0] && doc.servers[0].url) {
    basePath = String(doc.servers[0].url).trim();
  } else if (isSwagger2) {
    const scheme = Array.isArray(doc.schemes) && doc.schemes[0] ? doc.schemes[0] : 'https';
    const host = doc.host ? String(doc.host).trim() : '';
    const bp = doc.basePath ? String(doc.basePath).trim() : '';
    basePath = host ? `${scheme}://${host}${bp}` : bp;
  }
  const effectiveBase = baseUrl || basePath || '';

  const operations = [];
  for (const [rawPath, pathItem] of Object.entries(doc.paths)) {
    if (!pathItem || typeof pathItem !== 'object') continue;
    const sharedParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];
    const pathParamsFromTemplate = extractPathParams(rawPath);

    for (const [methodKey, op] of Object.entries(pathItem)) {
      const mLower = methodKey.toLowerCase();
      if (!HTTP_METHODS.has(mLower) || !op || typeof op !== 'object') continue;
      if (operations.length >= MAX_OPERATIONS) break;

      const allParams = [...sharedParams, ...(Array.isArray(op.parameters) ? op.parameters : [])]
        .map((p) => (p && p.$ref ? resolveRef(doc, p.$ref) : p))
        .filter((p) => p && typeof p === 'object' && p.name);

      const queryParams = [];
      const pathParams = new Set(pathParamsFromTemplate);
      const headerParams = [];
      let bodyFields = [];

      for (const p of allParams) {
        const loc = String(p.in || 'query').toLowerCase();
        const pname = String(p.name).slice(0, 80);
        if (loc === 'query') queryParams.push(pname);
        else if (loc === 'path') pathParams.add(pname);
        else if (loc === 'header') headerParams.push(pname);
        else if (loc === 'body' && p.schema) {
          bodyFields = extractSchemaFields(doc, p.schema);
        }
      }

      /* OpenAPI 3.x requestBody */
      if (op.requestBody && typeof op.requestBody === 'object') {
        const rb = op.requestBody.$ref ? resolveRef(doc, op.requestBody.$ref) : op.requestBody;
        const content = rb && rb.content && typeof rb.content === 'object' ? rb.content : {};
        const jsonMedia = content['application/json'] || content['application/x-www-form-urlencoded'] || Object.values(content)[0];
        if (jsonMedia && jsonMedia.schema) {
          bodyFields = extractSchemaFields(doc, jsonMedia.schema);
        }
      }

      const idParams = [
        ...[...pathParams].filter(isObjectIdName),
        ...queryParams.filter(isObjectIdName),
        ...bodyFields.map((f) => f.name).filter(isObjectIdName),
      ];
      const uniqueIdParams = [...new Set(idParams)];
      const requiresAuth = Array.isArray(op.security)
        ? op.security.length > 0
        : (Array.isArray(doc.security) && doc.security.length > 0);
      const bolaCandidate = uniqueIdParams.length > 0 || pathParams.size > 0;

      const cleanPath = redactor.scrub(String(rawPath)).slice(0, 500);
      operations.push({
        protocol: isOpenApi3 ? 'openapi3' : 'swagger2',
        method: mLower.toUpperCase(),
        path: cleanPath,
        url: effectiveBase && /^https?:\/\//i.test(effectiveBase)
          ? redactor.scrub(`${effectiveBase.replace(/\/+$/, '')}/${cleanPath.replace(/^\/+/, '')}`).slice(0, 1024)
          : cleanPath,
        operationId: op.operationId ? String(op.operationId).slice(0, 100) : null,
        summary: op.summary ? redactor.scrub(String(op.summary)).slice(0, 200) : null,
        pathParams: [...pathParams].slice(0, 15),
        queryParams: [...new Set(queryParams)].slice(0, 25),
        headerParams: [...new Set(headerParams)].slice(0, 15),
        bodyFields: bodyFields.slice(0, 25),
        idParams: uniqueIdParams.slice(0, 15),
        requiresAuth,
        bolaCandidate,
      });
    }
    if (operations.length >= MAX_OPERATIONS) break;
  }

  return {
    ok: true,
    format: isOpenApi3 ? 'openapi3' : 'swagger2',
    title: doc.info && doc.info.title ? redactor.scrub(String(doc.info.title)).slice(0, 140) : null,
    version: doc.info && doc.info.version ? String(doc.info.version).slice(0, 40) : null,
    totalOperations: operations.length,
    bolaCandidateCount: operations.filter((o) => o.bolaCandidate).length,
    operations,
  };
}

function graphqlTypeName(typeObj) {
  if (!typeObj || typeof typeObj !== 'object') return 'Any';
  if (typeObj.kind === 'NON_NULL') return `${graphqlTypeName(typeObj.ofType)}!`;
  if (typeObj.kind === 'LIST') return `[${graphqlTypeName(typeObj.ofType)}]`;
  return String(typeObj.name || 'Any');
}

function parseGraphqlIntrospection(doc, { endpointUrl = '/graphql' } = {}) {
  const schema = (doc && doc.data && doc.data.__schema) || (doc && doc.__schema) || null;
  if (!schema || !Array.isArray(schema.types)) return null;

  const queryTypeName = schema.queryType && schema.queryType.name ? String(schema.queryType.name) : 'Query';
  const mutationTypeName = schema.mutationType && schema.mutationType.name ? String(schema.mutationType.name) : 'Mutation';

  const typeMap = new Map();
  for (const t of schema.types) {
    if (t && t.name) typeMap.set(String(t.name), t);
  }

  const operations = [];
  const collectRoot = (rootName, kind) => {
    const rootType = typeMap.get(rootName);
    if (!rootType || !Array.isArray(rootType.fields)) return;
    for (const field of rootType.fields) {
      if (!field || !field.name) continue;
      if (operations.length >= MAX_OPERATIONS) break;
      const args = Array.isArray(field.args)
        ? field.args.slice(0, 25).map((a) => ({
          name: String(a.name || '').slice(0, 80),
          type: graphqlTypeName(a.type).slice(0, 60),
        }))
        : [];
      const idParams = args.map((a) => a.name).filter(isObjectIdName);
      const bolaCandidate = idParams.length > 0 || /^(?:get|update|delete|remove|edit|fetch|user|order|account|invoice)/i.test(field.name);
      operations.push({
        protocol: 'graphql',
        method: 'POST',
        path: redactor.scrub(String(endpointUrl || '/graphql')).slice(0, 500),
        url: redactor.scrub(String(endpointUrl || '/graphql')).slice(0, 1024),
        operationKind: kind,
        operationId: `${kind}.${String(field.name).slice(0, 100)}`,
        summary: field.description ? redactor.scrub(String(field.description)).slice(0, 200) : null,
        args,
        idParams: [...new Set(idParams)].slice(0, 15),
        returnType: graphqlTypeName(field.type).slice(0, 80),
        bolaCandidate,
      });
    }
  };

  collectRoot(queryTypeName, 'query');
  collectRoot(mutationTypeName, 'mutation');

  return {
    ok: true,
    format: 'graphql',
    title: 'GraphQL Introspection Schema',
    version: null,
    totalOperations: operations.length,
    bolaCandidateCount: operations.filter((o) => o.bolaCandidate).length,
    operations,
  };
}

/**
 * Parse raw JSON string or object (OpenAPI 3.x, Swagger 2.0, or GraphQL Introspection)
 * with a strict 2 MB size cap.
 */
function parseSchemaPayload(input, opts = {}) {
  let doc = input;
  if (typeof input === 'string') {
    if (Buffer.byteLength(input, 'utf8') > MAX_SCHEMA_BYTES) {
      return { ok: false, error: 'SCHEMA_TOO_LARGE', detail: `Schema payload exceeds ${MAX_SCHEMA_BYTES} bytes` };
    }
    try {
      doc = JSON.parse(input);
    } catch (err) {
      return { ok: false, error: 'INVALID_JSON', detail: `Could not parse schema JSON: ${err.message}` };
    }
  } else if (input && typeof input === 'object') {
    const serialized = JSON.stringify(input);
    if (Buffer.byteLength(serialized, 'utf8') > MAX_SCHEMA_BYTES) {
      return { ok: false, error: 'SCHEMA_TOO_LARGE', detail: `Schema payload exceeds ${MAX_SCHEMA_BYTES} bytes` };
    }
  } else {
    return { ok: false, error: 'INVALID_SCHEMA', detail: 'Schema must be a JSON string or object' };
  }

  const oa = parseOpenApiOrSwagger(doc, opts);
  if (oa) return oa;

  const gql = parseGraphqlIntrospection(doc, opts);
  if (gql) return gql;

  return {
    ok: false,
    error: 'UNSUPPORTED_SCHEMA',
    detail: 'Payload is not a recognized OpenAPI 3.x, Swagger 2.0, or GraphQL introspection schema.',
  };
}

async function extractFromUrl(rawUrl, {
  assertPublicHost = null,
  scopeCheck = null,
  fetchImpl = global.fetch,
  timeoutMs = 10_000,
} = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch (_) {
    return { ok: false, error: 'INVALID_URL', detail: 'Schema URL must be a valid http(s) URL' };
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    return { ok: false, error: 'INVALID_SCHEME', detail: 'Schema URL must use http or https' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'EMBEDDED_CREDENTIALS', detail: 'Schema URL must not contain embedded credentials' };
  }
  if (typeof scopeCheck === 'function') {
    const sc = scopeCheck(parsed.toString());
    if (sc && sc.ok === false) {
      return { ok: false, error: 'OUT_OF_SCOPE', detail: sc.reason || 'Schema URL is outside scope' };
    }
  }
  if (typeof assertPublicHost === 'function') {
    const pub = await assertPublicHost(parsed.hostname.toLowerCase());
    if (!pub.ok) {
      return { ok: false, error: 'SSRF_BLOCKED', detail: pub.reason || 'Blocked non-public host' };
    }
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(1000, Math.min(20_000, Number(timeoutMs) || 10_000)));
  try {
    const res = await fetchImpl(parsed.toString(), {
      method: 'GET',
      redirect: 'manual',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (res.status >= 300 && res.status < 400) {
      return { ok: false, error: 'REDIRECT_BLOCKED', detail: `Schema fetch received HTTP ${res.status} redirect` };
    }
    if (!res.ok) {
      return { ok: false, error: 'FETCH_FAILED', detail: `HTTP ${res.status}` };
    }
    const text = await res.text();
    if (Buffer.byteLength(text, 'utf8') > MAX_SCHEMA_BYTES) {
      return { ok: false, error: 'SCHEMA_TOO_LARGE', detail: `Response exceeds ${MAX_SCHEMA_BYTES} bytes` };
    }
    const baseUrl = `${parsed.protocol}//${parsed.host}`;
    return parseSchemaPayload(text, { baseUrl, endpointUrl: parsed.toString() });
  } catch (err) {
    clearTimeout(timer);
    return { ok: false, error: 'FETCH_ERROR', detail: redactor.scrub(String(err.message || err)).slice(0, 200) };
  }
}

module.exports = {
  MAX_SCHEMA_BYTES,
  MAX_OPERATIONS,
  isSchemaCandidateUrl,
  isObjectIdName,
  parseOpenApiOrSwagger,
  parseGraphqlIntrospection,
  parseSchemaPayload,
  extractFromUrl,
};
