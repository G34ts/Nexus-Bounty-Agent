'use strict';

/**
 * NEXUS-BOUNTY :: JSON-body injection adapter
 * ---------------------------------------------------------------------------
 * The injectable surface of a modern app is mostly POST JSON bodies, not query
 * strings. Measured on a live run: 30 mined points, 29 of them dotted body paths
 * like `purposes.tcf_specialFeature_2.legalBasisCode`. Every probe template
 * builds a query-string URL (`?id=payload`), so those points were mined, written
 * to disk, and never tested — identical experiment counts before and after.
 *
 * Rewriting ~60 templates to speak JSON bodies is the wrong fix. Instead the
 * TRANSPORT is adapted: a template asks for `path?param=payload`, and when the
 * chosen target is a body point the engine sends `POST path` with `payload`
 * placed at the dotted path inside the captured body.
 *
 * The template's logic is unchanged and still correct — it is injecting one
 * value and comparing responses. What changes is where the value travels, and
 * the finding/experiment record the real shape so the evidence is truthful.
 */

/** Parse `a.b[0].c` into ['a','b','0','c']. */
function tokens(dotted) {
  return String(dotted || '')
    .replace(/\[(\d+)\]/g, '.$1')
    .split('.')
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Set a dotted path on a deep clone, creating objects/arrays as needed. */
function setPath(root, dotted, value) {
  const parts = tokens(dotted);
  if (!parts.length) return root;
  const clone = root === null || typeof root !== 'object' ? {} : JSON.parse(JSON.stringify(root));
  let node = clone;
  for (let i = 0; i < parts.length - 1; i += 1) {
    const key = parts[i];
    const nextIsIndex = /^\d+$/.test(parts[i + 1]);
    if (node[key] === undefined || node[key] === null || typeof node[key] !== 'object') {
      node[key] = nextIsIndex ? [] : {};
    }
    node = node[key];
  }
  node[parts[parts.length - 1]] = value;
  return clone;
}

/**
 * Reconstruct a request body from the points mined on one URL.
 * Each point carries its own leaf sample, so the rebuilt body is a plausible
 * version of what the page actually sent.
 */
function bodyFrom(points = [], url = '') {
  let body = {};
  for (const p of points) {
    if (String(p.url) !== String(url)) continue;
    if (String(p.in) !== 'body-json') continue;
    let sample = p.sample;
    /* Samples arrive as strings; keep JSON-looking scalars typed so the app
       does not reject the whole body on a type mismatch. */
    if (typeof sample === 'string') {
      const t = sample.trim();
      if (/^-?\d+$/.test(t)) sample = Number(t);
      else if (t === 'true' || t === 'false') sample = t === 'true';
      else if (t === 'null') sample = null;
    }
    body = setPath(body, p.param, sample);
  }
  return body;
}

function formFrom(points = [], url = '') {
  const params = new URLSearchParams();
  for (const p of points) {
    if (String(p.url) !== String(url)) continue;
    if (String(p.in) !== 'body-form') continue;
    params.set(String(p.param), String(p.sample == null ? '1' : p.sample));
  }
  return params;
}

/**
 * Build the transport adapter for one chosen non-query point:
 *   - body-json          : mutates a dotted path inside a JSON body
 *   - body-form          : mutates a field inside an x-www-form-urlencoded body
 *   - graphql-variables  : mutates `variables.<leaf>` in a GraphQL JSON payload
 *   - path-id / numeric-id / uuid : substitutes the target path segment
 */
function adapterFor(point, points = []) {
  if (!point) return null;
  const kind = String(point.in || '');
  const param = String(point.param || '');
  if (!param) return null;

  if (kind === 'body-json') {
    const body = bodyFrom(points, point.url);
    return {
      kind,
      method: String(point.method || 'POST').toUpperCase(),
      contentType: String(point.contentType || 'application/json'),
      param,
      path: param,
      body,
      rewrite(url) {
        let parsed;
        try { parsed = new URL(String(url)); } catch (_) { return null; }
        if (!parsed.searchParams.has(param)) return null;
        const payload = parsed.searchParams.get(param);
        parsed.searchParams.delete(param);
        return {
          url: parsed.toString(),
          method: this.method,
          body: JSON.stringify(setPath(body, param, payload)),
          contentType: this.contentType,
          payload,
        };
      },
    };
  }

  if (kind === 'body-form') {
    const baseForm = formFrom(points, point.url);
    if (!baseForm.has(param)) baseForm.set(param, String(point.sample == null ? '1' : point.sample));
    return {
      kind,
      method: String(point.method || 'POST').toUpperCase(),
      contentType: 'application/x-www-form-urlencoded',
      param,
      path: param,
      body: baseForm.toString(),
      rewrite(url) {
        let parsed;
        try { parsed = new URL(String(url)); } catch (_) { return null; }
        if (!parsed.searchParams.has(param)) return null;
        const payload = parsed.searchParams.get(param);
        parsed.searchParams.delete(param);
        const next = new URLSearchParams(baseForm.toString());
        next.set(param, payload);
        return {
          url: parsed.toString(),
          method: this.method,
          body: next.toString(),
          contentType: this.contentType,
          payload,
        };
      },
    };
  }

  if (kind === 'graphql-variables' || kind === 'graphql') {
    const vars = {};
    for (const p of points) {
      if (String(p.url) !== String(point.url)) continue;
      if (String(p.in) !== kind) continue;
      const leaf = String(p.param).replace(/^variables\./, '');
      Object.assign(vars, setPath(vars, leaf, p.sample == null ? '' : p.sample));
    }
    const basePayload = {
      ...(point.operationName ? { operationName: point.operationName } : {}),
      query: point.query || `query ${point.operationName || 'Op'} { __typename }`,
      variables: vars,
    };
    const leafPath = param.replace(/^variables\./, '');
    return {
      kind,
      method: 'POST',
      contentType: 'application/json',
      param,
      path: `variables.${leafPath}`,
      body: basePayload,
      rewrite(url) {
        let parsed;
        try { parsed = new URL(String(url)); } catch (_) { return null; }
        if (!parsed.searchParams.has(param)) return null;
        const payload = parsed.searchParams.get(param);
        parsed.searchParams.delete(param);
        const nextBody = {
          ...basePayload,
          variables: setPath(basePayload.variables, leafPath, payload),
        };
        return {
          url: parsed.toString(),
          method: 'POST',
          body: JSON.stringify(nextBody),
          contentType: 'application/json',
          payload,
        };
      },
    };
  }

  if (kind === 'path-id' || kind === 'numeric-id' || kind === 'uuid') {
    const sample = String(point.sample || '').trim();
    if (!sample) return null;
    return {
      kind,
      method: String(point.method || 'GET').toUpperCase(),
      contentType: String(point.contentType || ''),
      param,
      path: param,
      body: undefined,
      rewrite(url) {
        let parsed;
        try { parsed = new URL(String(url)); } catch (_) { return null; }
        if (!parsed.searchParams.has(param)) return null;
        const payload = parsed.searchParams.get(param);
        parsed.searchParams.delete(param);
        const segs = parsed.pathname.split('/');
        const idx = segs.findIndex((s) => s === sample);
        if (idx < 0) return null;
        segs[idx] = encodeURIComponent(payload);
        parsed.pathname = segs.join('/');
        return {
          url: parsed.toString(),
          method: this.method,
          body: undefined,
          contentType: this.contentType || undefined,
          payload,
        };
      },
    };
  }

  return null;
}

module.exports = { tokens, setPath, bodyFrom, formFrom, adapterFor };