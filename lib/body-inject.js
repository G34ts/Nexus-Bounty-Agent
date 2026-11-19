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

/**
 * Build the adapter for one chosen body point.
 *
 * @returns {null|{method:string, contentType:string, param:string, path:string,
 *                 body:object, rewrite:function}}
 */
function adapterFor(point, points = []) {
  if (!point || String(point.in) !== 'body-json') return null;
  const body = bodyFrom(points, point.url);
  const param = String(point.param || '');
  if (!param) return null;
  return {
    method: String(point.method || 'POST').toUpperCase(),
    contentType: String(point.contentType || 'application/json'),
    param,
    path: param,
    body,
    /**
     * Turn a template's `path?param=payload` into a body mutation.
     * Returns null when the request does not carry the injected parameter, so
     * unrelated requests (baselines on other paths) pass through untouched.
     */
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

module.exports = { tokens, setPath, bodyFrom, adapterFor };