'use strict';

/**
 * NEXUS-BOUNTY :: asset graph writer
 * ---------------------------------------------------------------------------
 * Phase 3 of docs/PLAN-research-adaptive-learning.md. The `asset_edges` table
 * and store.addEdge()/assetIdFor()/edgesForScan() landed with the scaffolding
 * commit — with ZERO callers. `assets` held nodes nobody could relate, so
 * sibling-deviation ranking (lib/deviation.js) had no parent to group by: it
 * could only sort by what a URL's name looked like.
 *
 * This module is the missing write path. It turns what a scan already measured
 * into edges:
 *
 *   net harvest    page -> XHR/fetch target   (the SPA's real API surface)
 *   mined surface  endpoint -> parameter
 *   JS mining      source map/script -> endpoint
 *   form mining    form -> submit target
 *
 * Two rules it does not break:
 *
 *   1. Scope precedes persistence. Every URL is passed through the caller's own
 *      gate before an edge is written, so an off-domain XHR a page made never
 *      becomes a graph node. The gate is a required argument, not an option.
 *   2. An edge needs two real asset ids. store.addEdge refuses a non-integer id,
 *      and assetIdFor() is the read-back that keeps an edge from pointing at
 *      asset `true` — which is what assuming `addAsset()` returned an id did.
 *
 * Pure apart from the injected store: no request, no clock.
 */

/* Which relation an injection-point kind maps to. The vocabulary is closed in
   database/db.js; this table must stay inside it. */
const RELATION_FOR_KIND = {
  query: 'endpoint_has_parameter',
  form: 'endpoint_has_body_field',
  'body-json': 'endpoint_has_body_field',
  'body-form': 'endpoint_has_body_field',
  'graphql-variables': 'endpoint_has_body_field',
  'graphql-query': 'graphql_calls',
  'path-id': 'endpoint_has_parameter',
  numericId: 'endpoint_has_parameter',
  uuid: 'endpoint_has_parameter',
  'opaque-id': 'endpoint_has_parameter',
};

/** The relation for one mined injection point. */
function relationForPoint(point = {}) {
  const kind = String(point.in || '');
  if (RELATION_FOR_KIND[kind]) return RELATION_FOR_KIND[kind];
  if (/^graphql/.test(kind)) return point.method === 'POST' && kind === 'graphql-query' ? 'graphql_calls' : 'endpoint_has_body_field';
  return 'endpoint_has_parameter';
}

function hostOf(value) {
  try { return new URL(String(value)).hostname.toLowerCase(); } catch (_) { return ''; }
}

/**
 * Build the edge list a scan's observations imply.
 *
 * Write path for the graph. Every URL is scope-gated before it becomes a node.
 *
 * @param {object}   input
 * @param {object}   input.store                  database/db (injected)
 * @param {number}   input.targetId
 * @param {string}   input.scanId
 * @param {Function} input.allowUrl               REQUIRED scope gate; false drops the node
 * @param {object}   [input.harvest]              netHarvest.harvest() result
 * @param {Array}    [input.jsMined]              [{ script, paths: [...] }] from JS mining
 * @param {Array}    [input.assets]               extra ensure-nodes: [{ kind, value }]
 * @param {Function} [input.ensure]               (kind, value) => void, the caller's asset sink
 * @returns {{written:number, skipped:number, refused:number, byRelation:object, errors:string[]}}
 */
function link({
  store,
  targetId,
  scanId = null,
  allowUrl,
  harvest = null,
  jsMined = [],
  assets = [],
  ensure = null,
} = {}) {
  const out = { written: 0, skipped: 0, refused: 0, byRelation: {}, errors: [] };
  if (!store || typeof allowUrl !== 'function') {
    out.errors.push('link() needs a store and an allowUrl gate; nothing is written without scope');
    return out;
  }
  const target = Number(targetId);
  if (!Number.isInteger(target) || target <= 0) {
    out.errors.push('link() needs a numeric targetId');
    return out;
  }

  /* Nodes are ensured, never assumed: an edge endpoint must exist in `assets`
     before assetIdFor() can resolve it, and addAsset() upserts on
     (target_id, kind, value). */
  const node = (kind, value) => {
    const v = String(value || '').trim();
    if (!v) return null;
    if (!allowUrl(v)) { out.skipped += 1; return null; }
    if (typeof ensure === 'function') {
      try { ensure(kind, v); } catch (_) { /* the caller's sink is best-effort */ }
    }
    try {
      store.addAsset({ targetId: target, kind, value: v, scanId });
    } catch (_) { /* a locked DB must not stop the graph */ }
    try {
      return store.assetIdFor(target, v);
    } catch (_) { return null; }
  };

  const edge = (from, to, relation, source, meta = null) => {
    if (!from || !to || from === to) return;
    try {
      store.addEdge({ scanId, targetId: target, fromAssetId: from, toAssetId: to, relation, source, meta });
      out.written += 1;
      out.byRelation[relation] = (out.byRelation[relation] || 0) + 1;
    } catch (err) {
      /* A refused relation is a bug in this module, not scan noise - surface it. */
      out.refused += 1;
      out.errors.push(String(err.message || err).slice(0, 120));
    }
  };

  /* ---- extra nodes the caller already knows about --------------------- */
  for (const row of assets || []) {
    if (row && row.kind && row.value) node(String(row.kind), row.value);
  }

  /* ---- harvest: page -> XHR/fetch, endpoint -> parameter ---------------
     `captured` carries the real method/body/content-type of each request; the
     page that caused it is what makes the SPA surface legible. A captured URL
     with no known parent page is still linked to the scan's page nodes by
     relation, because the request exists whether or not the parent is known. */
  if (harvest && typeof harvest === 'object') {
    const pageUrls = Array.isArray(harvest.pageUrls) ? harvest.pageUrls : [];
    const pageIds = pageUrls
      .map((url) => ({ url, id: node('url', url), method: String((harvest.methods || {})[url] || 'GET').toUpperCase() }))
      .filter((row) => row.id);

    for (const req of harvest.captured || []) {
      const target0 = String(req?.url || '');
      if (!target0) continue;
      const id = node('endpoint', target0);
      if (!id) continue;
      const method = String(req.method || 'GET').toUpperCase();
      const relation = method === 'POST' && /graphql/i.test(target0) ? 'graphql_calls'
        : method === 'POST' ? 'page_calls_fetch'
          : 'page_calls_xhr';
      for (const page of pageIds) {
        if (page.url === target0) continue;
        edge(page.id, id, relation, 'net-harvest', { method, contentType: req.contentType || null });
      }
      /* The request's own parameters are a property of that endpoint. */
      const surface = harvest.surface || {};
      for (const point of (surface.byUrl && surface.byUrl[target0]) || []) {
        const rel = relationForPoint(point);
        if (rel === 'graphql_calls') continue; /* the call edge is already written above */
        const paramNode = node('param', `${target0}#${point.param}`);
        edge(id, paramNode, rel, 'param-surface', { param: point.param, in: point.in || null });
      }
    }

    /* A form the crawl never submitted is still a submit edge. */
    const surface = harvest.surface || {};
    for (const point of surface.points || []) {
      if (String(point.source || '') !== 'form') continue;
      const formId = node('endpoint', point.url);
      if (!formId) continue;
      const paramNode = node('param', `${point.url}#${point.param}`);
      edge(formId, paramNode, 'form_submits_to', 'param-surface', { param: point.param, inputType: point.inputType || null });
    }
  }

  /* ---- JS mining: script/source map -> the endpoint it names ----------- */
  for (const row of jsMined || []) {
    if (!row || !Array.isArray(row.paths) || !row.paths.length) continue;
    const scriptUrl = String(row.script || row.url || '');
    const from = node(row.map ? 'source_map' : 'script', scriptUrl);
    if (!from) continue;
    for (const value of row.paths.slice(0, 500)) {
      const to = node('endpoint', value);
      edge(from, to, row.map ? 'source_map_names' : 'page_emits_script', 'js-mine', { map: Boolean(row.map) });
    }
  }

  return out;
}

/** Coverage numbers for the console: nodes and edges reported separately, which
    is the plan's requirement - one number cannot describe both. */
function counts(store, scanId) {
  if (!store || !scanId) return { nodes: 0, edges: 0, byRelation: [], note: 'no scan id' };
  let edges = { total: 0, byRelation: [] };
  try { edges = store.edgeCounts(String(scanId)); } catch (_) { /* no edges yet */ }
  /* Nodes are the distinct assets the scan's edges touch. Read from the edges
     themselves: an asset row exists for every crawled URL, so assetCounts would
     report the crawl size under a label that says "graph nodes". */
  const seen = new Set();
  try {
    for (const row of store.edgesForScan(String(scanId), 5000)) {
      if (row.from_value) seen.add(`f:${row.from_value}`);
      if (row.to_value) seen.add(`t:${row.to_value}`);
    }
  } catch (_) { /* no edges */ }
  return {
    nodes: seen.size,
    edges: edges.total,
    byRelation: edges.byRelation,
    note: 'nodes are the distinct assets this scan\'s edges touch; edges are graph rows',
  };
}

module.exports = { link, counts, relationForPoint, RELATION_FOR_KIND };
