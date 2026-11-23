'use strict';

/**
 * NEXUS-BOUNTY :: discovery telemetry
 * ---------------------------------------------------------------------------
 * "230 new endpoint(s)" is a count of extracted strings. It does not say how
 * many were reachable, and it cannot say how many were actually attempted.
 * This module turns the persisted mining summary plus the attempt rows into
 * three distinct numbers:
 *
 *   extracted  routes the miner pulled out of pages, bundles and source maps
 *   tested     extracted routes with an exact-path attempt row in this scan
 *   untested   extracted minus tested; a coverage gap, not a clean result
 *
 * Matching is by origin + pathname. A mined `/api/orders` and an attempt on
 * `/api/orders?x=1` are the same route; `/api/orders/2` is not. Anything the
 * attempt rows do not prove stays untested, and a missing summary stays null.
 */

const LEGACY = /js mining\s*·\s*(\d+)\s*script\(s\),\s*(\d+)\s*source map\(s\)\s*·\s*(\d+)\s*new endpoint\(s\)\s*from\s*([\d,]+)\s*byte\(s\)/i;
const CURRENT = /js mining\s*·\s*(\d+)\s*page\(s\),\s*(\d+)\s*bundle\(s\),\s*(\d+)\s*source map\(s\)\s*·\s*(\d+)\s*new endpoint\(s\)\s*from\s*([\d,]+)\s*byte\(s\)[^·]*·\s*(\d+)\s*request\(s\)/i;
const SKIPPED = /js mining\s*·\s*skipped\s*·\s*(.+)$/i;
const NONE = /js mining\s*·\s*no script fetched\s*\(([^)]*)\)/i;

function num(value) {
  const n = Number(String(value || '').replace(/,/g, ''));
  return Number.isFinite(n) ? n : null;
}

function routeKey(value) {
  try {
    const url = new URL(String(value));
    const pathname = url.pathname.replace(/\/+$/, '') || '/';
    return `${url.origin}${pathname}`;
  } catch (_) {
    return null;
  }
}

function parseLine(line) {
  const text = String(line || '');
  let m = CURRENT.exec(text);
  if (m) {
    return {
      source: 'legacy-log',
      pages: Number(m[1]),
      bundles: Number(m[2]),
      scripts: Number(m[1]) + Number(m[2]),
      maps: Number(m[3]),
      extracted: Number(m[4]),
      bytes: num(m[5]),
      requests: Number(m[6]),
      paths: [],
    };
  }
  m = LEGACY.exec(text);
  if (m) {
    return {
      source: 'legacy-log',
      pages: null,
      bundles: null,
      scripts: Number(m[1]),
      maps: Number(m[2]),
      extracted: Number(m[3]),
      bytes: num(m[4]),
      requests: null,
      paths: [],
    };
  }
  m = SKIPPED.exec(text);
  if (m) return { source: 'legacy-log', skipped: m[1].trim(), extracted: 0, paths: [] };
  m = NONE.exec(text);
  if (m) return { source: 'legacy-log', skipped: `no script fetched (${m[1].trim()})`, extracted: 0, paths: [] };
  return null;
}

function describe(bundle, experiments = []) {
  let summary = null;
  let source = null;

  if (bundle && bundle.recorded && typeof bundle.recorded === 'object') {
    summary = bundle.recorded;
    source = 'recorded';
  } else if (bundle && bundle.legacyLine) {
    summary = parseLine(bundle.legacyLine);
    source = summary ? 'legacy-log' : null;
  }
  if (!summary) return null;

  const paths = Array.isArray(summary.paths) ? summary.paths : [];
  const known = new Set(paths.map(routeKey).filter(Boolean));
  const attempted = new Set();
  for (const row of experiments) {
    if (!row.endpoint) continue;
    if (String(row.outcome || '') === 'untested') continue;
    const key = routeKey(row.endpoint);
    if (key) attempted.add(key);
  }
  const tested = paths.length
    ? [...known].filter((key) => attempted.has(key)).length
    : null;
  const extracted = Number.isFinite(Number(summary.extracted))
    ? Number(summary.extracted)
    : (paths.length || null);

  /* A counter absent from a legacy line is unknown, not zero. Number(null) is
     0 and Number.isFinite(0) is true, which is exactly how "unknown" turned
     into a reassuring 0 in the first smoke run. */
  const nullable = (value) => {
    if (value === null || value === undefined || value === '') return null;
    return Number.isFinite(Number(value)) ? Number(value) : null;
  };

  return {
    source,
    skipped: summary.skipped || null,
    pages: nullable(summary.pages),
    bundles: nullable(summary.bundles),
    scripts: nullable(summary.scripts),
    maps: nullable(summary.maps),
    requests: nullable(summary.requests),
    bytes: nullable(summary.bytes),
    extracted,
    tested,
    untested: tested === null || extracted === null ? null : Math.max(0, extracted - tested),
    note: paths.length
      ? 'tested counts exact origin+pathname matches against attempt rows; a path without an attempt is a gap'
      : 'the summary has no stored path list, so tested cannot be derived; extracted is still reported',
    budget: summary.budget || null,
  };
}

module.exports = { describe, parseLine, routeKey };