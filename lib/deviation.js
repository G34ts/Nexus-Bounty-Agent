'use strict';

/**
 * NEXUS-BOUNTY :: deviation-based discovery ranking
 * ---------------------------------------------------------------------------
 * Phase 4 of docs/PLAN-research-adaptive-learning.md. The ranking in server.js
 * scores a URL by what its PATH LOOKS LIKE: a hot segment (`/api`, `/admin`)
 * wins. That is a name list, and a name list is exactly what an application
 * with an unusual route defeats. On the measured crawl, 3,329 URLs arrived with
 * 4 carrying a parameter, and the interesting one was not named anything.
 *
 * This module scores the opposite way: it groups endpoints into SIBLING
 * TEMPLATES and asks which member of the group is unusual. `/api/orders/123`
 * and `/api/orders/456` are one surface; a third sibling that takes a parameter
 * none of them take, or answers 200 where they answer 401, is the deviation.
 *
 * Three rules keep it honest:
 *
 *   1. Deviation is a PRIORITY, never proof. The output is a score and the
 *      feature basis that produced it, so a finding still has to earn its own
 *      evidence.
 *   2. Nothing is discarded. Every endpoint comes back, ranked - a deviation
 *      score of 0 means "ordinary", not "drop".
 *   3. Per-group influence is capped, so one noisy page (a 2,000-member group of
 *      ids) cannot dominate a budget just by being large.
 *
 * Pure: no request, no store, no clock. `templateOf` is injected so this module
 * reuses server.js's existing endpoint normalisation instead of inventing a
 * second one.
 */

/* Cache-busters, analytics and image-sizing: the parameters that prove nothing
   about input handling. Same list the endpoint scorer excludes, because a
   `?_gl=1` sibling would otherwise read as a rare parameter. */
const NOISE_PARAM = /^(?:v|ver|version|_|t|ts|cb|cache|rev|build|nocache|timestamp|_gl|_ga|_gcl_au|gclid|fbclid|msclkid|utm_.*|ia_markup|ia_.*|w|h|width|height|dpr|quality|format|fit|crop|auto|amp|ref|referrer)$/i;

/* Paths that are infrastructure, not application surface. */
const NOISE_PATH = /(?:\/cdn-cgi\/|challenge-platform|__cf_chl_|\/_next\/static\/|\.well-known\/|robots\.txt|sitemap[^/]*|favicon\.ico|ads\.txt)/i;

const STATIC_EXT = /\.(?:css|js|mjs|cjs|json|xml|xsl|txt|md|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp4|webm|mp3|wav|pdf|zip|gz|map)(?:$|[?#])/i;

/** Default sibling key when the caller injects no templateOf. Deliberately the
 *  same collapse rules server.js uses, so a caller that forgets to inject one
 *  still gets sibling semantics rather than per-id grouping. */
function defaultTemplateOf(rawUrl) {
  let parsed;
  try { parsed = new URL(String(rawUrl || '')); } catch (_) { return ''; }
  const segments = parsed.pathname.split('/').filter(Boolean).map((segment) => {
    const value = segment.toLowerCase();
    if (/^\d+$/.test(value)) return ':id';
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value)) return ':uuid';
    if (/^[0-9a-f]{16,}$/.test(value)) return ':hex';
    if (/^\d{4}-\d{2}-\d{2}$/.test(value)) return ':date';
    const trailing = value.match(/^(.{2,}?)(\d{1,8})$/);
    if (trailing) return `${trailing[1]}:n`;
    return value;
  });
  const keys = [...parsed.searchParams.keys()].sort().join(',');
  return `${parsed.host.toLowerCase()}|/${segments.join('/')}|${keys}`;
}

/** Is this URL eligible for deviation scoring at all? */
function scorable(url) {
  const raw = String(url || '');
  if (!raw) return false;
  if (NOISE_PATH.test(raw) || STATIC_EXT.test(raw)) return false;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    return true;
  } catch (_) { return false; }
}

/** The parent group two siblings share: the host plus every segment but the
 *  last. `/api/orders/123` and `/api/orders/456` share `/api/orders`; a
 *  parameterless `/api/orders` shares it too, which is the point. */
function parentOf(url, templateOf) {
  const key = String(templateOf(url) || '');
  const parts = key.split('|');
  if (parts.length < 2) return key;
  const segments = parts[1].split('/').filter(Boolean);
  if (segments.length > 1) segments.pop();
  return `${parts[0]}|/${segments.join('/')}`;
}

function paramNames(url) {
  try {
    return [...new URL(url).searchParams.keys()].map((k) => k.toLowerCase()).filter((k) => k && !NOISE_PARAM.test(k));
  } catch (_) { return []; }
}

function depthOf(url) {
  try { return new URL(url).pathname.split('/').filter(Boolean).length; } catch (_) { return 0; }
}

/** A status collapse so 2xx/3xx/4xx/5xx compare, rather than exact codes. */
function statusClass(status) {
  const n = Number(status);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.floor(n / 100);
}

/**
 * Build observations from what a scan already measured. Pure, and deliberately
 * only from facts the pipeline holds: an httpx live row carries a status, the
 * mined surface carries the parameter names per URL (including body and
 * GraphQL ones, which are the whole point on an SPA), and a blocked host tells
 * us its auth shape.
 *
 * @param {Array} live      httpx rows { url, status, title, blocked, kind }
 * @param {object} surface  param-surface output { byUrl, points }
 * @returns {{observations: object, extraParams: object}}
 */
function observe(live = [], surface = null) {
  const observations = {};
  const extraParams = {};
  for (const row of live || []) {
    const url = String(row?.url || '');
    if (!url) continue;
    observations[url] = {
      status: row.status ?? null,
      contentType: row.contentType ?? row.content_type ?? null,
      bodyLength: row.bodyLength ?? row.contentLength ?? null,
      /* A host the scanner was refused by is the only auth signal httpx gives. */
      authRequired: row.blocked === true ? true : (row.authRequired ?? null),
    };
  }
  const byUrl = surface && surface.byUrl ? surface.byUrl : null;
  if (byUrl) {
    for (const [url, points] of Object.entries(byUrl)) {
      const names = (points || []).map((p) => String(p.param || '').toLowerCase()).filter((n) => n && !NOISE_PARAM.test(n));
      if (names.length) extraParams[url] = [...new Set(names)];
    }
  }
  return { observations, extraParams };
}

function bodyBucket(length) {
  const n = Number(length);
  if (!Number.isFinite(n) || n <= 0) return null;
  if (n < 1024) return 'tiny';
  if (n < 16 * 1024) return 'small';
  if (n < 256 * 1024) return 'medium';
  return 'large';
}

/**
 * Score every endpoint for how far it sits from its siblings.
 *
 * @param {string[]} endpoints
 * @param {object}   [input]
 * @param {Function} [input.templateOf]  url -> sibling key (server.js's own)
 * @param {object}   [input.observations] url -> { status, contentType, bodyLength, authRequired, cache }
 * @param {Array}    [input.edges]        graph rows { from_value, to_value, relation }
 * @param {number}   [input.perGroupCap]  max deviation a single group may contribute
 * @returns {{rows: object[], groups: object[], basis: string}}
 */
function score(endpoints = [], {
  templateOf = defaultTemplateOf,
  observations = {},
  extraParams = {},
  edges = [],
  perGroupCap = 3,
} = {}) {
  const urls = [...new Set((endpoints || []).map(String).filter(scorable))];
  /* A URL's injection surface is not always in its query string. On an SPA the
     parameters live in a POST body or a GraphQL variable, and param-surface
     already mined them - so a body-only endpoint would otherwise look
     parameterless and never read as a deviation. */
  const paramsOf = (url) => {
    const merged = [...paramNames(url), ...(extraParams[url] || [])];
    return [...new Set(merged)];
  };
  const groups = new Map();
  for (const url of urls) {
    const key = parentOf(url, templateOf);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(url);
  }

  /* How many graph edges point AT each URL. An endpoint several high-value
     nodes call is worth a slot even when its name is dull - that is the
     "connected to many high-value nodes" feature from the plan. */
  const inDegree = new Map();
  for (const edge of edges || []) {
    const target = String(edge?.to_value || '');
    if (!target) continue;
    inDegree.set(target, (inDegree.get(target) || 0) + 1);
  }

  const rows = [];
  for (const [key, members] of groups) {
    /* The group's own normal: which parameter names, statuses, content types
       and lengths its members exhibit. */
    const seenParams = new Map();
    const seenStatus = new Map();
    const seenType = new Map();
    const seenBucket = new Map();
    const seenAuth = new Map();
    for (const url of members) {
      for (const name of paramsOf(url)) seenParams.set(name, (seenParams.get(name) || 0) + 1);
      const obs = observations[url] || observations[url.replace(/\/$/, '')] || null;
      if (!obs) continue;
      const sc = statusClass(obs.status);
      if (sc) seenStatus.set(sc, (seenStatus.get(sc) || 0) + 1);
      if (obs.contentType) {
        const type = String(obs.contentType).split(';')[0].trim().toLowerCase();
        if (type) seenType.set(type, (seenType.get(type) || 0) + 1);
      }
      const bucket = bodyBucket(obs.bodyLength);
      if (bucket) seenBucket.set(bucket, (seenBucket.get(bucket) || 0) + 1);
      seenAuth.set(Boolean(obs.authRequired), (seenAuth.get(Boolean(obs.authRequired)) || 0) + 1);
    }

    /* A group of one has no normal to deviate from. That is not a defect: the
       endpoint is simply unremarkable by this measure and must not be promoted
       for being lonely. */
    const comparable = members.length > 1;
    const scored = members.map((url) => {
      const features = [];
      let total = 0;

      if (comparable) {
        /* A parameter name only this member carries. */
        const mine = paramsOf(url);
        const rare = mine.filter((name) => (seenParams.get(name) || 0) === 1);
        if (rare.length) {
          total += 2 * rare.length;
          features.push(`parameter "${rare.join(', ')}" appears on no sibling`);
        }
        /* A parameter name the whole group carries is the norm, not a signal. */
        const shared = mine.filter((name) => (seenParams.get(name) || 0) > 1);
        if (shared.length) features.push(`"${shared.join(', ')}" is a group-wide parameter`);

        const obs = observations[url] || null;
        if (obs) {
          const sc = statusClass(obs.status);
          const rarestStatus = seenStatus.size > 1 && sc && (seenStatus.get(sc) || 0) === 1;
          if (rarestStatus) {
            total += 3;
            features.push(`only sibling answering ${obs.status}`);
          }
          const type = obs.contentType ? String(obs.contentType).split(';')[0].trim().toLowerCase() : '';
          if (type && seenType.size > 1 && (seenType.get(type) || 0) === 1) {
            total += 2;
            features.push(`only sibling serving ${type}`);
          }
          const bucket = bodyBucket(obs.bodyLength);
          if (bucket && seenBucket.size > 1 && (seenBucket.get(bucket) || 0) === 1) {
            total += 1;
            features.push(`body length bucket "${bucket}" unique in the group`);
          }
          /* Auth mismatch is the strongest structural tell: one member of a
             protected family that answers without auth is the interesting one. */
          if (seenAuth.size > 1) {
            const needsAuth = Boolean(obs.authRequired);
            if (!needsAuth) {
              total += 4;
              features.push('answers without the auth its siblings require');
            }
          }
        }
      }

      /* Depth and id-shape: a nested member reachable only through a flow is
         worth more than a top-level page on the same host. */
      const depth = depthOf(url);
      if (depth >= 3) {
        total += 1;
        features.push(`nested ${depth} segment(s) deep`);
      }
      const degree = inDegree.get(url) || 0;
      if (degree >= 2) {
        total += 2;
        features.push(`called from ${degree} harvested page(s)`);
      }

      return { url, group: key, deviation: total, features, members: members.length, degree };
    });

    /* Cap per group so a 2,000-member id family contributes a bounded amount of
       influence. Scaling rather than clipping keeps the ORDER inside the group
       while shrinking its claim on the global budget. */
    const peak = Math.max(...scored.map((row) => row.deviation), 0);
    const scale = peak > perGroupCap ? perGroupCap / peak : 1;
    for (const row of scored) {
      row.rawDeviation = row.deviation;
      row.deviation = Number((row.deviation * scale).toFixed(3));
      row.damped = scale < 1;
      rows.push(row);
    }
    groups.set(key, members);
  }

  rows.sort((a, b) => b.deviation - a.deviation || a.url.localeCompare(b.url));

  return {
    rows,
    groups: [...groups.entries()].map(([key, members]) => ({ key, size: members.length })),
    basis: 'deviation is a prioritisation signal from sibling comparison, never proof',
  };
}

/** Convenience for a caller that already has a ranked list: deviation per url. */
function byUrl(endpoints = [], input = {}) {
  const out = new Map();
  for (const row of score(endpoints, input).rows) out.set(row.url, row);
  return out;
}

module.exports = {
  score,
  byUrl,
  observe,
  scorable,
  parentOf,
  paramNames,
  defaultTemplateOf,
  statusClass,
  bodyBucket,
  NOISE_PARAM,
  NOISE_PATH,
  STATIC_EXT,
};
