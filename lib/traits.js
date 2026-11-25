'use strict';

/**
 * NEXUS-BOUNTY :: target trait extraction and plan application
 * ---------------------------------------------------------------------------
 * Phase 2 of docs/PLAN-research-adaptive-learning.md, second half. The
 * `target_traits` table and store.addTrait()/traitsFor() landed with the
 * scaffolding commit — and had ZERO callers, so nothing ever wrote an
 * observation and no scan ever read one back. A store nobody writes is a
 * schema, not a memory.
 *
 * This module is both halves:
 *
 *   extract()  scan observations -> trait rows (the WRITE path, at scan end)
 *   apply()    trait rows -> what they are allowed to change (the READ path,
 *              at scan start)
 *
 * The rules from the plan, enforced here rather than in prose:
 *
 *   - Traits are observations, not findings. Nothing here writes a finding.
 *   - Every trait names the scan that produced it.
 *   - A trait never changes whether the scope guard allows a request. apply()
 *     returns ordering hints only; it has no allow/deny output at all.
 *   - A proxy observation cannot silently become a direct-context trait: the
 *     egress context is part of the trait NAME, so the two live in separate
 *     rows and a direct scan cannot inherit a proxy-only observation.
 *   - Expiry is the store's job (traitsFor withholds expired rows), which is
 *     why nothing here re-implements a TTL check.
 *
 * Pure: no store, no clock, no request. The caller persists and reads.
 */

/* Trait name vocabulary. Closed on purpose: `waf.vendor` and `waf_vendor` must
   not become two memories of one fact. */
const TRAITS = {
  WAF_VENDOR: 'waf.vendor',
  AUTH_SHAPE: 'auth.shape',
  RATE_LIMIT: 'ratelimit.shape',
  PARAM_KEYED: 'param.keyed',
  SURFACE_PARAMS: 'surface.params',
  ENDPOINT_FAMILY: 'endpoint.family',
  EGRESS_CONTEXT: 'egress.context',
  BROWSER_ONLY: 'browser.only',
  TECH_STACK: 'tech.stack',
  APP_ARCHITECTURE: 'app.architecture',
  API_EXTERNAL_ORIGINS: 'api.external_origins',
  ARTEX_NOT_APPLICABLE: 'artex.not_applicable',
  ARTEX_COVERED: 'artex.covered',
};

const TTL_DAYS = {
  [TRAITS.WAF_VENDOR]: 14,
  [TRAITS.AUTH_SHAPE]: 30,
  [TRAITS.RATE_LIMIT]: 7,
  [TRAITS.PARAM_KEYED]: 30,
  [TRAITS.SURFACE_PARAMS]: 30,
  [TRAITS.ENDPOINT_FAMILY]: 30,
  [TRAITS.EGRESS_CONTEXT]: 14,
  [TRAITS.BROWSER_ONLY]: 30,
  [TRAITS.TECH_STACK]: 30,
  [TRAITS.APP_ARCHITECTURE]: 30,
  [TRAITS.API_EXTERNAL_ORIGINS]: 30,
  [TRAITS.ARTEX_NOT_APPLICABLE]: 14,
  [TRAITS.ARTEX_COVERED]: 14,
};

function hostOf(value) {
  const raw = String(value || '').trim();
  if (!raw) return '';
  try { return new URL(raw).hostname.toLowerCase(); } catch (_) { /* not a URL */ }
  const authority = raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split('/')[0].split('?')[0].split('#')[0];
  const bare = authority.includes('@') ? authority.slice(authority.lastIndexOf('@') + 1) : authority;
  return bare.replace(/:\d+$/, '').replace(/^\[|\]$/g, '').toLowerCase();
}

/**
 * Turn what a finished scan observed into trait rows.
 *
 * @param {object} input
 * @param {object} input.scan            the running scan record (id, targetId)
 * @param {string} input.host            the host these observations are about
 * @param {object} [input.challenge]     scan.challenge, the httpx bot-challenge split
 * @param {object} [input.surface]       scan.surface, the mined injectable surface
 * @param {object} [input.paramDiscovery] scan.paramDiscovery
 * @param {Array}  [input.experiments]   experiment rows for this host
 * @param {string} [input.egress]        'direct' | 'proxy' | 'browser'
 * @returns {Array<{host,trait,value,confidence,scanId,ttlDays}>}
 */
function extract({
  scan = {},
  host = '',
  challenge = null,
  surface = null,
  paramDiscovery = null,
  experiments = [],
  egress = 'direct',
  jsIntel = null,
} = {}) {
  const normalised = hostOf(host);
  const scanId = scan.id ? String(scan.id) : null;
  const rows = [];
  const push = (trait, value, confidence = 'observed') => {
    if (value === null || value === undefined || value === '') return;
    rows.push({
      host: normalised,
      trait,
      value: typeof value === 'string' ? value : JSON.stringify(value),
      confidence,
      scanId,
      ttlDays: TTL_DAYS[trait] ?? 14,
    });
  };

  /* ---- WAF / challenge vendor ------------------------------------------
     Recorded only when the scan actually saw a challenge. A scan that saw none
     records nothing: "we observed no WAF" and "nobody looked" are different
     claims, and writing an empty row would make them the same one. */
  if (challenge && Array.isArray(challenge.vendors) && challenge.vendors.length) {
    push(TRAITS.WAF_VENDOR, [...new Set(challenge.vendors)].sort().join(', '), 'observed');
  }

  /* ---- auth shape -------------------------------------------------------
     What the application says when it refuses. A cohort of 401s and a cohort of
     403s mean different test plans: 401 wants a credential, 403 wants a bypass.
     Keyed off experiment response classes, which are the scanner's own record. */
  if (Array.isArray(experiments) && experiments.length) {
    const refused = {};
    let throttled = 0;
    let retryAfter = null;
    for (const row of experiments) {
      const cls = String(row.response_class || '').toLowerCase();
      const outcome = String(row.outcome || '').toLowerCase();
      if (cls === 'auth-required' || cls === 'unauthorized') refused[cls] = (refused[cls] || 0) + 1;
      if (cls === 'rate-limit' || outcome === 'throttled') throttled += 1;
      if (cls === 'rate-limit' && row.reason && /retry-after/i.test(String(row.reason))) retryAfter = String(row.reason).slice(0, 120);
    }
    const kinds = Object.keys(refused).sort();
    if (kinds.length) push(TRAITS.AUTH_SHAPE, kinds.join(', '), 'observed');
    /* Rate limiting is the one trait that must expire fast: a Retry-After
       window is minutes, and a week-old throttle would make a scanner tiptoe
       around a limit that no longer exists. */
    if (throttled) push(TRAITS.RATE_LIMIT, retryAfter || `throttled ${throttled} time(s)`, 'observed');
  }

  /* ---- keyed parameter names -------------------------------------------
     The names the application ANSWERED to during hidden-parameter discovery.
     This is the trait with the highest payoff: it is the only thing here that
     tells the next scan which parameter to inject into on an SPA whose links
     carry none. */
  if (paramDiscovery && Array.isArray(paramDiscovery.found)) {
    for (const found of paramDiscovery.found) {
      if (!found || !Array.isArray(found.names) || !found.names.length) continue;
      push(TRAITS.PARAM_KEYED, found.names.slice(0, 20).join(', '), 'observed');
    }
  }

  /* ---- mined surface shape --------------------------------------------- */
  if (surface && surface.counts && Number(surface.counts.points) > 0) {
    push(TRAITS.SURFACE_PARAMS, {
      points: Number(surface.counts.points) || 0,
      query: Number(surface.counts.query) || 0,
      bodyJson: Number(surface.counts.bodyJson) || 0,
      bodyForm: Number(surface.counts.bodyForm) || 0,
      graphql: Number(surface.counts.graphql) || 0,
      pathIds: Number(surface.counts.pathIds) || 0,
    }, 'observed');
  }

  /* ---- framework / architecture intel from JS & HTML mining ------------- */
  if (jsIntel && typeof jsIntel === 'object') {
    if (Array.isArray(jsIntel.frameworks) && jsIntel.frameworks.length) {
      push(TRAITS.TECH_STACK, [...new Set(jsIntel.frameworks)].sort().join(', '), 'observed');
    }
    if (Array.isArray(jsIntel.externalApiOrigins) && jsIntel.externalApiOrigins.length) {
      push(TRAITS.API_EXTERNAL_ORIGINS, [...new Set(jsIntel.externalApiOrigins)].slice(0, 12).join(', '), 'observed');
    }
    if (jsIntel.architecture) {
      push(TRAITS.APP_ARCHITECTURE, String(jsIntel.architecture).slice(0, 120), 'observed');
    }
  }

  /* ---- egress context ---------------------------------------------------
     Named with the context INSIDE the trait so a proxy observation is a
     different row from a direct one. The plan's rule is that a proxy trait must
     not silently become a direct trait; making them separate names is how that
     is enforced rather than promised. */
  if (egress) push(`${TRAITS.EGRESS_CONTEXT}:${String(egress)}`, 'seen', 'observed');

  return rows;
}

/** Persist extracted rows through the store. Failures are counted, not thrown:
 *  a trait write must never fail a finished scan. */
function persist(store, rows = [], { targetId = null } = {}) {
  let written = 0;
  const errors = [];
  for (const row of rows) {
    try {
      store.addTrait({
        host: row.host,
        trait: row.trait,
        value: row.value,
        targetId,
        scanId: row.scanId,
        confidence: row.confidence,
        ttlDays: row.ttlDays,
      });
      written += 1;
    } catch (err) {
      errors.push(String(err.message || err).slice(0, 120));
    }
  }
  return { written, errors };
}

/**
 * What a host's traits are allowed to change. Returns ordering hints and the
 * basis for each, never an allow/deny: the scope guard is not reachable from
 * here, by construction.
 *
 * @param {Array} rows   live traits for one host (store.traitsFor output)
 * @returns {{hints: object[], notes: string[], expiredSeen: number}}
 */
function apply(rows = []) {
  const hints = [];
  const notes = [];
  let expiredSeen = 0;

  for (const row of rows || []) {
    const name = String(row.trait || '');
    const value = String(row.value ?? '');
    const expired = row.expires_at ? String(row.expires_at) <= new Date().toISOString() : false;
    if (expired) { expiredSeen += 1; continue; }

    if (name === TRAITS.WAF_VENDOR) {
      /* A WAF reorders probes. It never suppresses a class: the plan forbids a
         WAF trait turning into a blind spot, so this is a hint with no
         exclusion list attached. */
      hints.push({
        kind: 'order',
        direction: 'later',
        target: 'intrusive',
        because: `a ${value} challenge was observed on this host; intrusive payloads are more likely to be filtered`,
      });
      hints.push({
        kind: 'order',
        direction: 'earlier',
        target: 'passive',
        because: `a ${value} challenge means quiet checks are the only ones guaranteed to reach the application`,
      });
    }

    if (name === TRAITS.PARAM_KEYED) {
      hints.push({ kind: 'seed', names: value.split(',').map((n) => n.trim()).filter(Boolean), because: 'the application answered to these parameter names before' });
    }

    if (name === TRAITS.AUTH_SHAPE) {
      hints.push({ kind: 'expect', status: /403/.test(value) ? 403 : 401, because: `this host refuses with ${value}; a 401/403 the check did not expect is an edge response, not an application answer` });
    }

    if (name === TRAITS.RATE_LIMIT) {
      hints.push({ kind: 'pace', because: `this host rate-limited a previous run (${value.slice(0, 60)})` });
    }

    if (name.startsWith(`${TRAITS.EGRESS_CONTEXT}:`)) {
      hints.push({ kind: 'context', context: name.slice(TRAITS.EGRESS_CONTEXT.length + 1), because: 'a previous run reached this host from that egress' });
    }

    if (name === TRAITS.ARTEX_NOT_APPLICABLE || name === TRAITS.ARTEX_COVERED) {
      const classes = value.split(',').map((c) => c.trim()).filter(Boolean);
      if (classes.length) {
        hints.push({
          kind: 'order',
          direction: 'later',
          classes,
          because: name === TRAITS.ARTEX_NOT_APPLICABLE
            ? `ARTEX recently marked ${classes.join(', ')} not applicable on this host; order later without suppressing`
            : `ARTEX recently tested ${classes.join(', ')} with no issue found; order later without suppressing`,
        });
      }
    }
  }

  if (expiredSeen) notes.push(`${expiredSeen} expired trait(s) withheld - an old observation must not order a probe`);
  if (!hints.length) notes.push('no live traits for this host: the neutral order stands');
  notes.push('traits reorder work only; they cannot allow or deny a request');

  return { hints, notes, expiredSeen };
}

/** One log line for the scan trail, so the operator can see what was reused. */
function describe(rows = [], applied = {}) {
  const live = (rows || []).filter((row) => !row.expires_at || String(row.expires_at) > new Date().toISOString());
  if (!live.length) return 'traits · none for this host · neutral order';
  const names = [...new Set(live.map((row) => row.trait))].join(', ');
  return `traits · ${live.length} live (${names}) · ${applied.hints?.length || 0} hint(s) applied`;
}

module.exports = { TRAITS, TTL_DAYS, hostOf, extract, persist, apply, describe };
