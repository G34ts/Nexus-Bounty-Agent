'use strict';

/**
 * NEXUS-BOUNTY :: false-positive reject rules
 * ---------------------------------------------------------------------------
 * Phase 1 of docs/PLAN-research-adaptive-learning.md. The writeups KB has carried
 * a false-positive taxonomy for a while, `lib/triage.js` consults it — and the
 * plan's acceptance criterion still went unmet: "at least 5 promoted into
 * deterministic reject rules". A taxonomy entry is a paragraph; a reject rule is
 * a condition the scan path evaluates.
 *
 * Each rule here is exactly that condition. It reads the evidence blob a
 * template already produced and answers one question: is this class's own
 * false-positive test already failed by the evidence in hand?
 *
 * Two rules this file will not break:
 *
 *   1. A rule fires only on a fact the evidence actually carries. A missing fact
 *      is "unstated", never "false positive" — a rule that closed on absence
 *      would become a second source of false negatives, which is the same sin in
 *      the other direction.
 *   2. A rule never raises severity, never creates a finding, and never turns a
 *      proof into a non-proof it cannot see. It returns a reject reason; the
 *      caller decides what to do with it.
 *
 * Every rule names the writeups KB class it enforces, so `fpCheck(id)` prints
 * the same test the operator reads in the report.
 */

/* ---- evidence helpers ---------------------------------------------------- */

/** Read a nested evidence path, tolerating a string blob. */
function read(evidence, path) {
  if (evidence === null || evidence === undefined) return undefined;
  let doc = evidence;
  if (typeof doc === 'string') {
    try { doc = JSON.parse(doc); } catch (_) { return undefined; }
  }
  const parts = String(path).split('.');
  let cursor = doc;
  for (const part of parts) {
    if (cursor === null || typeof cursor !== 'object') return undefined;
    cursor = cursor[part];
  }
  return cursor;
}

/** Whole evidence as searchable text, for marker-style facts. */
function textOf(evidence) {
  if (evidence === null || evidence === undefined) return '';
  return typeof evidence === 'string' ? evidence : JSON.stringify(evidence);
}

function is2xx(status) {
  const n = Number(status);
  return Number.isFinite(n) && n >= 200 && n < 300;
}

function isDenied(status) {
  const n = Number(status);
  return n === 401 || n === 403;
}

/**
 * Are two bodies the same PAGE? Volatile bits (request ids, nonces, csrf tokens,
 * timestamps) differ between two requests for the same page, so a byte compare
 * says "different" about the same denial page and a 2% length window says the
 * same. lib/baseline.js normalises before hashing for exactly this reason, and
 * this borrows its rule rather than inventing a second one.
 *
 * A page is the same when its title matches AND its normalised length is within
 * tolerance. The title is required, not optional: a real 403 bypass returns the
 * PROTECTED page, whose title differs. Two bodies that merely look alike in
 * length but carry different titles are different pages.
 */
function normaliseBody(text) {
  return String(text ?? '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '<script/>')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '<style/>')
    .replace(/[A-Za-z0-9_-]{24,}/g, '<tok>')
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, '<uuid>')
    .replace(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?/g, '<ts>')
    .replace(/\b\d{10,13}\b/g, '<epoch>')
    /* A request/incident/support id is the single most common per-response
       difference on a denial page, and it carries no meaning here. */
    .replace(/\b(?:request|incident|support|trace|correlation)[ _-]?id\b\s*[:=#]?\s*[A-Za-z0-9-]{2,}/gi, '<id>')
    .replace(/\s+/g, ' ')
    .trim();
}

function titleOf(text) {
  const match = /<title[^>]*>([\s\S]{0,200}?)<\/title>/i.exec(String(text ?? ''));
  return match ? match[1].replace(/\s+/g, ' ').trim().toLowerCase() : '';
}

function sameBody(a, b, tolerance = 0.2) {
  const left = String(a ?? '');
  const right = String(b ?? '');
  if (!left || !right) return false;
  const leftTitle = titleOf(left);
  const rightTitle = titleOf(right);
  /* Both pages carry a title and they disagree: different pages, whatever the
     lengths say. This is what keeps a real bypass out of the reject rule. */
  if (leftTitle && rightTitle && leftTitle !== rightTitle) return false;
  const nl = normaliseBody(left);
  const nr = normaliseBody(right);
  if (nl === nr) return true;
  const lenDiff = Math.abs(nl.length - nr.length) / Math.max(nl.length, nr.length);
  return lenDiff <= tolerance;
}

/* ---- the rules ----------------------------------------------------------- */

/**
 * id             stable slug, matches the writeups KB false-positive id where one exists
 * class          the FP class enforced, for the human reading the log
 * test(finding)  true when the evidence fails THIS class's own flip test
 * reason         one line naming the observation that decided it
 */
const RULES = [
  {
    id: 'catch-all-answer',
    class: 'spa-catchall',
    /* The IDOR family's own control: request a fabricated id AND compare what
       comes back. idor-numeric writes fabricatedStatus and novelValues for
       exactly this test. A fabricated id the application SERVES (2xx) but whose
       body carries nothing our own object does not is the catch-all page — one
       router answering every path, which is not an object anybody owns. */
    test(finding) {
      const status = read(finding.evidence, 'fabricatedStatus');
      const novel = read(finding.evidence, 'novelValues');
      if (status === undefined) return false;
      if (!is2xx(status)) return false;
      return Array.isArray(novel) ? novel.length === 0 : false;
    },
    reason: 'the fabricated id answered 2xx with nothing the owned object did not already carry: that is the catch-all page, not a foreign object',
  },
  {
    id: 'status-only-difference',
    class: '403-vs-401',
    /* A 403→200 whose body is the denial page. The template records the baseline
       status and a body sample; the rule needs the denial body to compare, so it
       fires only when the evidence states both bodies or the explicit flag. */
    test(finding) {
      const baseline = read(finding.evidence, 'baseline');
      const status = finding.status ?? read(finding.evidence, 'status');
      if (!isDenied(baseline) || !is2xx(status)) return false;
      const denial = read(finding.evidence, 'denialBody') ?? read(finding.evidence, 'baselineSample');
      const body = read(finding.evidence, 'sample') ?? finding.body;
      if (denial === undefined || body === undefined) return false;
      return sameBody(denial, body);
    },
    reason: 'the status changed but the body is the denial page: no content difference means no bypass',
  },
  {
    id: 'reflection-without-execution',
    class: 'reflected-not-executed',
    /* A reflected marker is a string in a response. Execution is a fact about a
       browser. When the evidence claims reflection and carries no execution or
       out-of-band proof, the marker did not run. */
    test(finding) {
      const reflected = read(finding.evidence, 'reflected');
      const executed = read(finding.evidence, 'executed');
      const oob = read(finding.evidence, 'oobProven');
      if (reflected !== true) return false;
      return executed !== true && oob !== true;
    },
    reason: 'the marker was reflected in the body with no execution and no out-of-band proof: reflection is not script execution',
  },
  {
    id: 'cache-equality-without-cache-evidence',
    class: 'cache-equality-no-evidence',
    /* A cached copy is proven by a cache SIGNAL (Age, X-Cache, CF-Cache-Status,
       or a store-then-hit sequence), not by two responses happening to match.
       Two identical bodies can be two application renders of the same page. */
    test(finding) {
      const claims = read(finding.evidence, 'cacheHits') ?? read(finding.evidence, 'unauthenticatedCache');
      if (!claims) return false;
      const signals = [
        read(finding.evidence, 'age'),
        read(finding.evidence, 'xCache') ?? read(finding.evidence, 'xcache'),
        read(finding.evidence, 'cacheStatus') ?? read(finding.evidence, 'cfCacheStatus'),
        read(finding.evidence, 'cacheControl') ?? read(finding.evidence, 'seedCache'),
      ];
      return signals.every((value) => value === undefined || value === null || value === '' || value === 'MISS');
    },
    reason: 'the responses matched but no cache signal accompanied them: byte equality without a cache header is not a cache',
  },
  {
    id: 'version-match-not-proof',
    class: 'cve-version-match',
    /* A banner or version string identifies software, not a patch level. The
       rule fires only when the evidence states a version AND carries no exploit
       effect: an out-of-band interaction, a driver error, or a command marker. */
    test(finding) {
      const version = read(finding.evidence, 'version') ?? read(finding.evidence, 'banner')
        ?? read(finding.evidence, 'affectedVersion');
      if (version === undefined || version === null || version === '') return false;
      const proof = [
        read(finding.evidence, 'oobProven'),
        read(finding.evidence, 'dbError'),
        read(finding.evidence, 'executed'),
        read(finding.evidence, 'cmdOutput'),
      ];
      if (proof.some((value) => value !== undefined && value !== null && value !== false && value !== '')) return false;
      /* A fingerprint-only match is a match on the string, nothing more. */
      return /banner|version|fingerprint/i.test(textOf(finding.evidence));
    },
    reason: 'a version string matched an affected range and nothing else: backported fixes make a banner an unreliable patch level',
  },
  {
    id: 'public-route-as-bypass',
    class: 'idor-public-object',
    /* A route that answers without auth is not a bypass if it answers the public
       page. The rule needs the public body stated; without it, "unstated". */
    test(finding) {
      const withoutAuth = read(finding.evidence, 'unauthenticatedStatus') ?? read(finding.evidence, 'anonymousStatus');
      if (!is2xx(withoutAuth)) return false;
      const publicBody = read(finding.evidence, 'publicSample') ?? read(finding.evidence, 'marketingSample');
      const body = read(finding.evidence, 'sample') ?? read(finding.evidence, 'otherSample');
      if (publicBody === undefined || body === undefined) return false;
      return sameBody(publicBody, body);
    },
    reason: 'the route answered without auth because it is public: the body is the public page, so no authorization boundary was crossed',
  },
  {
    id: 'stale-cdn-variant',
    class: 'stale-cdn-variant',
    /* A behaviour difference explained entirely by an edge/CDN header change.
       The evidence must SAY the only difference was an edge header. */
    test(finding) {
      const onlyEdge = read(finding.evidence, 'onlyEdgeHeaderDiffers');
      if (onlyEdge !== true) return false;
      const vendor = read(finding.evidence, 'vendor') ?? read(finding.evidence, 'cdn');
      return Boolean(vendor);
    },
    reason: 'the only difference was an edge/CDN header: a stale CDN variant is not a behaviour change by the application',
  },
];

const BY_ID = new Map(RULES.map((rule) => [rule.id, rule]));

/**
 * Evaluate every rule against one finding.
 * @returns {{reject: boolean, rule: string|null, class: string|null, reason: string, evaluated: number}}
 */
function evaluate(finding = {}) {
  for (const rule of RULES) {
    let fired = false;
    try { fired = rule.test(finding) === true; } catch (_) { fired = false; }
    if (fired) {
      return { reject: true, rule: rule.id, class: rule.class, reason: rule.reason, evaluated: RULES.length };
    }
  }
  return { reject: false, rule: null, class: null, reason: '', evaluated: RULES.length };
}

/** The rule set, for a console that lists what the gate enforces. */
function list() {
  return RULES.map((rule) => ({ id: rule.id, class: rule.class, reason: rule.reason }));
}

function get(id) {
  return BY_ID.get(String(id || '').trim()) || null;
}

/** Counts for the research stats line: rules is the number that matters, because
    a taxonomy entry nobody evaluates is the state this module exists to end. */
function counts() {
  return { rules: RULES.length, classes: new Set(RULES.map((rule) => rule.class)).size };
}

module.exports = { RULES, list, get, evaluate, counts, sameBody, normaliseBody, read };
