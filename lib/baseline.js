'use strict';

/**
 * NEXUS-BOUNTY :: response baseline
 * ---------------------------------------------------------------------------
 * The single biggest source of false positives in this tool is a check that
 * compares against nothing. It asks for `/x?id=999999`, gets a 200 with a
 * generic page, and calls it a finding because it never established what "this
 * page does not exist" looks like on that host.
 *
 * This module establishes it. One benign request per host, cached for the run,
 * recording the things a later finding has to differ from:
 *
 *   status        what the host says for a path that certainly does not exist
 *   bodyHash      a normalised hash, so "same page" is not "same bytes"
 *   bodyLength    with a tolerance, because timestamps and request ids vary
 *   title         the <title> of the not-found page
 *   reach         whether that response even came from the app (a WAF block is
 *                 not a baseline - it means every later comparison is invalid)
 *
 * The comparison rule is deliberately conservative: a candidate is "the same as
 * the catch-all" only when the status matches AND the title matches AND the
 * length is within tolerance OR the normalised hash matches. Any one difference
 * is enough to treat the response as distinct, because a false "identical" hides
 * a real finding, which is the failure mode that costs the most.
 */

const crypto = require('node:crypto');
const wafDetect = require('./waf-detect');

/* A path no application serves. Random per host so an app cannot cache it, and
   distinctive so a log shows exactly which request was the control. */
function controlPath() {
  return `/nexus-baseline-${crypto.randomBytes(6).toString('hex')}`;
}

/**
 * Normalise a body before hashing: strip the things that vary between two
 * requests for the *same* page (csrf tokens, timestamps, request ids, nonces,
 * session blobs) so "same page" is decided on structure rather than noise.
 */
function normalise(body) {
  return String(body || '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '<script/>')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '<style/>')
    /* tokens, nonces, uuids, long hex blobs */
    .replace(/[A-Za-z0-9_-]{24,}/g, '<tok>')
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<uuid>')
    /* timestamps and dates */
    .replace(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?Z?/g, '<ts>')
    .replace(/\b\d{10,13}\b/g, '<epoch>')
    /* volatile query garbage */
    .replace(/\s+/g, ' ')
    .trim();
}

function hashOf(text) {
  return crypto.createHash('sha256').update(text).digest('hex').slice(0, 16);
}

function titleOf(body) {
  const match = /<title[^>]*>([\s\S]{0,200}?)<\/title>/i.exec(String(body || ''));
  return match ? match[1].replace(/\s+/g, ' ').trim().toLowerCase() : '';
}

/** Build a baseline record from one response. */
function describe(res) {
  const body = String(res?.body || '');
  const normalised = normalise(body);
  return {
    status: Number(res?.status) || 0,
    bodyHash: hashOf(normalised),
    bodyLength: normalised.length,
    title: titleOf(body),
    contentType: String(res?.headers?.['content-type'] || '').split(';')[0].trim().toLowerCase(),
    redirected: Boolean(res?.headers?.location),
  };
}

/**
 * Fetch the baseline for one origin. `http` is the engine's ctx.http, so the
 * request goes through the same scope guard, proxy and budget as everything else.
 */
async function capture(http, origin, { path = null } = {}) {
  if (typeof http !== 'function') return { ok: false, error: 'NO_HTTP' };
  const probePath = path || controlPath();
  let res;
  try {
    res = await http(probePath);
  } catch (err) {
    return { ok: false, error: String(err.message || err).slice(0, 160), path: probePath };
  }
  if (!res || !res.ok) {
    return { ok: false, error: String(res?.error || 'request failed').slice(0, 160), path: probePath };
  }

  /* A WAF block as the baseline is worse than no baseline: every later
     comparison would be "same as the block page" and every finding would look
     like the catch-all. Report it instead of caching it.
     A 404 is the *healthy* baseline, not a block, so the classifier is asked
     only about the two kinds that make the baseline useless: a challenge page
     and a refused request. */
  const reach = wafDetect.classify(res);
  if (!reach.reached && (reach.kind === 'challenge' || reach.kind === 'waf-block' || reach.kind === 'error')) {
    return { ok: false, error: `baseline blocked: ${reach.detail}`, path: probePath, blocked: reach.kind };
  }

  const record = describe(res);
  /* The common, healthy shape: the app answers 404 for an unknown path. That is
     the strongest baseline available, because a 200 later is already a signal. */
  return {
    ok: true,
    origin,
    path: probePath,
    caught: record.status === 200,
    ...record,
  };
}

/**
 * Is `res` effectively the catch-all page?
 *
 * Returns { same: boolean, why: string }. `same: true` means the response is
 * indistinguishable from "this path does not exist", so any finding resting on
 * it is measuring the router, not the application.
 */
function isCatchAll(baseline, res) {
  if (!baseline || !baseline.ok) return { same: false, why: 'no baseline for this host' };
  const record = describe(res);

  /* Different status is decisive: it is not the catch-all. */
  if (record.status !== baseline.status) {
    return { same: false, why: `status ${record.status} differs from the ${baseline.status} baseline` };
  }

  /* Same status, same normalised body: the same page. */
  if (record.bodyHash === baseline.bodyHash) {
    return { same: true, why: `identical to the catch-all page (${baseline.status}, ${record.bodyLength}b)` };
  }

  /* Same status, same length within 2% AND same title: also the same page with
     volatile content (a timestamp, a request id the normaliser missed). */
  const tolerance = Math.max(16, Math.round(baseline.bodyLength * 0.02));
  const lengthClose = Math.abs(record.bodyLength - baseline.bodyLength) <= tolerance;
  const titleSame = record.title === baseline.title;
  if (lengthClose && titleSame && baseline.bodyLength > 0) {
    return { same: true, why: `same shape as the catch-all (${baseline.status}, ~${record.bodyLength}b, title "${record.title}")` };
  }

  return {
    same: false,
    why: `differs from the catch-all (${record.status} vs ${baseline.status}, ${record.bodyLength}b vs ${baseline.bodyLength}b)`,
  };
}

/**
 * Per-run cache keyed by origin. Building a baseline costs one request per host;
 * a 40-endpoint scan across 3 hosts costs 3, not 40.
 */
function createCache() {
  const seen = new Map();
  return {
    async get(http, url) {
      let origin;
      try { origin = new URL(url).origin; } catch (_) { return null; }
      if (seen.has(origin)) return seen.get(origin);
      const baseline = await capture(http, origin);
      seen.set(origin, baseline);
      return baseline;
    },
    size() { return seen.size; },
    entries() { return [...seen.entries()]; },
  };
}

module.exports = {
  capture,
  describe,
  isCatchAll,
  createCache,
  normalise,
  hashOf,
  titleOf,
  controlPath,
};