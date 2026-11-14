'use strict';

/**
 * NEXUS-BOUNTY :: baseline-aware signal matching
 * ---------------------------------------------------------------------------
 * Every family probe in lib/inject.js matches a marker in the response body.
 * Almost none of them asked whether that marker was already there before the
 * payload was sent, and that is the single largest remaining source of false
 * positives in the active probe:
 *
 *   - LFI matched `root:x:0:0` on any page that documents /etc/passwd, or on a
 *     CTF writeup, or on a page listing sample config.
 *   - SSTI matched the literal `9359` on any page that contains that number
 *     (a price, an id, a year range) with no template involved.
 *   - CMDI matched `uid=\d+\(` on any page that prints a user table.
 *   - Host-header matched the canary because the app echoes *every* header in a
 *     debug panel, not because it built a URL from it.
 *
 * The rule this module enforces: a marker counts only when it is NEW relative to
 * the baseline response for that same target. A marker already present in the
 * baseline is page furniture, and reporting it is the tool telling the operator
 * something it did not learn.
 *
 * Deliberately conservative in the other direction too: the baseline is compared
 * on the raw body, not a normalised one, because a marker that appears in the
 * baseline at all - even in different surrounding markup - is not evidence of
 * the payload having done anything.
 */

/** Does this marker appear in the baseline body? */
function inBaseline(baseline, marker) {
  if (!baseline || baseline.error) return false;
  const body = String(baseline.body || '');
  if (!body) return false;
  if (marker instanceof RegExp) return marker.test(body);
  return body.includes(String(marker));
}

/**
 * Which of `signs` are present in `body` AND absent from the baseline.
 *
 * @param {object} baseline  the pre-payload response for this target
 * @param {string} body      the post-payload response body
 * @param {Array}  signs     strings or RegExps
 * @returns {Array} the signs that are genuinely new
 */
function newSigns(baseline, body, signs) {
  const text = String(body || '');
  if (!text) return [];
  const out = [];
  for (const sign of signs || []) {
    const hit = sign instanceof RegExp ? sign.test(text) : text.includes(String(sign));
    if (!hit) continue;
    if (inBaseline(baseline, sign)) continue;
    out.push(sign);
  }
  return out;
}

/** First new sign, or null. The common call shape in a probe. */
function firstNewSign(baseline, body, signs) {
  const hits = newSigns(baseline, body, signs);
  return hits.length ? hits[0] : null;
}

/**
 * Did the response change at all relative to the baseline?
 *
 * Used by the checks whose evidence is "the page looks different now" rather
 * than a specific marker (403 bypass, boolean SQLi). A response identical to the
 * baseline cannot be a bypass, and a response whose length differs by a couple
 * of bytes is noise, not a differential.
 */
function changed(baseline, res, { minBytes = 24, minRatio = 0.05 } = {}) {
  if (!baseline || baseline.error || !res || res.error) return { changed: false, why: 'no comparable responses' };
  if (Number(res.status) !== Number(baseline.status)) {
    return { changed: true, why: `status ${baseline.status} → ${res.status}` };
  }
  const before = String(baseline.body || '');
  const after = String(res.body || '');
  if (before === after) return { changed: false, why: 'body identical to the baseline' };
  const delta = Math.abs(after.length - before.length);
  const ratio = delta / Math.max(1, Math.max(before.length, after.length));
  if (delta < minBytes && ratio < minRatio) {
    return { changed: false, why: `body differs by only ${delta} byte(s), within noise` };
  }
  return { changed: true, why: `body differs by ${delta} byte(s)` };
}

/**
 * A marker that the payload itself planted, so its presence proves the
 * application processed the input rather than echoing it only when the marker
 * could not plausibly be echoed: the probe compares a *different* marker in the
 * same parameter. Returns the two markers to compare.
 */
function markerPair(prefix = 'nx') {
  const crypto = require('node:crypto');
  const a = `${prefix}${crypto.randomBytes(4).toString('hex')}`;
  const b = `${prefix}${crypto.randomBytes(4).toString('hex')}`;
  return { a, b };
}

module.exports = { inBaseline, newSigns, firstNewSign, changed, markerPair };