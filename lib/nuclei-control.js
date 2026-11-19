'use strict';

/**
 * NEXUS-BOUNTY :: nuclei control contract
 * ---------------------------------------------------------------------------
 * A nuclei match is a string that appeared in a response. That is a claim, not
 * a proof: an SPA front controller answers 200 with the app shell for every
 * path, a docs page quotes `root:x:0:0`, and a WAF block page contains the word
 * "blocked". Every nuclei experiment therefore recorded `control_ref: null`,
 * which honestly said "no control" but also made those findings ineligible as
 * training labels.
 *
 * This module supplies the missing half: a PAIRED BENIGN REQUEST that could
 * falsify the match, chosen by what the template actually claimed.
 *
 * The rule that keeps it honest: a control is only proposed when the claim is
 * of a kind a benign request can falsify. A status-only or timing match has no
 * such control, and the module says so rather than inventing one. A fabricated
 * control_ref is worse than a null one — it turns a guess into a label.
 */

const crypto = require('node:crypto');

/* Claims a sibling request CAN falsify: the marker should not appear on a path
   that does not exist. */
const PATH_CLAIM = /expos|disclos|backup|config|\.env|\.git|directory-listing|panel|login-page|phpinfo|server-status|debug|swagger|openapi|graphql-introspection|actuator|install|readme|changelog/i;
/* Claims about the response body carrying a specific marker. */
const BODY_CLAIM = /token|key|secret|credential|password|api-key|private-key|jwt/i;
/* Claims a benign sibling cannot falsify. */
const NO_CONTROL = /timing|blind|oob|interactsh|dns|redirect|header|cors|tls|cert|cve-\d{4}|rce|sqli|injection|xss|ssti|lfi|traversal/i;

function nonce() {
  return crypto.randomBytes(5).toString('hex');
}

/**
 * What kind of claim is this, and can a benign request falsify it?
 * @returns {{kind:string, controllable:boolean, reason:string}}
 */
function classify(rec = {}) {
  const id = String(rec['template-id'] || rec.templateID || rec.template || '');
  const matcher = String(rec['matcher-name'] || '');
  const type = String(rec.type || rec['matcher-status'] || '');
  const hay = `${id} ${matcher} ${type}`;

  if (NO_CONTROL.test(hay) && !PATH_CLAIM.test(hay)) {
    return { kind: 'behavioural', controllable: false, reason: 'a behavioural or injection claim needs a class-specific control, not a sibling request' };
  }
  if (PATH_CLAIM.test(hay)) {
    return { kind: 'path-exposure', controllable: true, reason: 'the marker must not appear on a path that does not exist' };
  }
  if (BODY_CLAIM.test(hay)) {
    return { kind: 'body-marker', controllable: true, reason: 'the marker must not appear on an unrelated response from the same host' };
  }
  /* A bare word/status match with no recognisable class: a sibling still
     tests the catch-all case, which is the commonest nuclei false positive. */
  if (rec['matched-at'] || rec.host) {
    return { kind: 'generic-match', controllable: true, reason: 'a catch-all router answers every path; a fabricated sibling reveals it' };
  }
  return { kind: 'unknown', controllable: false, reason: 'the record does not say what was matched' };
}

/**
 * Build the benign sibling URL for a matched endpoint.
 * Same origin, same directory depth, a name that cannot exist.
 */
function controlUrl(matchedAt) {
  let url;
  try { url = new URL(String(matchedAt)); } catch (_) { return null; }
  const parts = url.pathname.split('/').filter(Boolean);
  const leaf = parts.length ? parts[parts.length - 1] : '';
  const ext = (/(\.[a-z0-9]{1,6})$/i.exec(leaf) || [])[1] || '';
  const dir = parts.slice(0, -1).join('/');
  const fake = `nexus-${nonce()}${ext}`;
  url.pathname = `/${dir ? `${dir}/` : ''}${fake}`;
  url.search = '';
  url.hash = '';
  return url.href;
}

/** The markers the template matched on, as far as the record reveals them. */
function markersOf(rec = {}) {
  const out = [];
  const extracted = rec['extracted-results'] || rec.extractor || [];
  for (const value of Array.isArray(extracted) ? extracted : [extracted]) {
    const s = String(value || '').trim();
    if (s && s.length >= 4 && s.length <= 200) out.push(s);
  }
  const matcher = String(rec['matcher-name'] || '').trim();
  /* A matcher name is often the literal word the template looked for. */
  if (matcher && matcher.length >= 4 && !/^(word|status|regex|dsl|binary)$/i.test(matcher)) out.push(matcher);
  return [...new Set(out)].slice(0, 6);
}

/**
 * Run the paired control.
 *
 * @param {object} rec        the nuclei record
 * @param {object} input
 * @param {Function} input.http  (url) => { ok, status, body }
 * @returns {Promise<{ran:boolean, controllable:boolean, kind:string,
 *                    controlRef:string|null, outcome:string|null, detail:string}>}
 */
async function runControl(rec = {}, { http } = {}) {
  const verdict = classify(rec);
  if (!verdict.controllable) {
    return { ran: false, controllable: false, kind: verdict.kind, controlRef: null, outcome: null, detail: verdict.reason };
  }
  if (typeof http !== 'function') {
    return { ran: false, controllable: true, kind: verdict.kind, controlRef: null, outcome: null, detail: 'no http client supplied' };
  }
  const matched = String(rec['matched-at'] || rec.host || rec.url || '');
  const sibling = controlUrl(matched);
  if (!sibling) {
    return { ran: false, controllable: true, kind: verdict.kind, controlRef: null, outcome: null, detail: 'matched-at is not an absolute URL' };
  }

  let res;
  try { res = await http(sibling); } catch (err) {
    return { ran: false, controllable: true, kind: verdict.kind, controlRef: null, outcome: null, detail: String(err.message || err).slice(0, 140) };
  }
  if (!res || res.ok === false) {
    return { ran: false, controllable: true, kind: verdict.kind, controlRef: null, outcome: null, detail: res?.error || 'control request failed' };
  }

  const body = String(res.body || '');
  const markers = markersOf(rec);
  const echoed = markers.filter((m) => body.includes(m));

  /* The sibling carries the same markers: the match was page furniture or a
     catch-all, not an exposure. This REFUTES the claim. */
  if (echoed.length) {
    return {
      ran: true, controllable: true, kind: verdict.kind,
      controlRef: `control:nuclei-sibling:${sibling.slice(0, 120)}`,
      outcome: 'refuted',
      detail: `the fabricated sibling also returns ${echoed.slice(0, 2).join(', ').slice(0, 120)}`,
    };
  }

  /* A sibling that answers with the same body LENGTH as a real page is the
     SPA-shell case even when no literal marker was extractable. */
  const matchedLength = Number(rec['response-length'] || 0);
  if (matchedLength > 0 && body.length > 0) {
    const delta = Math.abs(body.length - matchedLength);
    if (delta <= Math.max(40, Math.floor(matchedLength * 0.02))) {
      return {
        ran: true, controllable: true, kind: verdict.kind,
        controlRef: `control:nuclei-sibling:${sibling.slice(0, 120)}`,
        outcome: 'refuted',
        detail: `the fabricated sibling returns the same body length (${body.length} vs ${matchedLength}) — a front controller, not an exposed resource`,
      };
    }
  }

  return {
    ran: true, controllable: true, kind: verdict.kind,
    controlRef: `control:nuclei-sibling:${sibling.slice(0, 120)}`,
    outcome: null,
    detail: markers.length
      ? `the fabricated sibling (${res.status}) does not carry the matched marker(s)`
      : `the fabricated sibling answered ${res.status} with a different body`,
  };
}

module.exports = { classify, controlUrl, markersOf, runControl };