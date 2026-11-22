'use strict';

/**
 * NEXUS-BOUNTY :: WAF / challenge detection
 * ---------------------------------------------------------------------------
 * A scan behind Cloudflare, Akamai or Imperva gets a 403 interstitial with a JS
 * challenge instead of the application. Every content-shaped check then runs its
 * matcher against *that page*, and the result is the failure this module exists
 * to stop: on a real two-scan run, 6 of 11 findings were derived from a
 * "Just a moment…" body or a bare 403/404.
 *
 * The rule: a response that did not reach the application is not evidence about
 * the application. A challenge page, a WAF block page, a 404 the check never
 * validated, or a generic login wall must never produce a `confirmed` finding.
 *
 * This is a *classifier*, not a scan. It answers one question - "did this
 * response come from the app, or from something in front of it?" - and the
 * triage gate uses the answer to decide whether a finding survives.
 */

const wafBlock = require('./waf-block');

/* Fingerprints of the interstitials that return 200 or 403 with a body the app
   never wrote. Each is a title, a cookie, a header or a challenge marker that is
   specific to one product; a generic "403 Forbidden" is handled separately. */
const CHALLENGE_SIGNATURES = [
  { id: 'cloudflare-challenge', re: /Just a moment\.\.\./i },
  { id: 'cloudflare-challenge', re: /<title>\s*Attention Required!\s*\|\s*Cloudflare/i },
  { id: 'cloudflare-challenge', re: /cf-browser-verification|cf_chl_opt|__cf_chl_/i },
  { id: 'cloudflare-blocked', re: /Sorry, you have been blocked.*Cloudflare/i },
  { id: 'cloudflare-ray', re: /cloudflare-nginx|cf-ray/i },
  { id: 'akamai-challenge', re: /akamai.*(bot manager|reference #\d)|_abck|bm_sz/i },
  { id: 'imperva-challenge', re: /incapsula|_Incapsula_Resource|visid_incap/i },
  { id: 'datadome', re: /datadome|dd_cookie_test/i },
  { id: 'sucuri', re: /sucuri website firewall|sucuri_cloudproxy/i },
  { id: 'aws-waf', re: /awswaf|AwsWafIntegration/i },
  { id: 'fortiweb', re: /FortiWeb|fortigate.*blocked/i },
  { id: 'akamai-denied', re: /Access Denied.*Reference #\d+\./i },
];

/* Cookies that mean "a sensor already decided you are a bot". */
const CHALLENGE_COOKIES = /^(__cf_bm|cf_clearance|_abck|bm_sz|ak_bmsc|datadome|incap_ses|visid_incap|aws-waf-token)$/i;

/* Statuses that mean "the app was reached". Anything else is either an error
   page or a gate, and a matcher over it proves nothing about the app. */
const APP_STATUS = new Set([200, 201, 202, 204, 206, 301, 302, 303, 307, 308, 400, 401, 409, 422, 500, 502, 503]);

/**
 * Classify one response. Returns
 *   { reached: true,  kind: 'app' }
 *   { reached: false, kind: 'challenge'|'waf-block'|'not-found'|'error'|'empty', id, detail }
 *
 * `expectStatus` lets a caller say what the check considers a success: a
 * security-headers check assesses the root, so a 404 there is not evidence; an
 * exposed-file check WANTS a 200 and treats 403 as a miss, so its own logic
 * still applies. When omitted, only a challenge/WAF/5xx counts as "not reached".
 */
function classify(res, { expectStatus = null } = {}) {
  if (!res) return { reached: false, kind: 'empty', id: 'no-response', detail: 'no response object' };
  const status = Number(res.status) || 0;
  const body = String(res.body || '');
  const head = body.slice(0, 4000);
  const headers = res.headers || {};

  /* 1. A challenge page can arrive as 200, 403 or 503. The body is the tell. */
  for (const sig of CHALLENGE_SIGNATURES) {
    if (sig.re.test(head)) {
      return {
        reached: false,
        kind: 'challenge',
        id: sig.id,
        detail: `WAF interstitial (${sig.id}) — the request did not reach the application`,
      };
    }
  }

  /* 1b. A soft-200 edge denial page. Akamai answers `200` with a vendor error
     template, so neither the status rules nor the challenge list catch it: two
     denial pages then compare as "identical content" and a REST call reads as an
     accepted request. Deliberately the STRUCTURAL signature only - calling the
     full block list here would also close every page that merely mentions a
     captcha or a security policy, which is most login pages. */
  const denial = wafBlock.edgeDenial(body);
  if (denial) {
    return {
      reached: false,
      kind: 'challenge',
      id: 'edge-denial',
      detail: `edge denial page ("${denial}") — the request did not reach the application`,
    };
  }

  /* 2. A challenge cookie with no body match still means the edge intervened. */
  const setCookie = String(headers['set-cookie'] || '');
  const cookieHit = setCookie.split(/,(?=\s*[A-Za-z0-9_\-]+=)/)
    .map((part) => part.split('=')[0].trim())
    .find((name) => CHALLENGE_COOKIES.test(name));
  if (cookieHit && (status === 403 || status === 503)) {
    return {
      reached: false,
      kind: 'challenge',
      id: `cookie:${cookieHit}`,
      detail: `edge sensor cookie "${cookieHit}" with ${status}`,
    };
  }

  /* 3. A transport error is not an observation. */
  if (res.error || status === 0) {
    return { reached: false, kind: 'error', id: 'transport', detail: String(res.error || 'no status') };
  }

  /* 4. Server errors: a 500 can be *caused* by the payload and is legitimately
     interesting, so it counts as reached - the template decides what it means. */

  /* 5. A 401/403 the check did not expect means it never got past auth. */
  if ((status === 401 || status === 403) && !expectStatusAllows(expectStatus, status)) {
    return {
      reached: false,
      kind: 'waf-block',
      id: `status:${status}`,
      detail: `${status} — the request was refused before the application logic ran`,
    };
  }

  /* 6. A 404 the check did not expect: the path does not exist, so nothing about
     it is an observation. This is the "assessed a 404 page" failure. */
  if (status === 404 && !expectStatusAllows(expectStatus, status)) {
    return {
      reached: false,
      kind: 'not-found',
      id: 'status:404',
      detail: '404 — the check assessed an error page instead of the application',
    };
  }

  /* 7. An empty 200 is a routing artefact - but only when a body was actually
     captured. `undefined`/`''` from a caller that did not attach the response is
     "unstated", not "empty": closing on that would fail every finding whose
     proof blob does not carry the body, which is most of them. */
  const bodyCaptured = typeof res.body === 'string' && res.body.length > 0;
  if (status >= 200 && status < 300 && res.body !== undefined && res.body !== null
      && String(res.body).trim().length === 0 && bodyCaptured === false
      && !expectStatusAllows(expectStatus, 200)) {
    return { reached: false, kind: 'empty', id: 'empty-200', detail: '200 with an empty body' };
  }

  return { reached: true, kind: 'app', id: 'ok', detail: '' };
}

function expectStatusAllows(expectStatus, status) {
  if (expectStatus === null || expectStatus === undefined) return false;
  const list = Array.isArray(expectStatus) ? expectStatus : [expectStatus];
  return list.map(Number).includes(Number(status));
}

/**
 * Did every response in a timing-differential experiment come from the app?
 * A time-based SQLi that "slept" behind a WAF is the instrument measuring the
 * WAF's tarpit, not the database.
 */
function allReached(responses = []) {
  const verdicts = responses.map((res) => classify(res));
  const blocked = verdicts.filter((verdict) => !verdict.reached);
  return {
    ok: blocked.length === 0,
    blocked,
    detail: blocked.length ? `${blocked.length} of ${verdicts.length} response(s) never reached the app: ${blocked[0].detail}` : '',
  };
}

module.exports = {
  classify,
  allReached,
  CHALLENGE_SIGNATURES,
  CHALLENGE_COOKIES,
  APP_STATUS,
};