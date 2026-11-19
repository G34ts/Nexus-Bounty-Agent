'use strict';

/**
 * NEXUS-BOUNTY :: authenticated scan profiles
 * ---------------------------------------------------------------------------
 * Most bounty value is behind a login. The tool could already log in once per
 * scan (`options.credentials`), but two things were missing:
 *
 *   1. the operator had to re-supply credentials for every run, so authenticated
 *      scanning was a chore rather than a default;
 *   2. nothing noticed when the session EXPIRED mid-scan. Every request after
 *      expiry silently became an anonymous request, and the scan reported
 *      "no signal" for classes it had actually stopped testing.
 *
 * A profile is a named, reusable login. It is stored in
 * `config/auth-profiles.json`, which is gitignored, and the password is never
 * returned by any accessor, never logged, and never written to a finding.
 *
 * Session validity is checked against a VERIFY URL, not against a cookie's
 * presence: a jar full of expired cookies looks identical to a live one until
 * you ask the application who you are.
 */

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const FILE = path.join(ROOT, 'config', 'auth-profiles.json');
const MAX_PROFILES = 20;

const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/i;
/* A login page after "success" is the commonest false positive in auth checks. */
const LOGIN_HINT = /sign[ -]?in|log[ -]?in|login|authenticate|session expired|please authenticate/i;

function load() {
  try {
    const doc = JSON.parse(fs.readFileSync(FILE, 'utf8'));
    return doc && typeof doc === 'object' && doc.profiles ? doc : { profiles: {} };
  } catch (_) {
    return { profiles: {} };
  }
}

function save(doc) {
  fs.mkdirSync(path.dirname(FILE), { recursive: true });
  fs.writeFileSync(FILE, JSON.stringify(doc, null, 2), 'utf8');
}

/** Public shape: everything except the secret. */
function describe(profile) {
  if (!profile) return null;
  return {
    name: profile.name,
    host: profile.host,
    loginUrl: profile.loginUrl,
    username: profile.username,
    verifyUrl: profile.verifyUrl || '',
    successPattern: profile.successPattern || '',
    hasSecret: Boolean(profile.password),
    createdAt: profile.createdAt || null,
    lastUsedAt: profile.lastUsedAt || null,
    lastResult: profile.lastResult || null,
  };
}

function list() {
  return Object.values(load().profiles).map(describe);
}

function get(name) {
  const doc = load();
  return doc.profiles[String(name || '').toLowerCase()] || null;
}

/**
 * Create or replace a profile. The password is accepted here and nowhere else;
 * it is never echoed back.
 */
function put(input = {}) {
  const name = String(input.name || '').trim().toLowerCase();
  if (!NAME_RE.test(name)) throw Object.assign(new Error('name must be 1-32 chars of a-z0-9_-'), { code: 'INVALID_NAME' });
  const loginUrl = String(input.loginUrl || '').trim();
  let host = '';
  try { host = new URL(loginUrl).hostname; } catch (_) {
    throw Object.assign(new Error('loginUrl must be an absolute URL'), { code: 'INVALID_LOGIN_URL' });
  }
  if (!input.username) throw Object.assign(new Error('username is required'), { code: 'NO_USERNAME' });
  if (!input.password) throw Object.assign(new Error('password is required'), { code: 'NO_PASSWORD' });

  const doc = load();
  if (!doc.profiles[name] && Object.keys(doc.profiles).length >= MAX_PROFILES) {
    throw Object.assign(new Error(`at most ${MAX_PROFILES} profiles`), { code: 'TOO_MANY' });
  }
  doc.profiles[name] = {
    name,
    host,
    loginUrl,
    username: String(input.username).slice(0, 200),
    password: String(input.password),
    verifyUrl: String(input.verifyUrl || '').slice(0, 500),
    successPattern: String(input.successPattern || '').slice(0, 200),
    createdAt: doc.profiles[name]?.createdAt || new Date().toISOString(),
    lastUsedAt: null,
    lastResult: null,
  };
  save(doc);
  return describe(doc.profiles[name]);
}

function remove(name) {
  const doc = load();
  const key = String(name || '').toLowerCase();
  if (!doc.profiles[key]) return false;
  delete doc.profiles[key];
  save(doc);
  return true;
}

function noteUse(name, result) {
  const doc = load();
  const key = String(name || '').toLowerCase();
  if (!doc.profiles[key]) return;
  doc.profiles[key].lastUsedAt = new Date().toISOString();
  /* Only the outcome, never the credential or the cookie value. */
  doc.profiles[key].lastResult = {
    ok: Boolean(result?.ok),
    signedIn: Boolean(result?.signedIn),
    code: result?.code || null,
    at: new Date().toISOString(),
  };
  save(doc);
}

/**
 * Is this session still authenticated?
 *
 * Asks the application, because a cookie jar cannot answer. A 401/403, a
 * redirect to a login page, or a body that looks like a login form all mean the
 * session is gone. With no verifyUrl the answer is `unknown` — never `valid`,
 * because guessing "still logged in" is how a scan silently goes anonymous.
 */
async function verify(profile, { http, verifyUrl = '' } = {}) {
  const url = String(verifyUrl || profile?.verifyUrl || '').trim();
  if (!url) return { state: 'unknown', reason: 'no verifyUrl configured' };
  if (typeof http !== 'function') return { state: 'unknown', reason: 'no http client' };

  let res;
  try { res = await http(url); } catch (err) {
    return { state: 'unknown', reason: String(err.message || err).slice(0, 120) };
  }
  if (!res || res.ok === false) return { state: 'unknown', reason: res?.error || 'request failed' };

  if ([401, 403, 407].includes(Number(res.status))) {
    return { state: 'expired', reason: `verify returned ${res.status}` };
  }
  const location = String(res.location || res.headers?.location || '');
  if (Number(res.status) >= 300 && Number(res.status) < 400 && LOGIN_HINT.test(location)) {
    return { state: 'expired', reason: `redirected to ${location.slice(0, 120)}` };
  }
  const body = String(res.body || '').slice(0, 4000);
  if (profile?.successPattern) {
    let re = null;
    try { re = new RegExp(profile.successPattern, 'i'); } catch (_) { re = null; }
    if (re) return re.test(body) ? { state: 'valid', reason: 'success pattern matched' } : { state: 'expired', reason: 'success pattern absent' };
  }
  /* A 200 that renders a login form is an expired session wearing a 200. */
  if (/<form[^>]+(?:action|id|class)=["'][^"']*(?:login|signin)/i.test(body) || /name=["']password["']/i.test(body)) {
    return { state: 'expired', reason: 'the verify page renders a login form' };
  }
  if (Number(res.status) >= 200 && Number(res.status) < 300) {
    return { state: 'valid', reason: `verify returned ${res.status} with no login form` };
  }
  return { state: 'unknown', reason: `verify returned ${res.status}` };
}

/**
 * Wrap an http client so an expired session is renewed once, transparently.
 *
 * Bounded: at most ONE re-auth per wrapper, so a login that cannot succeed
 * cannot turn every request into a login attempt. When re-auth fails the
 * original response is returned and `onExpire` is told, so the scan can record
 * that it went anonymous instead of reporting a clean result.
 */
function withReauth({ http, profile, login, verifyUrl = '', onExpire = null, onRenew = null }) {
  if (typeof http !== 'function') throw new Error('http client required');
  let renewals = 0;
  let givenUp = false;

  const looksExpired = (res) => {
    if (!res) return false;
    if ([401, 403, 407].includes(Number(res.status))) return true;
    const location = String(res.location || res.headers?.location || '');
    return Number(res.status) >= 300 && Number(res.status) < 400 && LOGIN_HINT.test(location);
  };

  return async function authedHttp(url, opts = {}) {
    const res = await http(url, opts);
    if (givenUp || renewals >= 1 || !looksExpired(res) || !profile || typeof login !== 'function') return res;

    renewals += 1;
    let renewed = null;
    try { renewed = await login(profile); } catch (_) { renewed = null; }
    if (!renewed || !renewed.ok) {
      givenUp = true;
      if (onExpire) onExpire({ url, status: res.status, renewed: false });
      return res;
    }
    if (onRenew) onRenew({ url, cookies: (renewed.cookies || []).length });
    /* The caller's client reads the refreshed jar; retry the original request. */
    return http(url, opts);
  };
}

module.exports = { list, get, put, remove, describe, noteUse, verify, withReauth, FILE, MAX_PROFILES };