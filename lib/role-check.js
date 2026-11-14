'use strict';

/**
 * NEXUS-BOUNTY :: role-set validation
 * ---------------------------------------------------------------------------
 * A cross-account check (IDOR, BOLA) is only as good as the two identities it
 * compares. If both role files hold cookies for the *same* account - a copy
 * mistake, an expired session that fell back to a shared anonymous session, a
 * jar that never logged in - then every "the attacker read the victim's data"
 * result is fiction: the two requests are the same request, and the bodies
 * match because they are the same account.
 *
 * That failure produces a Critical that a triager closes in one click, and it
 * is invisible in the finding, because the finding just says "the body
 * contained the victim's values". So before any cross-account template runs,
 * this module asks the only question that matters:
 *
 *   do these two identities actually see different things?
 *
 * It answers with one probe endpoint that returns account-identifying data
 * (a profile/me/whoami path) and compares the two responses. Three outcomes:
 *
 *   distinct   the bodies differ - the roles are usable
 *   identical  the bodies match - warn loudly, the comparison is meaningless
 *   unknown    no endpoint answered, so the check could not decide
 *
 * `unknown` is deliberately not a failure. A program may have no profile
 * endpoint, and blocking a scan on that would be wrong; the operator gets a
 * warning and the templates run with the caveat recorded.
 */

/**
 * Word tokens of a response body.
 *
 * Local rather than shared: the comparison here is between two whole pages of
 * the same application, so the token set has to be alphanumeric runs of real
 * length - short runs (`div`, `id`, `class`) appear identically in every page
 * and would make two different accounts look the same.
 */
function tokensOf(body) {
  const out = new Set();
  for (const m of String(body || '').matchAll(/[A-Za-z0-9@._-]{4,}/g)) {
    out.add(m[0].toLowerCase());
    if (out.size >= 4000) break;
  }
  return out;
}

/** What fraction of `inner` also appears in `outer`. */
function containment(inner, outer) {
  if (!inner || !inner.size) return 0;
  let hit = 0;
  for (const t of inner) if (outer.has(t)) hit += 1;
  return hit / inner.size;
}

/** Paths that commonly return account-identifying data. Tried in order. */
const PROBE_PATHS = [
  '/api/me',
  '/api/v1/me',
  '/api/user',
  '/api/v1/user',
  '/api/account',
  '/api/v1/account',
  '/api/users/me',
  '/me',
  '/profile',
  '/api/profile',
  '/user/profile',
  '/api/session',
  '/api/whoami',
];

/** Response shapes that identify an account even when the body is JSON. */
const ID_FIELDS = ['id', 'userId', 'user_id', 'uuid', 'email', 'username', 'handle', 'account_id', 'accountId', 'sub'];

/**
 * Pull the values that tell two accounts apart out of a response body.
 *
 * A token-diff would call two different accounts identical if their profile
 * pages share a layout - and every profile page shares a layout. So this looks
 * specifically for the identity fields, then falls back to nothing (which
 * yields `unknown`, not a false `distinct`).
 */
function identityValues(body) {
  const text = String(body || '');
  if (!text) return [];
  const out = new Set();
  let doc = null;
  try { doc = JSON.parse(text); } catch (_) { doc = null; }
  if (doc && typeof doc === 'object') {
    const walk = (node, depth = 0) => {
      if (!node || typeof node !== 'object' || depth > 4) return;
      for (const [key, value] of Object.entries(node)) {
        if (ID_FIELDS.includes(key) && (typeof value === 'string' || typeof value === 'number')) {
          const v = String(value).trim();
          if (v.length >= 2) out.add(`${key}=${v}`);
        } else if (typeof value === 'object') {
          walk(value, depth + 1);
        }
      }
    };
    walk(doc);
  }
  if (!out.size) {
    /* No structured field: fall back to an email-shaped or uuid-shaped token,
       which is still an identifier rather than page furniture. */
    const email = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/.exec(text);
    if (email) out.add(`email=${email[0]}`);
    const uuid = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i.exec(text);
    if (uuid) out.add(`uuid=${uuid[0]}`);
  }
  return [...out];
}

/**
 * Compare two identities by fetching the same probe path as each.
 *
 * @param {object} input
 * @param {string} input.baseUrl          target origin
 * @param {Function} input.http           async (url, { as }) => { ok, status, body }
 * @param {string[]} input.roleNames      at least two role names
 * @param {Function} [input.log]
 * @returns {Promise<object>} { verdict, perRole, path, reason }
 */
async function validate({ baseUrl, http, roleNames = [], log = () => {} } = {}) {
  const names = (roleNames || []).filter((n) => n && !/^(anon|anonymous|none|guest)$/i.test(n));
  if (names.length < 2) {
    return { verdict: 'unknown', reason: 'fewer than two named roles', perRole: {}, path: null };
  }
  const [a, b] = names;

  for (const path of PROBE_PATHS) {
    let url;
    try { url = new URL(path, baseUrl).toString(); } catch (_) { continue; }
    const resA = await http(url, { as: a }).catch(() => null);
    if (!resA || !resA.ok || resA.status !== 200) continue;
    const resB = await http(url, { as: b }).catch(() => null);
    if (!resB || !resB.ok || resB.status !== 200) continue;

    const idsA = identityValues(resA.body);
    const idsB = identityValues(resB.body);
    const perRole = { [a]: idsA, [b]: idsB };

    /* If both carry identifiers and every identifier differs, the identities
       are genuinely distinct accounts. */
    if (idsA.length && idsB.length) {
      const overlap = idsA.filter((v) => idsB.includes(v));
      if (overlap.length === 0) {
        log(`roles ${a} and ${b} are distinct accounts (${path})`);
        return { verdict: 'distinct', path, perRole, reason: `identifiers differ at ${path}` };
      }
      log(`roles ${a} and ${b} returned the SAME identifiers at ${path} (${overlap.join(', ')}) - a cross-account comparison between them proves nothing`);
      return {
        verdict: 'identical',
        path,
        perRole,
        overlap,
        reason: `both roles returned ${overlap.join(', ')} at ${path}`,
      };
    }

    /* No identity field, but the bodies are non-trivially different. That is
       weaker evidence, so say so rather than claiming distinctness. */
    const tokensA = tokensOf(resA.body);
    const tokensB = tokensOf(resB.body);
    const same = containment(tokensA, tokensB) > 0.95 && containment(tokensB, tokensA) > 0.95;
    if (!same && String(resA.body) !== String(resB.body)) {
      log(`roles ${a} and ${b} differ at ${path}, but no identity field was found - treating as probably-distinct`);
      return {
        verdict: 'probable',
        path,
        perRole,
        reason: `bodies differ at ${path} without an identity field to confirm it`,
      };
    }
    return {
      verdict: 'identical',
      path,
      perRole,
      overlap: [],
      reason: `bodies at ${path} are indistinguishable between ${a} and ${b}`,
    };
  }

  return {
    verdict: 'unknown',
    path: null,
    perRole: {},
    reason: 'no profile-style endpoint answered 200 for both roles, so distinctness could not be checked',
  };
}

/**
 * Should a cross-account template be allowed to run and reported as confirmed?
 *
 * `identical` is the one verdict that must not produce a confirmed finding:
 * the comparison is between one account and itself. `probable` and `unknown`
 * run with the caveat attached.
 */
function gate(verdict) {
  if (verdict === 'identical') {
    return { allow: false, downgrade: true, reason: 'the two roles resolved to the same account; a cross-account claim would be false' };
  }
  if (verdict === 'distinct') return { allow: true, downgrade: false, reason: '' };
  return { allow: true, downgrade: true, reason: 'role distinctness was not confirmed; any cross-account finding is a lead, not a proof' };
}

module.exports = {
  PROBE_PATHS,
  ID_FIELDS,
  identityValues,
  validate,
  gate,
};