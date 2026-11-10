'use strict';

const util = require('../util');

/**
 * NEXUS-BOUNTY :: missing CSRF protection on a state-changing request
 * ---------------------------------------------------------------------------
 * The class that closes as "invalid" more than any other, because most
 * submissions prove the wrong half. A missing token is not the finding; the
 * finding is that a *cross-site* request carrying the victim's cookie performs
 * the change.
 *
 * So this probe measures the three things a triager actually asks for, in
 * order, and stops at the first failure:
 *
 *   1. **Is the action state-changing?** Read the response, find a value that
 *      differs after the write. A POST that changes nothing cannot be CSRF.
 *   2. **Is a token required?** Send the same write with the token field
 *      removed/empty. If the server rejects it, the protection exists and the
 *      run reports a clean negative.
 *   3. **Is the request cross-site-forgeable?** Send the write with a foreign
 *      `Origin` and no `Referer`. If the server accepts it, the endpoint trusts
 *      the cookie alone. If it rejects with 403, the Origin check is the
 *      control — and the finding is downgraded to `likely` at most, because a
 *      browser cannot omit Origin on a form POST.
 *
 * The SameSite question is answered from the Set-Cookie attributes on the
 * baseline: `SameSite=Strict|Lax` plus a cookie-only auth means a cross-site
 * POST does not carry credentials at all, which is the modern default and a
 * clean negative. That is checked before any write is attempted.
 *
 * Never destructive: the write is a field the operator names, defaulting to a
 * harmless profile field, and the original value is restored afterwards.
 */

module.exports = {
  id: 'csrf-token-absent',
  name: 'CSRF on a state-changing request',
  category: 'Browser',
  severity: 'Med',
  description:
    'Proves CSRF properly: confirms the write changes state, confirms no token is required, then confirms a foreign-Origin request is accepted without one. Restores the original value. A SameSite cookie or an Origin rejection is reported as the clean negative it is.',
  tags: ['csrf', 'origin', 'samesite', 'state-change'],
  intrusive: true,
  params: [
    { name: 'path', label: 'State-changing endpoint', default: '/api/csrf/profile', placeholder: '/api/account/email' },
    { name: 'method', label: 'Write method', default: 'POST' },
    { name: 'field', label: 'Field to change', default: 'nickname', help: 'A harmless, reversible field' },
    { name: 'value', label: 'Test value', default: '', help: 'Empty = a unique marker' },
    { name: 'tokenField', label: 'CSRF token field', default: 'csrf', help: 'Blank = the endpoint uses a header; set tokenHeader instead' },
    { name: 'tokenHeader', label: 'CSRF token header', default: '', placeholder: 'X-CSRF-Token' },
    { name: 'tokenValue', label: 'A valid token value', default: '', help: 'Optional: a token you legitimately obtained. When absent, the probe still tests the Origin-only path.' },
    { name: 'auth', label: 'Authorization header', default: 'Bearer alice-lab', help: 'Session cookie is read from the baseline response' },
    { name: 'foreignOrigin', label: 'Foreign Origin', default: 'https://evil.example' },
  ],

  async run(ctx) {
    const path = String(ctx.params.path || '/api/csrf/profile');
    const method = String(ctx.params.method || 'POST').toUpperCase();
    const field = String(ctx.params.field || 'nickname');
    const auth = String(ctx.params.auth || '');
    const tokenField = String(ctx.params.tokenField || '').trim();
    const tokenHeader = String(ctx.params.tokenHeader || '').trim();
    const foreignOrigin = String(ctx.params.foreignOrigin || 'https://evil.example');
    const value = String(ctx.params.value || '').trim() || ctx.marker('csrf');
    const headers = auth ? { Authorization: auth } : {};

    /* Baseline read: current state + the cookie attributes that decide
       whether a cross-site POST even carries credentials. */
    const before = await ctx.http(path, { headers });
    if (!before.ok) { ctx.log(`baseline read failed: ${before.error}`); return; }
    if (before.status !== 200) { ctx.log(`baseline read → ${before.status}; the identity may not be valid`); return; }

    const setCookie = Array.isArray(before.setCookie) ? before.setCookie.join('; ') : String(before.setCookie || '');
    const sameSite = /samesite\s*=\s*(strict|lax)/i.exec(setCookie);
    const cookieAuth = /(?:^|;)\s*[A-Za-z0-9_-]+=[^;]+/.test(setCookie) || /cookie/i.test(auth);
    if (sameSite && cookieAuth) {
      ctx.log(`cookie is SameSite=${sameSite[1]} and this endpoint authenticates by cookie: a cross-site ${method} does not carry credentials, so CSRF is not reachable this way`);
      return;
    }
    ctx.log(`cookie attributes: ${setCookie ? setCookie.slice(0, 120) : '(none set)'}${sameSite ? ` SameSite=${sameSite[1]}` : ' SameSite=none/absent'}`);

    let original = null;
    try {
      const parsed = JSON.parse(before.body);
      const bag = parsed && typeof parsed === 'object' ? (parsed.profile || parsed.data || parsed) : null;
      if (bag && field in bag) original = bag[field];
    } catch (_) { /* not JSON; original stays null */ }
    ctx.log(`baseline ${field}=${JSON.stringify(original)}`);

    /* A legitimately-obtained token. Without one, the "with token" request
       carries no token either, which is fine for the vulnerable case but
       masks a *guarded* endpoint: it would 403 for the wrong reason and the
       probe would read that as "write did not persist" instead of "token is
       enforced". Named explicitly so the distinction is visible in the log. */
    const suppliedToken = String(ctx.params.tokenValue || '').trim();
    const tokenFor = (body) => {
      if (suppliedToken) return suppliedToken;
      const found = /"(?:csrf|csrfToken|_token|authenticity_token)"\s*:\s*"([^"]+)"/.exec(body) || [];
      return found[1] || '';
    };

    /* Step 1 — does the write change state at all? */
    const stepHeaders = { ...headers };
    if (tokenHeader && suppliedToken) stepHeaders[tokenHeader] = suppliedToken;
    const withToken = await ctx.http(path, {
      method,
      headers: stepHeaders,
      body: {
        [field]: value,
        ...(tokenField ? { [tokenField]: tokenFor(before.body) } : {}),
      },
    });
    if (!withToken.ok) { ctx.log(`write failed: ${withToken.error}`); return; }
    ctx.log(`${method} ${path} with the declared shape → ${withToken.status}`);

    if (withToken.status === 403 || withToken.status === 419) {
      ctx.log(`the declared write itself was refused (${withToken.status}); supply tokenValue / tokenHeader for a legitimate token before concluding anything`);
      return;
    }

    const readBack = await ctx.http(path, { headers });
    let changed = false;
    if (readBack.ok && readBack.status === 200) {
      try {
        const parsed = JSON.parse(readBack.body);
        const bag = parsed && typeof parsed === 'object' ? (parsed.profile || parsed.data || parsed) : null;
        changed = Boolean(bag) && String(bag[field]) === value;
      } catch (_) { /* fall through */ }
    }
    if (!changed) {
      /* The write did not persist. Either the field is not writable or the
         request needs a token we did not supply — both are "not this bug". */
      ctx.log(`control: ${field} did not change after the write; the endpoint is not state-changing through this shape`);
      return;
    }
    ctx.log(`${field} is now ${JSON.stringify(value)}: the write persists`);

    /* Step 2 — is the token actually required? Remove it and write again. */
    if (tokenField || tokenHeader) {
      /* The stripped write keeps the legitimate token *header* out but keeps
         the credential, so the only thing removed is the CSRF proof. */
      const stripped = await ctx.http(path, {
        method,
        headers,
        body: { [field]: ctx.marker('csrf2') },
      });
      if (!stripped.ok) { ctx.log(`token-stripped write errored: ${stripped.error}`); }
      else if (stripped.status === 403 || stripped.status === 419 || /invalid.{0,20}(csrf|token)|token.{0,20}(missing|invalid)/i.test(String(stripped.body || ''))) {
        ctx.log(`control: the write without ${tokenField || tokenHeader} was refused (${stripped.status}); CSRF protection is present`);
        await restore(ctx, path, method, { ...headers, ...(tokenHeader && suppliedToken ? { [tokenHeader]: suppliedToken } : {}) }, field, original, tokenField, tokenFor(before.body));
        return;
      } else {
        ctx.log(`write without ${tokenField || tokenHeader} → ${stripped.status}: the token is not enforced`);
      }
    } else {
      ctx.log('no token field or header named; checking whether a foreign Origin alone is refused');
    }

    /* Step 3 — the actual cross-site condition. A browser sends Origin and no
       attacker-controlled Referer; anything a script can set is in scope. */
    const cross = await ctx.http(path, {
      method,
      headers: {
        ...headers,
        Origin: foreignOrigin,
      },
      body: { [field]: ctx.marker('csrf3') },
    });
    await restore(ctx, path, method, { ...headers, ...(tokenHeader && suppliedToken ? { [tokenHeader]: suppliedToken } : {}) }, field, original, tokenField, tokenFor(before.body));
    if (!cross.ok) { ctx.log(`cross-origin write errored: ${cross.error}`); return; }
    const crossBody = String(cross.body || '');
    const originRejected = cross.status === 403
      || /origin (?:not allowed|mismatch|rejected)|csrf (?:token|check) failed/i.test(crossBody);

    if (originRejected) {
      ctx.log(`control: a foreign Origin was refused (${cross.status}); the Origin check is the CSRF control and it works`);
      return;
    }

    ctx.finding({
      severity: 'Med',
      title: `CSRF: ${method} ${path} accepts a foreign Origin without a token`,
      endpoint: cross.url,
      param: field,
      payload: `Origin: ${foreignOrigin}`,
      confidence: 'confirmed',
      evidence: {
        method,
        field,
        stateChanged: true,
        tokenRequired: Boolean(tokenField || tokenHeader),
        crossOriginStatus: cross.status,
        cookieSameSite: sameSite ? sameSite[1] : 'none/absent',
        originalValue: original,
        crossSample: crossBody.slice(0, 300),
      },
      note:
        'Reproduce in a browser, not curl: an auto-submitting form on an attacker page posts to this endpoint with the '
        + `victim's cookie and Origin ${foreignOrigin}. The victim's ${field} becomes the attacker's value without any interaction beyond visiting the page.`,
      remediation:
        'Require a per-session anti-CSRF token validated on the server, set SameSite=Lax or Strict on the session cookie, '
        + 'and reject state-changing requests whose Origin is not the site origin. Any one of the three breaks the attack.',
    });
  },
};

/** Put the original value back so a probe leaves no trace in the account.
 *  A guarded endpoint needs the token for the restore too — restoring without
 *  it 403s and leaves the probe value behind, which is exactly the kind of
 *  side effect an intrusive template must not have. */
async function restore(ctx, path, method, headers, field, original, tokenField, tokenValue) {
  if (original === null || original === undefined) return;
  const body = { [field]: original };
  if (tokenField && tokenValue) body[tokenField] = tokenValue;
  const res = await ctx.http(path, { method, headers, body });
  ctx.log(`restore ${field}=${JSON.stringify(original)} → ${res.status || res.error}`);
}