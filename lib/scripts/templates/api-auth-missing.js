'use strict';

/**
 * Does the endpoint answer the same way with and without credentials?
 *
 * The commonest API bug is not a broken token, it is an endpoint that was never
 * given an auth check because the UI always sends one. A scanner that only
 * replays stored cookies cannot see it: every request carries the cookie, so
 * every request looks authorised.
 *
 * `as: 'anon'` drops the credential headers for one request. Same status, same
 * body, no login redirect - that is the finding. A 401/403/302 to login is the
 * control working, and is logged, not reported.
 */

const LOGIN_HINT = /sign in|log in|login|unauthori[sz]ed|forbidden|access denied|authentication required/i;

module.exports = {
  id: 'api-auth-missing',
  name: 'API endpoint answers without authentication',
  category: 'Access control',
  severity: 'High',
  description: 'Requests the endpoint with the scan identity and again with credentials stripped, and compares status, body length and content. A protected endpoint must not return the same payload to an anonymous caller; a login redirect or 401 counts as the control working.',
  tags: ['auth', 'api', 'access-control', 'bola'],
  params: [
    { name: 'path', label: 'Endpoint path', default: '/api/me', placeholder: '/rest/user/whoami' },
    { name: 'tolerance', label: 'Body length tolerance (%)', type: 'number', default: 15, help: 'How close the two bodies must be to count as the same page' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/api/me');
    const tolerance = Math.max(0, Math.min(80, Number(ctx.params.tolerance) || 15)) / 100;

    const authed = await ctx.http(path);
    if (!authed.ok) {
      ctx.log(`authenticated request failed: ${authed.error}`);
      return;
    }
    const anon = await ctx.http(path, { as: 'anon' });
    if (!anon.ok) {
      ctx.log(`anonymous request failed: ${anon.error}`);
      return;
    }

    const aBody = String(authed.body || '');
    const nBody = String(anon.body || '');
    ctx.log(`authed ${authed.status} · ${aBody.length} B  |  anon ${anon.status} · ${nBody.length} B`);

    if (authed.status >= 400) {
      ctx.log('the authenticated request is not a 2xx; this path is not a usable control');
      return;
    }
    if (anon.status === 401 || anon.status === 403 || anon.status === 407) {
      ctx.log(`anonymous request refused with ${anon.status}; the endpoint enforces authentication`);
      return;
    }
    if (anon.status >= 300 && anon.status < 400 && /login|signin|auth/i.test(String(anon.location || ''))) {
      ctx.log(`anonymous request redirected to ${anon.location}; the endpoint enforces authentication`);
      return;
    }
    if (anon.status >= 400) {
      ctx.log(`anonymous request answered ${anon.status}; not a 2xx, so no exposure`);
      return;
    }
    if (anon.blocked) {
      ctx.log('the anonymous request was blocked by the edge; the comparison is not about authorisation');
      return;
    }

    const sameStatus = anon.status === authed.status;
    const sameLength = Math.abs(nBody.length - aBody.length) <= Math.max(120, Math.floor(aBody.length * tolerance));
    const looksLikeLogin = LOGIN_HINT.test(nBody.slice(0, 800)) && !LOGIN_HINT.test(aBody.slice(0, 800));
    if (looksLikeLogin) {
      ctx.log('the anonymous body is a login page; the endpoint is protected');
      return;
    }
    if (!sameStatus || !sameLength) {
      ctx.log('anonymous response differs in status or size; no exposure claimed');
      return;
    }

    ctx.finding({
      severity: 'High',
      title: `Endpoint returns the same content without authentication: ${path}`,
      endpoint: authed.url,
      confidence: 'confirmed',
      evidence: {
        authedStatus: authed.status,
        anonStatus: anon.status,
        authedLength: aBody.length,
        anonLength: nBody.length,
        anonLocation: anon.location || '',
        sample: nBody.slice(0, 400),
      },
      note: 'Both requests answered the same 2xx body. Confirm the anonymous body carries account data, not a generic shell page.',
    });
  },
};
