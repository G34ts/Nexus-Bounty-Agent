'use strict';

/**
 * NEXUS-BOUNTY :: OAuth state missing / not bound (login CSRF)
 * ---------------------------------------------------------------------------
 * `state` is the only thing that binds an authorization response to the
 * browser that started the flow. Three failure modes, all common, all
 * payable when the flow ends in a session:
 *
 *   1. state is optional — the authorize endpoint issues a code with no state
 *      at all, so an attacker can pre-issue a code for their own account and
 *      trick a victim into redeeming it (login CSRF: the victim ends up
 *      logged into the attacker's account, and their next action lands in it);
 *   2. state is reflected but never checked — the response echoes whatever
 *      the client sent, so any value "works";
 *   3. state is checked at the wrong layer — the SPA compares it, the server
 *      does not.
 *
 * The probe cannot see the victim's browser, so it proves the *server-side*
 * half: a flow completes with no state, and a flow completes with a state
 * value that was never issued to this session. That is the defect; the CSRF
 * page that exploits it is two lines of HTML and belongs in the report, not
 * in the scanner.
 *
 * Control: a correct implementation returns an error for a missing or
 * unissued state (invalid_request / invalid_state), and that is reported as a
 * clean negative rather than a finding.
 */

module.exports = {
  id: 'oauth-state-missing',
  name: 'OAuth state missing or unbound',
  category: 'Access control',
  severity: 'High',
  description:
    'Runs an authorize request with no state, and a second with a state value this session never received. A code issued in either case means the server does not bind the response to the initiating browser, which is login CSRF and an authorization-code injection primitive.',
  tags: ['oauth', 'csrf', 'login-csrf', 'session'],
  params: [
    { name: 'authorizePath', label: 'Authorize endpoint', default: '/oauth/authorize2', placeholder: '/oauth/authorize' },
    { name: 'clientId', label: 'Client ID', default: 'lab-client' },
    { name: 'redirectUri', label: 'Registered redirect_uri', default: 'https://app.lab/callback', help: 'A redirect the server already accepts' },
    { name: 'responseType', label: 'response_type', default: 'code' },
  ],

  async run(ctx) {
    const authorizePath = String(ctx.params.authorizePath || '/oauth/authorize2');
    const clientId = String(ctx.params.clientId || 'lab-client');
    const redirectUri = String(ctx.params.redirectUri || 'https://app.lab/callback');
    const responseType = String(ctx.params.responseType || 'code');

    const build = (state) => ctx.url(authorizePath, {
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: responseType,
      scope: 'openid profile',
      ...(state === null ? {} : { state }),
    });

    /* Witness: a state value this session has never been issued. A server that
       "checks" state by echoing it back passes this and fails the real test. */
    const unissued = ctx.marker('unissued');

    const cases = [
      { label: 'no state parameter', state: null },
      { label: 'unissued state value', state: unissued },
    ];

    for (const entry of cases) {
      const res = await ctx.http(build(entry.state));
      if (!res.ok) { ctx.log(`${entry.label} → ${res.error}`); continue; }
      const location = String(res.location || '');
      ctx.log(`${entry.label} → ${res.status}${location ? ` Location=${location.slice(0, 140)}` : ''}`);
      if (res.status < 300 || res.status >= 400 || !location) {
        /* A 400/401 here is the correct behaviour: state is required and was
           rejected. Record it and keep going to the next case. */
        continue;
      }

      let destination;
      try { destination = new URL(location, res.url); } catch (_) { continue; }
      const code = destination.searchParams.get('code') || destination.searchParams.get('token');
      if (!code) {
        ctx.log(`${entry.label}: redirect happened but carried no grant material; the flow is not issuing codes here`);
        continue;
      }

      ctx.finding({
        severity: 'High',
        title: entry.state === null
          ? 'OAuth authorize issues a code with no state parameter (login CSRF)'
          : 'OAuth authorize accepts an unissued state value (no CSRF binding)',
        endpoint: res.url,
        param: 'state',
        payload: entry.state === null ? '(omitted)' : entry.state,
        confidence: 'confirmed',
        evidence: {
          case: entry.label,
          status: res.status,
          location: location.slice(0, 400),
          grantMaterial: code.slice(0, 24) + (code.length > 24 ? '…' : ''),
          stateEchoed: destination.searchParams.get('state'),
        },
        note:
          'A code was issued without a server-verified state. Exploit page: an iframe/img to the authorize URL with the '
          + 'attacker\'s own code, or a redirect that lands the victim on the attacker\'s callback — the victim\'s browser '
          + 'then completes the login as the attacker. Prove the session that results before reporting.',
        remediation:
          'Generate a cryptographically random state per authorize request, store it in the session, reject any response '
          + 'whose state does not match, and make it single-use with a short TTL.',
      });
      return;
    }

    ctx.log('state was required and an unissued value was refused; no binding defect found');
  },
};