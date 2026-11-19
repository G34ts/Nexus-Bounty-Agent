'use strict';
const util = require('../util');

module.exports = {
  id: 'rate-limit-login',
  name: 'No rate limit on the login endpoint',
  category: 'Logic',
  severity: 'Med',
  description: 'Sends a tiny burst of wrong-password attempts with a unique username and reports whether the server ever answers 429/423 or slows down. Deliberately capped at 6 attempts against one throwaway account: enough to prove the absence of a limiter, far below anything a program would call a brute force.',
  tags: ['rate-limit', 'authentication', 'bruteforce'],
  params: [
    { name: 'path', label: 'Login path', default: '/login', placeholder: '/login' },
    { name: 'userField', label: 'Username field', default: 'username' },
    { name: 'passField', label: 'Password field', default: 'password' },
    { name: 'attempts', label: 'Attempts', type: 'number', default: 6, help: '2-10. Keep it low: this is a limiter check, not a brute force.' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/login');
    const userField = String(ctx.params.userField || 'username');
    const passField = String(ctx.params.passField || 'password');
    const attempts = Math.max(2, Math.min(10, Number(ctx.params.attempts) || 6));

    /* First: is this even a login endpoint? Posting six wrong passwords at "/"
       reported "6 login attempts, no limiter" as a Med finding on a JSON-RPC
       root and on an account page - both answered 200/404 to anything, so there
       was no limiter to miss. The probe must see a *rejection* before its
       absence can mean anything: a login rejects bad credentials with 401/403
       or a body that says so. */
    const probe = await ctx.http(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ [userField]: `nx-check-${ctx.marker()}`, [passField]: 'wrong-check' }),
    });
    if (!probe.ok) { ctx.log(`probe failed: ${probe.error}`); return; }
    const probeBody = String(probe.body || '');
    const looksLikeLogin = [401, 403, 422].includes(probe.status)
      || /invalid|incorrect|failed|denied|unauthor|wrong password|bad credentials/i.test(probeBody);
    if (!looksLikeLogin) {
      ctx.log(`${path} answered ${probe.status} to a bad credential without a rejection — not a login endpoint, nothing to rate-limit`);
      return;
    }
    ctx.log(`login shape confirmed (${probe.status}) — running the burst`);
    if (typeof ctx.control === 'function') ctx.control('control:bad-credentials-rejected');
    /* One account, one marker: every attempt is against the same throwaway
       identity, so no real user is ever locked out by this check. */
    const username = `nx-probe-${ctx.marker()}`;
    const timings = [];
    let limited = null;

    for (let i = 1; i <= attempts; i += 1) {
      const res = await ctx.http(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ [userField]: username, [passField]: `wrong-${i}` }),
      });
      if (!res.ok) { ctx.log(`attempt ${i}: ${res.error}`); break; }
      timings.push(res.timeMs);
      ctx.log(`attempt ${i} → ${res.status} · ${res.timeMs}ms`);
      if (res.status === 429 || res.status === 423) {
        limited = { attempt: i, status: res.status, retryAfter: util.header(res, 'retry-after') };
        break;
      }
      if (res.status >= 500) { ctx.log('server error; stopping rather than pressing a broken endpoint'); break; }
    }

    if (limited) {
      ctx.log(`limiter engaged at attempt ${limited.attempt} (${limited.status}) — no finding`);
      return;
    }
    if (timings.length < attempts) { ctx.log(`only ${timings.length}/${attempts} attempt(s) completed`); return; }
    const first = timings[0];
    const last = timings[timings.length - 1];
    ctx.finding({
      severity: 'Med',
      title: `${attempts} login attempts, no limiter response`,
      endpoint: `${ctx.base.origin}${path}`,
      param: userField,
      confidence: 'likely',
      evidence: {
        attempts: timings.length,
        statuses: 'no 429/423 observed',
        firstMs: first,
        lastMs: last,
        note: 'proves the limiter did not answer within this burst; it does not prove a large-scale brute force would succeed',
      },
    });
  },
};