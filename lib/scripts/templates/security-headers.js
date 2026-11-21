'use strict';
const util = require('../util');

module.exports = {
  id: 'security-headers',
  name: 'Missing security headers',
  category: 'Recon',
  severity: 'Low',

  proofVersion: 2,
  description: 'Checks the response for the headers that stop clickjacking, MIME sniffing and referrer leaks. A missing header is rarely a standalone bounty, but it is a useful signal and a cheap finding on programs that pay for hardening.',
  tags: ['headers', 'csp', 'hsts', 'hardening'],
  params: [
    { name: 'path', label: 'Path', default: '/', placeholder: '/', help: 'Page to inspect' },
  ],
  async run(ctx) {
    const res = await ctx.http(ctx.params.path);
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }
    /* A 403/404 has no security headers to be missing - measuring them there
       reported a "missing headers" finding on a Cloudflare 403 block page and
       on a 404. The check only has meaning on a real application response. */
    const reach = require('../../waf-detect').classify(res);
    if (!reach.reached) { ctx.log(`${reach.detail}; nothing to assess`); return; }
    /* The missing-header set, computed from one response. Called twice: once for
       the first observation, once for the control. */
    const gapsIn = (r) => {
      const csp = util.header(r, 'content-security-policy');
      const xfo = util.header(r, 'x-frame-options');
      const missing = [];
      if (!csp && !xfo) missing.push('clickjacking (no CSP frame-ancestors and no X-Frame-Options)');
      if (csp && !/frame-ancestors/i.test(csp)) missing.push('CSP without frame-ancestors');
      if (!util.header(r, 'x-content-type-options')) missing.push('X-Content-Type-Options');
      if (!util.header(r, 'referrer-policy')) missing.push('Referrer-Policy');
      if (!util.header(r, 'permissions-policy')) missing.push('Permissions-Policy');
      if (ctx.base.protocol === 'https:' && !util.header(r, 'strict-transport-security')) missing.push('Strict-Transport-Security');
      return missing;
    };
    const missing = gapsIn(res);
    ctx.log(`status ${res.status}, ${missing.length} missing header group(s)`);
    if (!missing.length) return;

    /* Control: the absence must reproduce. A CDN or edge variant can strip
       headers on one response, so only gaps present on BOTH requests are
       reported. This is a configuration observation, so the control is
       stability rather than a differential.

       The control is recorded ONLY once it has been earned. Recording it before
       the repeat request - which is what this template used to do - stamped a
       passing `header-absence-reproduces` on a claim that was never reproduced,
       so the stale re-verify queue had to carry the doubt instead. */
    const again = await ctx.http(ctx.params.path);
    if (!again.ok) {
      /* No second observation: we cannot claim reproducibility, so we do not
         claim a control. The finding is emitted as `likely` with no control ref,
         which the proof gate turns into a manual-confirmation candidate rather
         than a verified claim. */
      ctx.log(`the repeat request failed (${again.error}); reproducibility is unproven, reporting as likely without a control`);
      ctx.finding({
        severity: 'Low',
        title: `Missing security headers: ${missing.join(', ')}`,
        endpoint: res.url,
        confidence: 'likely',
        evidence: {
          status: res.status,
          present: {
            csp: util.header(res, 'content-security-policy') ? util.header(res, 'content-security-policy').slice(0, 300) : null,
            xfo: util.header(res, 'x-frame-options') || null,
            hsts: util.header(res, 'strict-transport-security') || null,
          },
          missing,
          control: { attempted: true, reproduced: false, meaning: `the repeat request failed (${String(again.error).slice(0, 80)}); the absence was never confirmed stable` },
        },
      });
      return;
    }

    const stillMissing = gapsIn(again);
    const stable = missing.filter((m) => stillMissing.includes(m));
    const flaky = missing.filter((m) => !stillMissing.includes(m));
    if (flaky.length) ctx.log(`not reproducible, dropped: ${flaky.join(', ')}`);
    if (!stable.length) {
      ctx.log('no header gap reproduced on the second request; nothing to report');
      return;
    }
    /* Earned: both requests lacked these exact headers, on a real application
       response, twice. */
    if (typeof ctx.control === 'function') ctx.control('control:header-absence-reproduces');

    ctx.finding({
      severity: 'Low',
      title: `Missing security headers: ${stable.join(', ')}`,
      endpoint: res.url,
      confidence: 'confirmed',
      evidence: {
        status: res.status,
        present: {
          csp: util.header(res, 'content-security-policy') ? util.header(res, 'content-security-policy').slice(0, 300) : null,
          xfo: util.header(res, 'x-frame-options') || null,
          hsts: util.header(res, 'strict-transport-security') || null,
        },
        missing: stable,
        control: { repeated: true, reproduced: stable.length, meaning: 'only gaps present on both requests are reported' },
      },
    });
  },
};
