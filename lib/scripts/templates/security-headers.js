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
    const csp = util.header(res, 'content-security-policy');
    const xfo = util.header(res, 'x-frame-options');
    const missing = [];
    if (!csp && !xfo) missing.push('clickjacking (no CSP frame-ancestors and no X-Frame-Options)');
    if (csp && !/frame-ancestors/i.test(csp)) missing.push('CSP without frame-ancestors');
    if (!util.header(res, 'x-content-type-options')) missing.push('X-Content-Type-Options');
    if (!util.header(res, 'referrer-policy')) missing.push('Referrer-Policy');
    if (!util.header(res, 'permissions-policy')) missing.push('Permissions-Policy');
    if (ctx.base.protocol === 'https:' && !util.header(res, 'strict-transport-security')) missing.push('Strict-Transport-Security');
    ctx.log(`status ${res.status}, ${missing.length} missing header group(s)`);
        if (!missing.length) return;

        /* Control: the absence must reproduce. A CDN or edge variant can strip
           headers on one response; a header that appears on the retry is
           inconsistently set, not missing, and only the reproducible gaps are
           reported. This is a direct configuration observation, so the control is
           stability rather than a differential. */
        const again = await ctx.http(ctx.params.path);
        if (typeof ctx.control === 'function') ctx.control('control:header-absence-reproduces');
        let stable = missing;
        if (again.ok) {
          const csp2 = util.header(again, 'content-security-policy');
          const xfo2 = util.header(again, 'x-frame-options');
          const stillMissing = [];
          if (!csp2 && !xfo2) stillMissing.push('clickjacking (no CSP frame-ancestors and no X-Frame-Options)');
          if (csp2 && !/frame-ancestors/i.test(csp2)) stillMissing.push('CSP without frame-ancestors');
          if (!util.header(again, 'x-content-type-options')) stillMissing.push('X-Content-Type-Options');
          if (!util.header(again, 'referrer-policy')) stillMissing.push('Referrer-Policy');
          if (!util.header(again, 'permissions-policy')) stillMissing.push('Permissions-Policy');
          if (ctx.base.protocol === 'https:' && !util.header(again, 'strict-transport-security')) stillMissing.push('Strict-Transport-Security');
          stable = missing.filter((m) => stillMissing.includes(m));
          const flaky = missing.filter((m) => !stillMissing.includes(m));
          if (flaky.length) ctx.log(`not reproducible, dropped: ${flaky.join(', ')}`);
        }
        if (!stable.length) {
          ctx.log('no header gap reproduced on the second request; nothing to report');
          return;
        }

        ctx.finding({
          severity: 'Low',
          title: `Missing security headers: ${stable.join(', ')}`,
          endpoint: res.url,
          confidence: 'confirmed',
          evidence: {
            status: res.status,
            present: {
              csp: csp ? csp.slice(0, 300) : null,
              xfo: xfo || null,
              hsts: util.header(res, 'strict-transport-security') || null,
            },
            missing: stable,
            control: { repeated: true, reproduced: stable.length, meaning: 'only gaps present on both requests are reported' },
          },
        });
      },
    };
