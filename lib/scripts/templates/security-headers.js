'use strict';
const util = require('../util');

module.exports = {
  id: 'security-headers',
  name: 'Missing security headers',
  category: 'Recon',
  severity: 'Low',
  description: 'Checks the response for the headers that stop clickjacking, MIME sniffing and referrer leaks. A missing header is rarely a standalone bounty, but it is a useful signal and a cheap finding on programs that pay for hardening.',
  tags: ['headers', 'csp', 'hsts', 'hardening'],
  params: [
    { name: 'path', label: 'Path', default: '/', placeholder: '/', help: 'Page to inspect' },
  ],
  async run(ctx) {
    const res = await ctx.http(ctx.params.path);
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }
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
    ctx.finding({
      severity: 'Low',
      title: `Missing security headers: ${missing.join(', ')}`,
      endpoint: res.url,
      confidence: 'confirmed',
      evidence: {
        status: res.status,
        present: {
          csp: csp ? csp.slice(0, 300) : null,
          xfo: xfo || null,
          hsts: util.header(res, 'strict-transport-security') || null,
        },
        missing,
      },
    });
  },
};
