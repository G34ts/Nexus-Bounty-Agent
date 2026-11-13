'use strict';
const util = require('../util');

module.exports = {
  id: 'clickjacking',
  name: 'Clickjacking protection missing',
  category: 'Recon',
  severity: 'Low',
  description: 'Checks whether the page can be framed: no X-Frame-Options and no CSP frame-ancestors. Low severity unless the framed page performs a sensitive action.',
  tags: ['clickjacking', 'headers'],
  params: [
    { name: 'path', label: 'Path', default: '/', placeholder: '/' },
  ],
  async run(ctx) {
    const res = await ctx.http(ctx.params.path);
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }
    const xfo = util.header(res, 'x-frame-options').toUpperCase();
    const csp = util.header(res, 'content-security-policy');
    const framed = xfo !== 'DENY' && xfo !== 'SAMEORIGIN' && !/frame-ancestors\s+('none'|'self')/i.test(csp);
    ctx.log(`status ${res.status}, xfo=${xfo || '-'}, framed=${framed}`);
    if (!framed) return;
    /* A 404 page has no X-Frame-Options because there is nothing to frame. On a
       real scan this check reported "Page can be framed" as confirmed against a
       404. Only an application response counts. */
    const reach = require('../../waf-detect').classify(res);
    if (!reach.reached) { ctx.log(`${reach.detail}; not an assessment of the page`); return; }
    ctx.finding({
      severity: 'Low',
      title: 'Page can be framed (no X-Frame-Options / frame-ancestors)',
      endpoint: res.url,
      confidence: 'confirmed',
      evidence: { status: res.status, xFrameOptions: xfo || null, csp: csp || null },
    });
  },
};
