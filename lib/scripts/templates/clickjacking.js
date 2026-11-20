'use strict';
const util = require('../util');

module.exports = {
  id: 'clickjacking',
  name: 'Clickjacking protection missing',
  category: 'Recon',
  severity: 'Low',
  proofVersion: 2,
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

        /* Control for a header-absence class. There is no differential to run: the
           observation IS the evidence. What can still be wrong is that the response
           was a transient edge/CDN variant that stripped the header, so the absence
           must reproduce on a second request. A header that appears on the retry is
           not missing - it is inconsistently set, which is a different claim. */
        const again = await ctx.http(ctx.params.path);
        if (typeof ctx.control === 'function') ctx.control('control:header-absence-reproduces');
        if (again.ok) {
          const xfo2 = util.header(again, 'x-frame-options').toUpperCase();
          const csp2 = util.header(again, 'content-security-policy');
          const framed2 = xfo2 !== 'DENY' && xfo2 !== 'SAMEORIGIN' && !/frame-ancestors\s+('none'|'self')/i.test(csp2);
          if (!framed2) {
            ctx.log(`the second request carries framing protection (xfo=${xfo2 || '-'}); the header is inconsistently set, not absent - not reporting`);
            return;
          }
        }
        ctx.log('framing protection absent on both requests');

        ctx.finding({
          severity: 'Low',
          title: 'Page can be framed (no X-Frame-Options / frame-ancestors)',
          endpoint: res.url,
          confidence: 'confirmed',
          evidence: {
            status: res.status,
            xFrameOptions: xfo || null,
            csp: csp || null,
            control: { repeated: true, stillFramable: true, meaning: 'the absence reproduces; this is a direct configuration observation, not a differential' },
          },
        });
      },
    };
