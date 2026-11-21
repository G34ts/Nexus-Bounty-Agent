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
    /* Framable from one response. Called twice: the observation and the control. */
    const framableIn = (r) => {
      const xfo = util.header(r, 'x-frame-options').toUpperCase();
      const csp = util.header(r, 'content-security-policy');
      return {
        xfo,
        csp,
        framed: xfo !== 'DENY' && xfo !== 'SAMEORIGIN' && !/frame-ancestors\s+('none'|'self')/i.test(csp),
      };
    };
    const first = framableIn(res);
    ctx.log(`status ${res.status}, xfo=${first.xfo || '-'}, framed=${first.framed}`);
    if (!first.framed) return;
    /* A 404 page has no X-Frame-Options because there is nothing to frame. On a
       real scan this check reported "Page can be framed" as confirmed against a
       404. Only an application response counts. */
    const reach = require('../../waf-detect').classify(res);
    if (!reach.reached) { ctx.log(`${reach.detail}; not an assessment of the page`); return; }

    /* Control for a header-absence class. There is no differential to run: the
       observation IS the evidence. What can still be wrong is that the response
       was a transient edge/CDN variant that stripped the header, so the absence
       must reproduce on a second request.

       The control is recorded ONLY once it has been earned. This used to call
       ctx.control() before the repeat request, so a claim whose reproducibility
       was never established still carried a passing control ref - a control that
       certified nothing. */
    const again = await ctx.http(ctx.params.path);
    if (!again.ok) {
      /* No second observation, so reproducibility is unproven and no control is
         claimed. `likely` without a control becomes a manual-confirmation
         candidate at the gate rather than a verified claim. */
      ctx.log(`the repeat request failed (${again.error}); reproducibility is unproven, reporting as likely without a control`);
      ctx.finding({
        severity: 'Low',
        title: 'Page can be framed (no X-Frame-Options / frame-ancestors)',
        endpoint: res.url,
        confidence: 'likely',
        evidence: {
          status: res.status,
          xFrameOptions: first.xfo || null,
          csp: first.csp || null,
          control: { attempted: true, reproduced: false, meaning: `the repeat request failed (${String(again.error).slice(0, 80)}); the absence was never confirmed stable` },
        },
      });
      return;
    }

    const second = framableIn(again);
    if (!second.framed) {
      ctx.log(`the second request carries framing protection (xfo=${second.xfo || '-'}); the header is inconsistently set, not absent - not reporting`);
      return;
    }
    /* Earned: both requests were framable, on a real application response. */
    if (typeof ctx.control === 'function') ctx.control('control:header-absence-reproduces');
    ctx.log('framing protection absent on both requests');

    ctx.finding({
      severity: 'Low',
      title: 'Page can be framed (no X-Frame-Options / frame-ancestors)',
      endpoint: res.url,
      confidence: 'confirmed',
      evidence: {
        status: res.status,
        xFrameOptions: first.xfo || null,
        csp: first.csp || null,
        control: { repeated: true, stillFramable: true, meaning: 'the absence reproduces; this is a direct configuration observation, not a differential' },
      },
    });
  },
};
