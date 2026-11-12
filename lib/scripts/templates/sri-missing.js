'use strict';
const util = require('../util');

module.exports = {
  id: 'sri-missing',
  name: 'Third-party script without integrity (SRI)',
  category: 'Browser',
  severity: 'Low',
  description: 'Lists the cross-origin scripts a page loads without an integrity attribute. A CDN compromise or a hijacked domain then runs code with full origin privileges. Low on its own, but it is the standing precondition for the supply-chain class a program does pay for.',
  tags: ['sri', 'supply-chain', 'browser', 'hardening'],
  params: [
    { name: 'path', label: 'Path', default: '/', placeholder: '/' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/');
    const res = await ctx.http(path);
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }
    const html = String(res.body || '');
    if (!util.isHtml(res)) { ctx.log('response is not HTML; nothing to scan'); return; }

    const scripts = util.extractScripts(html, res.url);
    const external = scripts.filter((script) => {
      try { return new URL(script).origin !== ctx.base.origin; } catch (_) { return false; }
    });
    if (!external.length) { ctx.log('no cross-origin scripts'); return; }

    /* SRI needs the attribute on the tag; re-read the raw tags so the
       integrity check is against the markup, not a normalised URL list. */
    const tags = [...html.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi)];
    const unprotected = [];
    for (const tag of tags) {
      const raw = tag[0];
      const src = tag[1];
      let origin;
      try { origin = new URL(src, res.url).origin; } catch (_) { continue; }
      if (origin === ctx.base.origin) continue;
      if (/integrity\s*=\s*["'][^"']+["']/i.test(raw)) continue;
      unprotected.push({ src: src.slice(0, 200), origin });
    }
    ctx.log(`${unprotected.length}/${external.length} external script(s) without integrity`);
    if (!unprotected.length) return;
    ctx.finding({
      severity: 'Low',
      title: `${unprotected.length} third-party script(s) without SRI`,
      endpoint: res.url,
      confidence: 'confirmed',
      evidence: {
        status: res.status,
        scripts: unprotected.slice(0, 10),
        note: 'these execute with full origin privileges if the third party is compromised',
      },
    });
  },
};