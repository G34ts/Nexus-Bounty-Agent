'use strict';
const util = require('../util');

module.exports = {
  id: 'csp-weakness-audit',
  name: 'Content-Security-Policy weakness audit',
  category: 'Browser',
  severity: 'Med',
  description: 'Parses the CSP and reports the directives that make it decorative: unsafe-inline, unsafe-eval, a wildcard script-src, a data: or blob: script source, and a missing object-src. A weak CSP turns a reflected XSS into an exploitable one, so this raises the severity of any injection finding on the same host.',
  tags: ['csp', 'headers', 'xss', 'hardening'],
  params: [
    { name: 'path', label: 'Path', default: '/', placeholder: '/' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/');
    const res = await ctx.http(path);
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }
    /* A denied page carries the EDGE's policy, not the application's. Measured on
       m.dana.id: the 403 block body came with a CSP naming tokopedia/alipay
       hosts, and the audit graded that header as the app's hardening. A header
       read off a block page is not an observation about the target. */
    if (res.blocked) {
      ctx.log(`the response was an edge block (${res.blockReason || 'no reason recorded'}); its CSP is the edge's, not the application's`);
      return;
    }
    const csp = util.header(res, 'content-security-policy');
    if (!csp) {
      ctx.log('no Content-Security-Policy header at all');
      return;
    }
    const directives = new Map();
    for (const part of csp.split(';')) {
      const tokens = part.trim().split(/\s+/).filter(Boolean);
      if (!tokens.length) continue;
      directives.set(tokens[0].toLowerCase(), tokens.slice(1));
    }
    const script = directives.get('script-src') || directives.get('default-src') || [];
    const weaknesses = [];
    if (script.includes("'unsafe-inline'")) weaknesses.push('script-src allows unsafe-inline (inline XSS executes)');
    if (script.includes("'unsafe-eval'")) weaknesses.push('script-src allows unsafe-eval');
    if (script.includes('*')) weaknesses.push('script-src allows any host (*)');
    if (script.some((src) => /^(data|blob):/i.test(src))) weaknesses.push('script-src allows data:/blob: scripts');
    if (script.some((src) => /^https?:$/i.test(src))) weaknesses.push('script-src allows a bare scheme');
    if (!directives.has('object-src') && !directives.has('default-src')) weaknesses.push('no object-src and no default-src');
    if (!directives.has('base-uri')) weaknesses.push('no base-uri (base tag injection)');
    if (!directives.has('frame-ancestors')) weaknesses.push('no frame-ancestors (clickjacking)');
    ctx.log(`${weaknesses.length} weakness(es) in ${directives.size} directive(s)`);
    if (!weaknesses.length) return;
    ctx.finding({
      severity: 'Med',
      title: `CSP has ${weaknesses.length} weakness(es)`,
      endpoint: res.url,
      confidence: 'confirmed',
      evidence: {
        status: res.status,
        policy: csp.slice(0, 600),
        weaknesses,
        note: 'a CSP with unsafe-inline does not stop an injected inline script',
      },
    });
  },
};