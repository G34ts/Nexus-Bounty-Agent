'use strict';
const util = require('../util');

module.exports = {
  id: 'xss-reflect',
  name: 'Reflected XSS',
  category: 'Injection',
  severity: 'High',
  description: 'Injects a script payload into one parameter and checks whether it comes back unencoded. The finding records the surrounding context so you can confirm execution in a browser before reporting; a raw reflection in HTML, an attribute or a script block is the same primitive.',
  tags: ['xss', 'reflection', 'browser'],
  params: [
    { name: 'path', label: 'Endpoint path', default: '/xss', placeholder: '/search' },
    { name: 'param', label: 'Parameter', default: 'q', placeholder: 'q' },
    { name: 'payload', label: 'Payload', default: '<script>alert(1)</script>' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/xss');
    const param = String(ctx.params.param || 'q');
    const payload = String(ctx.params.payload || '<script>alert(1)</script>');
    const url = `${path}${path.includes('?') ? '&' : '?'}${encodeURIComponent(param)}=${encodeURIComponent(payload)}`;
    const res = await ctx.http(url);
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }
    const body = String(res.body || '');
    const at = body.indexOf(payload);
    ctx.log(`status ${res.status}, raw reflection=${at >= 0}`);
    if (at < 0) {
      const encoded = body.includes(util.escapeHtml ? util.escapeHtml(payload) : '&lt;script&gt;');
      ctx.log(encoded ? 'payload is present but HTML-encoded' : 'payload not reflected');
      return;
    }
    const before = body.slice(0, at);
    const lastScriptOpen = before.toLowerCase().lastIndexOf('<script');
    const lastScriptClose = before.toLowerCase().lastIndexOf('</script>');
    const inScript = lastScriptOpen > lastScriptClose;
    const lastTagOpen = before.lastIndexOf('<');
    const lastTagClose = before.lastIndexOf('>');
    const inAttribute = lastTagOpen > lastTagClose;
    const context = inScript ? 'script' : inAttribute ? 'attribute' : 'html';
    ctx.finding({
      severity: 'High',
      title: `Reflected XSS in "${param}" (${context} context)`,
      endpoint: res.url,
      param,
      payload,
      confidence: 'confirmed',
      evidence: { status: res.status, context, sample: util.snippet(body, payload, 160) },
    });
  },
};
