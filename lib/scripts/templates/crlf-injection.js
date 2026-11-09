'use strict';

module.exports = {
  id: 'crlf-injection',
  name: 'CRLF / response header injection',
  category: 'Injection',
  severity: 'Med',
  description: 'Injects an encoded CRLF sequence into a parameter that feeds a response header. A header that appears in the response proves the newline reached the wire; from there the impact is cookie splitting, cache poisoning or XSS in the response body.',
  tags: ['crlf', 'header-injection', 'response-splitting'],
  params: [
    { name: 'path', label: 'Endpoint path', default: '/crlf', placeholder: '/redirect' },
    { name: 'param', label: 'Parameter', default: 'next', placeholder: 'next' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/crlf');
    const param = String(ctx.params.param || 'next');
    const marker = ctx.marker('crlf');
    const payload = `%0d%0aX-Nexus-Probe: ${marker}`;
    const url = `${path}${path.includes('?') ? '&' : '?'}${encodeURIComponent(param)}=${payload}`;
    const res = await ctx.http(url);
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }
    const injected = String(res.headers['x-nexus-probe'] || '');
    ctx.log(`status ${res.status}, injected header=${injected || '-'}`);
    if (!injected.includes(marker) && !String(res.body || '').includes(`X-Nexus-Probe: ${marker}`)) return;
    ctx.finding({
      severity: 'Med',
      title: `CRLF injection via "${param}"`,
      endpoint: res.url,
      param,
      payload,
      confidence: 'confirmed',
      evidence: {
        status: res.status,
        injectedHeader: injected || null,
        location: res.location || null,
        sample: res.body.slice(0, 400),
      },
    });
  },
};
