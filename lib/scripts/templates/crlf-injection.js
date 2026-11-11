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

    /* The proof is a header on the wire. */
    if (!injected.includes(marker)) {
      /* The old check also matched the *body*, so any endpoint that reflects a
         query string unprompted (a search page, a 404 page, an error message)
         was reported as CRLF injection - the same false positive a
         reflected-XSS scan produces, filed at Med against a page that never
         touched a header. The body can corroborate an injected header; it can
         never replace one. */
      if (String(res.body || '').includes(`X-Nexus-Probe: ${marker}`)) {
        ctx.log('the payload appears in the body but no injected header reached the wire: that is reflection, not response splitting');
      }
      return;
    }

    /* Control: the same value without the CRLF. If the app also emits the
       header then, it copies the parameter into a header - header injection,
       but not splitting, and the severity note should say so. */
    const controlUrl = `${path}${path.includes('?') ? '&' : '?'}${encodeURIComponent(param)}=${encodeURIComponent(`X-Nexus-Probe: ${marker}`)}`;
    const control = await ctx.http(controlUrl);
    const controlEchoes = control.ok
      && String(control.headers['x-nexus-probe'] || '').includes(marker);
    ctx.log(`control (no CRLF) → header=${controlEchoes ? 'present' : 'absent'}`);

    ctx.finding({
      severity: 'Med',
      title: `CRLF injection via "${param}"`,
      endpoint: res.url,
      param,
      payload,
      confidence: 'confirmed',
      evidence: {
        status: res.status,
        injectedHeader: injected,
        location: res.location || null,
        controlEchoesWithoutCrlf: controlEchoes,
        sample: res.body.slice(0, 400),
      },
      note: controlEchoes
        ? 'The parameter reaches a response header even without the CRLF, so the primitive is header injection; confirm the split with a proxy before claiming response splitting.'
        : 'The second header line only appears when the CRLF is present, which is response splitting.',
      remediation: 'Reject CR/LF in any value that becomes a header, and set headers through the framework API rather than string concatenation.',
    });
  },
};