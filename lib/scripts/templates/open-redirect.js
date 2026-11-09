'use strict';

module.exports = {
  id: 'open-redirect',
  name: 'Open redirect',
  category: 'Browser',
  severity: 'Med',
  description: 'Puts a cross-origin URL into a redirect parameter and follows the Location header. On its own this is usually a low/medium report; the value is in the chain (OAuth redirect_uri, SSRF allowlist bypass, phishing under the trusted domain).',
  tags: ['redirect', 'oauth', 'phishing'],
  params: [
    { name: 'path', label: 'Endpoint path', default: '/redirect', placeholder: '/login' },
    { name: 'param', label: 'Parameter', default: 'next', placeholder: 'next' },
    { name: 'payload', label: 'Redirect target', default: 'https://nexus-probe.example/landing', help: 'A host you control or a harmless marker domain' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/redirect');
    const param = String(ctx.params.param || 'next');
    const payload = String(ctx.params.payload || 'https://nexus-probe.example/landing');
    const target = `${path}${path.includes('?') ? '&' : '?'}${encodeURIComponent(param)}=${encodeURIComponent(payload)}`;
    const res = await ctx.http(target);
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }
    const location = String(res.location || '');
    ctx.log(`status ${res.status}, Location: ${location || '-'}`);
    if (![301, 302, 303, 307, 308].includes(res.status) || !location) return;
    let destination;
    try { destination = new URL(location, res.url); } catch (_) { return; }
    if (destination.hostname === ctx.base.hostname) {
      ctx.log('redirect stays on the same host');
      return;
    }
    if (!['http:', 'https:'].includes(destination.protocol)) return;
    ctx.finding({
      severity: 'Med',
      title: `Open redirect via "${param}"`,
      endpoint: res.url,
      param,
      payload,
      confidence: 'confirmed',
      evidence: { status: res.status, location, destination: destination.toString() },
    });
  },
};
