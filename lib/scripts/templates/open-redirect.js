'use strict';

module.exports = {
  id: 'open-redirect',
  name: 'Open redirect',
  category: 'Browser',
  severity: 'Med',
  proofVersion: 2,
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

      const send = async (value) => {
        const url = `${path}${path.includes('?') ? '&' : '?'}${encodeURIComponent(param)}=${encodeURIComponent(value)}`;
        return ctx.http(url);
      };
      const offHost = (res) => {
        if (![301, 302, 303, 307, 308].includes(res.status)) return null;
        const location = String(res.location || '');
        if (!location) return null;
        let destination;
        try { destination = new URL(location, res.url); } catch (_) { return null; }
        if (!['http:', 'https:'].includes(destination.protocol)) return null;
        if (destination.hostname === ctx.base.hostname) return null;
        return destination;
      };

      /* Negative control: a same-host value. An endpoint that redirects off-site
         regardless of the parameter (a hardcoded "go to our partner" bounce, a
         login wall, a canonical-host redirect) is not an open redirect - the
         parameter is not what chooses the destination. Without this control the
         template reports every 302 on the site. */
      const controlValue = '/nexus-control-same-host';
      const controlRes = await send(controlValue);
      if (!controlRes.ok) { ctx.log(`control request failed: ${controlRes.error}`); return; }
      if (typeof ctx.control === 'function') ctx.control('control:same-host-value-does-not-leave-host');
      const controlLeaves = offHost(controlRes);
      if (controlLeaves) {
        ctx.log(`a same-host value also redirects off-host (${controlLeaves.hostname}); the destination is not chosen by "${param}", so this is not an open redirect`);
        return;
      }
      ctx.log(`control ${controlValue} -> ${controlRes.status}, stays on host`);

      const res = await send(payload);
      if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }
      const location = String(res.location || '');
      ctx.log(`status ${res.status}, Location: ${location || '-'}`);
      const destination = offHost(res);
      if (!destination) {
        ctx.log('no cross-origin redirect; the parameter is validated or ignored');
        return;
      }
      ctx.finding({
        severity: 'Med',
        title: `Open redirect via "${param}"`,
        endpoint: res.url,
        param,
        payload,
        confidence: 'confirmed',
        evidence: {
          status: res.status,
          location,
          destination: destination.toString(),
          control: { value: controlValue, status: controlRes.status, leftHost: false, meaning: 'the destination follows the parameter' },
        },
      });
    },
};
