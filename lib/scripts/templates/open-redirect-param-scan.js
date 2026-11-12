'use strict';
const util = require('../util');

module.exports = {
  id: 'open-redirect-param-scan',
  name: 'Open redirect across common parameters',
  category: 'Injection',
  severity: 'Low',
  description: 'Tries the redirect parameter names that actually appear in real apps (next, url, redirect, return, continue, dest, callback) and proves the hit by a Location header pointing at a marker host, not by a reflection in the body. A body echo is not a redirect.',
  tags: ['open-redirect', 'oauth', 'phishing'],
  params: [
    { name: 'path', label: 'Path', default: '/', placeholder: '/login' },
    { name: 'markerHost', label: 'Marker host', default: 'nexus-redirect.example', help: 'A domain you control or a harmless marker' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/');
    const markerHost = String(ctx.params.markerHost || 'nexus-redirect.example');
    const params = ['next', 'url', 'redirect', 'redirect_uri', 'return', 'return_to', 'continue', 'dest', 'destination', 'callback', 'r', 'u'];
    const payloads = [`https://${markerHost}/`, `//${markerHost}/`, `https:/${markerHost}/`];

    for (const param of params) {
      for (const payload of payloads) {
        const url = `${path}${path.includes('?') ? '&' : '?'}${encodeURIComponent(param)}=${encodeURIComponent(payload)}`;
        const res = await ctx.http(url, { redirect: 'manual' });
        if (!res.ok) { ctx.log(`${param}=${payload}: ${res.error}`); continue; }
        const location = util.header(res, 'location');
        const isRedirect = res.status >= 300 && res.status < 400;
        ctx.log(`${param}=${payload} → ${res.status}${location ? ` location=${location.slice(0, 80)}` : ''}`);
        if (!isRedirect || !location) continue;
        if (!location.toLowerCase().includes(markerHost.toLowerCase())) continue;
        ctx.finding({
          severity: 'Low',
          title: `Open redirect in "${param}"`,
          endpoint: `${ctx.base.origin}${url}`,
          param,
          payload,
          confidence: 'confirmed',
          evidence: {
            status: res.status,
            location,
            note: 'Location header points at the marker host; a body echo would not count',
          },
        });
        return;
      }
    }
  },
};