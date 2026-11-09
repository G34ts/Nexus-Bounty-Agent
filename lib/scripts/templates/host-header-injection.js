'use strict';
const util = require('../util');

module.exports = {
  id: 'host-header-injection',
  name: 'Host header injection',
  category: 'Browser',
  severity: 'Med',
  description: 'Sends forwarding-host headers and checks whether the value lands in the page, a link or a redirect. Reflected host headers enable password-reset poisoning and cache poisoning when the app builds absolute URLs from them.',
  tags: ['host-header', 'password-reset', 'cache'],
  params: [
    { name: 'path', label: 'Path', default: '/reset', placeholder: '/forgot-password' },
    { name: 'host', label: 'Probe host', default: 'nexus-probe.example' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/reset');
    const host = String(ctx.params.host || 'nexus-probe.example');
    const headersList = [
      { label: 'X-Forwarded-Host', headers: { 'X-Forwarded-Host': host } },
      { label: 'X-HTTP-Host-Override', headers: { 'X-HTTP-Host-Override': host } },
      { label: 'X-Forwarded-Server', headers: { 'X-Forwarded-Server': host } },
      { label: 'Forwarded', headers: { Forwarded: `host=${host}` } },
    ];
    for (const test of headersList) {
      const res = await ctx.http(path, { headers: test.headers });
      if (!res.ok) { ctx.log(`${test.label}: ${res.error}`); continue; }
      const reflected = String(res.body || '').includes(host) || String(res.location || '').includes(host);
      ctx.log(`${test.label} → ${res.status} reflected=${reflected}`);
      if (reflected) {
        ctx.finding({
          severity: 'Med',
          title: `Host header reflected via ${test.label}`,
          endpoint: res.url,
          confidence: 'confirmed',
          evidence: {
            header: test.label,
            value: host,
            status: res.status,
            location: res.location || null,
            sample: util.snippet(res.body, host, 120),
          },
        });
        return;
      }
    }
  },
};
