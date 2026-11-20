'use strict';
const util = require('../util');

module.exports = {
  id: 'host-header-injection',
  name: 'Host header injection',
  category: 'Browser',
  severity: 'Med',
  proofVersion: 2,
  description: 'Sends forwarding-host headers and checks whether the value lands in the page, a link or a redirect. Reflected host headers enable password-reset poisoning and cache poisoning when the app builds absolute URLs from them.',
  tags: ['host-header', 'password-reset', 'cache'],
  params: [
    { name: 'path', label: 'Path', default: '/reset', placeholder: '/forgot-password' },
    { name: 'host', label: 'Probe host', default: 'nexus-probe.example' },
  ],
  async run(ctx) {
      const path = String(ctx.params.path || '/reset');
      const host = String(ctx.params.host || 'nexus-probe.example');

      /* Negative control: the canary must be absent before any header is sent.
         A page that already mentions the probe host (a debug panel listing every
         header, a docs page) would otherwise read as reflection. */
      const base = await ctx.http(path);
      if (!base.ok) { ctx.log(`baseline request failed: ${base.error}`); return; }
      if (typeof ctx.control === 'function') ctx.control('control:canary-absent-and-url-position');
      if (String(base.body || '').includes(host) || String(base.location || '').includes(host)) {
        ctx.log(`the probe host already appears in the baseline response; it cannot serve as proof`);
        return;
      }
      ctx.log(`baseline -> ${base.status}, canary absent`);

      /* Reflection alone is not the finding. A debug page that echoes every
         request header reflects the canary without ever building a URL from it,
         and that is not password-reset poisoning. The canary must reach a URL
         position - an href/src/action attribute, an absolute URL in the body, or
         the Location header. */
      const inUrlPosition = (body, canary) => {
        const text = String(body || '');
        let at = text.indexOf(canary);
        while (at >= 0) {
          const before = text.slice(Math.max(0, at - 60), at);
          /* an absolute URL being built, or a URL-bearing attribute */
          if (/https?:\/\/[^\s"'<>]*$/i.test(before)) return true;
          if (/(?:href|src|action|content|data-url)\s*=\s*["']?[^\s"'<>]*$/i.test(before)) return true;
          at = text.indexOf(canary, at + canary.length);
        }
        return false;
      };

      const headersList = [
        { label: 'X-Forwarded-Host', headers: { 'X-Forwarded-Host': host } },
        { label: 'X-HTTP-Host-Override', headers: { 'X-HTTP-Host-Override': host } },
        { label: 'X-Forwarded-Server', headers: { 'X-Forwarded-Server': host } },
        { label: 'Forwarded', headers: { Forwarded: `host=${host}` } },
      ];
      for (const test of headersList) {
        const res = await ctx.http(path, { headers: test.headers });
        if (!res.ok) { ctx.log(`${test.label}: ${res.error}`); continue; }
        const body = String(res.body || '');
        const location = String(res.location || '');
        const reflected = body.includes(host) || location.includes(host);
        const urlUse = location.includes(host) || inUrlPosition(body, host);
        ctx.log(`${test.label} → ${res.status} reflected=${reflected} urlPosition=${urlUse}`);
        if (!reflected) continue;
        if (!urlUse) {
          ctx.log(`${test.label} reflects the canary but not in a URL position - header echo, not URL construction; not reporting`);
          continue;
        }
        ctx.finding({
          severity: 'Med',
          title: `Host header used to build URLs via ${test.label}`,
          endpoint: res.url,
          confidence: 'confirmed',
          evidence: {
            header: test.label,
            value: host,
            status: res.status,
            location: res.location || null,
            urlPosition: true,
            control: { status: base.status, canaryPresent: false, meaning: 'the canary appears only when the header is sent, and in a URL position' },
            sample: util.snippet(res.body, host, 120),
          },
        });
        return;
      }
    },
};
