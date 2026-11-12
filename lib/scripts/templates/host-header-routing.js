'use strict';
const util = require('../util');

module.exports = {
  id: 'host-header-routing',
  name: 'Host header controls routing or links',
  category: 'Injection',
  severity: 'Med',
  description: 'Sends a marker Host and a marker X-Forwarded-Host, then checks whether either one reaches a Location header or an absolute URL in the body. That is the password-reset poisoning primitive; a plain echo of the Host in a debug block is not.',
  tags: ['host-header', 'reset-poisoning', 'cache'],
  params: [
    { name: 'path', label: 'Path', default: '/', placeholder: '/' },
    { name: 'markerHost', label: 'Marker host', default: 'nexus-host.example' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/');
    const markerHost = String(ctx.params.markerHost || 'nexus-host.example');

    const baseline = await ctx.http(path);
    if (!baseline.ok) { ctx.log(`baseline failed: ${baseline.error}`); return; }
    const baselineBody = String(baseline.body || '');

    const probes = [
      { header: 'X-Forwarded-Host', value: markerHost },
      { header: 'X-Host', value: markerHost },
      { header: 'X-Forwarded-Server', value: markerHost },
    ];

    for (const probe of probes) {
      const res = await ctx.http(path, { headers: { [probe.header]: probe.value } });
      if (!res.ok) { ctx.log(`${probe.header}: ${res.error}`); continue; }
      const location = util.header(res, 'location');
      const body = String(res.body || '');
      const inLocation = location.toLowerCase().includes(markerHost.toLowerCase());
      /* Absolute URLs in the body are the reset-link case: `https://<marker>/reset`.
         Require the marker inside a URL, not merely present in the text. */
      const urlRe = new RegExp(`https?://[^\\s"'<>]*${markerHost.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}[^\\s"'<>]*`, 'i');
      const inBody = urlRe.test(body);
      const baselineHad = urlRe.test(baselineBody);
      ctx.log(`${probe.header} → ${res.status} location=${inLocation} bodyUrl=${inBody}`);
      if (!inLocation && !inBody) continue;
      if (inBody && baselineHad) { ctx.log('marker host already appeared in the baseline; not header-driven'); continue; }
      ctx.finding({
        severity: 'Med',
        title: inLocation
          ? `${probe.header} controls the Location header`
          : `${probe.header} is reflected into an absolute URL`,
        endpoint: res.url,
        confidence: 'confirmed',
        evidence: {
          status: res.status,
          header: probe.header,
          marker: markerHost,
          location: location || null,
          sample: inBody ? util.snippet(body, markerHost, 180) : null,
          note: 'password-reset and invite links built from this header can be pointed at an attacker host',
        },
      });
      return;
    }
  },
};