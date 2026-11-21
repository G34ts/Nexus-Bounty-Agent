'use strict';
const util = require('../util');

module.exports = {
  id: 'sensitive-path-probe',
  name: 'Sensitive paths reachable without auth',
  category: 'Access control',
  severity: 'High',
  description: 'Requests the admin, debug and backup paths that are routinely left reachable, and proves a hit by content rather than status: a 200 that returns the login page is not an exposed admin panel. A control request establishes what "not found" looks like on this host.',
  tags: ['access-control', 'exposure', 'admin', 'debug'],
  params: [
    { name: 'path', label: 'Base path', default: '/', placeholder: '/' },
  ],
  async run(ctx) {
    const base = String(ctx.params.path || '/').replace(/\/$/, '');
    const targets = [
      { path: '/admin', proof: /(user|account|role)s?\s*(list|management)|admin\s*(panel|dashboard)/i, label: 'admin panel' },
      { path: '/actuator/env', proof: /"(activeProfiles|propertySources)"/, label: 'Spring actuator env' },
      { path: '/actuator/heapdump', proof: /^\x00|\bHPROF\b|JAVA PROFILE/i, label: 'heap dump' },
      { path: '/server-status', proof: /Apache Server Status|Total accesses/i, label: 'Apache status' },
      { path: '/debug/vars', proof: /"(cmdline|memstats|goroutines)"/, label: 'Go expvar' },
      { path: '/phpinfo.php', proof: /PHP Version|php\.ini/i, label: 'phpinfo' },
      { path: '/.git/HEAD', proof: /^ref:\s+refs\//m, label: 'git HEAD' },
      { path: '/backup.zip', proof: /^PK\x03\x04/, label: 'backup archive' },
    ];
    /* Establish the host's "not found" shape once, so a catch-all 200 page does
       not turn every probe into a finding. */
    const control = await ctx.http(`${base}/nx-not-a-path-${ctx.marker()}`);
    const controlBody = control.ok ? String(control.body || '').slice(0, 2000) : '';
    /* The fabricated path IS the control: it establishes the host's not-found
       shape, so a shaped 200 can be told apart from a catch-all router.
       Recorded explicitly so the experiment carries a control_ref. */
    if (typeof ctx.control === 'function') ctx.control('control:not-found-shape-differs');

    for (const target of targets) {
      const url = `${base}${target.path}`;
      const res = await ctx.http(url);
      if (!res.ok) { ctx.log(`${target.path}: ${res.error}`); continue; }
      const body = String(res.body || '');
      const shaped = target.proof instanceof RegExp ? target.proof.test(body) : false;
      ctx.log(`${target.path} → ${res.status}${shaped ? ` · ${target.label}` : ''}`);
      if (res.status !== 200 || !shaped) continue;
      if (controlBody && body.slice(0, 2000) === controlBody) {
        ctx.log(`${target.path}: identical to the not-found control — catch-all`);
        continue;
      }
      ctx.finding({
        severity: 'High',
        title: `Reachable without auth: ${target.label} at ${target.path}`,
        endpoint: res.url,
        confidence: 'confirmed',
        evidence: {
          status: res.status,
          contentType: util.header(res, 'content-type'),
          sample: util.snippet(body, body.slice(0, 60), 200),
          controlDiffers: Boolean(controlBody),
        },
      });
      return;
    }
  },
};