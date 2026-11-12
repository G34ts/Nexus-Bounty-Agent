'use strict';
const util = require('../util');

module.exports = {
  id: 'http-verbs-allowed',
  name: 'Dangerous HTTP verbs enabled',
  category: 'Recon',
  severity: 'Med',
  description: 'Asks the endpoint which methods it accepts (OPTIONS/Allow) and whether TRACE or PUT/DELETE are actually handled. TRACE reflects the request back (cross-site tracing); an accepted PUT on a static path is a write primitive. Read-only: no PUT body is ever sent, the check is the Allow header and a bare TRACE.',
  tags: ['methods', 'trace', 'options', 'hardening'],
  params: [
    { name: 'path', label: 'Path', default: '/', placeholder: '/' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/');
    const opt = await ctx.http(path, { method: 'OPTIONS' });
    if (!opt.ok) { ctx.log(`OPTIONS failed: ${opt.error}`); return; }
    const allow = util.header(opt, 'allow');
    ctx.log(`OPTIONS → ${opt.status} allow=${allow || '-'}`);

    const verbs = allow.toUpperCase().split(/[,\s]+/).filter(Boolean);
    const risky = verbs.filter((verb) => ['TRACE', 'TRACK', 'PUT', 'DELETE', 'CONNECT', 'PROPFIND'].includes(verb));

    /* TRACE is the one worth proving: it must echo the request back. A server
       that lists TRACE in Allow but answers 405 is not vulnerable. */
    const trace = await ctx.http(path, { method: 'TRACE', headers: { 'X-Nexus-Probe': ctx.marker('tr') } });
    const echoes = trace.ok && trace.status === 200 && /X-Nexus-Probe/i.test(String(trace.body || ''));
    ctx.log(`TRACE → ${trace.ok ? trace.status : trace.error}${echoes ? ' · echoes the request' : ''}`);

    if (echoes) {
      ctx.finding({
        severity: 'Med',
        title: 'HTTP TRACE is enabled and echoes the request',
        endpoint: trace.url,
        confidence: 'confirmed',
        evidence: { status: trace.status, allow: allow || null, sample: util.snippet(trace.body, 'X-Nexus-Probe', 120) },
      });
      return;
    }
    if (risky.length) {
      ctx.finding({
        severity: 'Low',
        title: `Risky HTTP methods advertised: ${risky.join(', ')}`,
        endpoint: opt.url,
        confidence: 'likely',
        evidence: { status: opt.status, allow, risky, note: 'advertised in Allow only; each verb still needs its own proof' },
      });
    }
  },
};