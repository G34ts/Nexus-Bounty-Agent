'use strict';

module.exports = {
  id: 'http-method-tamper',
  name: 'Dangerous HTTP methods enabled',
  category: 'Recon',
  severity: 'Low',
  description: 'Asks the server which methods it allows and checks whether TRACE echoes the request or dangerous verbs are advertised. Mostly a hardening signal; TRACE can become a cross-site tracing issue in old stacks.',
  tags: ['methods', 'options', 'trace'],
  params: [
    { name: 'path', label: 'Path', default: '/', placeholder: '/' },
  ],
  async run(ctx) {
    const res = await ctx.http(ctx.params.path, { method: 'OPTIONS' });
    if (!res.ok) { ctx.log(`OPTIONS failed: ${res.error}`); return; }
    const allow = String(res.headers.allow || '');
    ctx.log(`OPTIONS → ${res.status}, Allow: ${allow || '-'}`);
    const dangerous = allow.split(',').map((s) => s.trim().toUpperCase()).filter((m) => ['PUT', 'DELETE', 'TRACE', 'CONNECT', 'PATCH'].includes(m));
    if (dangerous.length) {
      ctx.finding({
        severity: 'Low',
        title: `Dangerous methods advertised: ${dangerous.join(', ')}`,
        endpoint: res.url,
        confidence: 'confirmed',
        evidence: { allow, status: res.status },
      });
    }
    const trace = await ctx.http(ctx.params.path, { method: 'TRACE', headers: { 'X-Nexus-Probe': 'trace' } });
    if (trace.ok && trace.status === 200 && /X-Nexus-Probe/i.test(trace.body)) {
      ctx.finding({
        severity: 'Med',
        title: 'TRACE is enabled and echoes the request',
        endpoint: trace.url,
        confidence: 'confirmed',
        evidence: { status: trace.status, sample: trace.body.slice(0, 500) },
      });
    }
  },
};
