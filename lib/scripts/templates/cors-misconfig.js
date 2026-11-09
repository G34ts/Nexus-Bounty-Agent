'use strict';
const util = require('../util');

module.exports = {
  id: 'cors-misconfig',
  name: 'CORS origin reflection',
  category: 'Browser',
  severity: 'High',
  description: 'Sends an attacker-controlled Origin and checks whether the endpoint reflects it with credentials. Reflected origin plus Access-Control-Allow-Credentials is the classic cross-origin data theft primitive; a wildcard without credentials is lower impact.',
  tags: ['cors', 'api', 'browser'],
  params: [
    { name: 'path', label: 'Endpoint path', default: '/', placeholder: '/api/me' },
    { name: 'origin', label: 'Probe origin', default: 'https://nexus-probe.example', help: 'A host you control or a harmless marker domain' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/');
    const origin = String(ctx.params.origin || 'https://nexus-probe.example');
    const tests = [
      { label: 'arbitrary origin', value: origin },
      { label: 'null origin', value: 'null' },
      { label: 'suffix confusion', value: `https://${ctx.base.hostname}.${origin.replace(/^https?:\/\//, '')}` },
    ];
    for (const test of tests) {
      const res = await ctx.http(path, { headers: { Origin: test.value } });
      if (!res.ok) { ctx.log(`${test.label}: ${res.error}`); continue; }
      const acao = util.header(res, 'access-control-allow-origin');
      const acac = util.header(res, 'access-control-allow-credentials');
      const reflect = acao === test.value || (test.value === 'null' && acao === 'null');
      const wildcard = acao === '*';
      const credentials = acac.toLowerCase() === 'true';
      ctx.log(`${test.label} → ${res.status} acao=${acao || '-'} acac=${acac || '-'}`);
      if ((reflect && credentials) || (wildcard && credentials)) {
        ctx.finding({
          severity: 'High',
          title: 'CORS reflects an arbitrary origin with credentials',
          endpoint: res.url,
          confidence: 'confirmed',
          evidence: { origin: test.value, acao, acac, status: res.status, bodySample: res.body.slice(0, 300) },
        });
        return;
      }
      if (wildcard) {
        ctx.finding({
          severity: 'Low',
          title: 'CORS allows any origin (no credentials)',
          endpoint: res.url,
          confidence: 'confirmed',
          evidence: { origin: test.value, acao, acac, status: res.status },
        });
        return;
      }
    }
  },
};
