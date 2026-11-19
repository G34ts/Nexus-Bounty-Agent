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

      /* Negative control: no Origin header at all. A CDN or API gateway that
         stamps `Access-Control-Allow-Origin: *` on every response is not
         reflecting anything - the header is static configuration, and the
         "arbitrary origin" test would report it as reflection. Record the
         baseline so a static wildcard is described as what it is. */
      const base = await ctx.http(path);
      if (!base.ok) { ctx.log(`baseline request failed: ${base.error}`); return; }
      if (typeof ctx.control === 'function') ctx.control('control:no-origin-header-baseline');
      const baseAcao = util.header(base, 'access-control-allow-origin');
      const baseAcac = util.header(base, 'access-control-allow-credentials');
      const staticWildcard = baseAcao === '*';
      ctx.log(`baseline (no Origin) -> ${base.status} acao=${baseAcao || '-'} acac=${baseAcac || '-'}`);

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
          /* A wildcard sent with credentials is refused by every browser, so it
             is only a real primitive when the origin is genuinely reflected. */
          if (wildcard && !reflect && staticWildcard) {
            ctx.log('the wildcard is static (present without any Origin header) and browsers reject `*` with credentials; not a cross-origin read primitive');
            continue;
          }
          ctx.finding({
            severity: 'High',
            title: 'CORS reflects an arbitrary origin with credentials',
            endpoint: res.url,
            confidence: 'confirmed',
            evidence: {
              origin: test.value,
              acao,
              acac,
              status: res.status,
              control: { noOriginAcao: baseAcao || null, noOriginAcac: baseAcac || null, meaning: 'the origin is echoed only when it is sent' },
              bodySample: res.body.slice(0, 300),
            },
          });
          return;
        }
        if (wildcard) {
          ctx.finding({
            severity: 'Low',
            title: staticWildcard
              ? 'CORS allows any origin (static wildcard, no credentials)'
              : 'CORS allows any origin (no credentials)',
            endpoint: res.url,
            confidence: 'confirmed',
            evidence: {
              origin: test.value,
              acao,
              acac,
              status: res.status,
              static: staticWildcard,
              control: { noOriginAcao: baseAcao || null },
            },
          });
          return;
        }
      }
    },
};
