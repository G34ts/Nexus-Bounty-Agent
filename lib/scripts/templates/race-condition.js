'use strict';

module.exports = {
  id: 'race-condition',
  name: 'Race condition on a one-use action',
  category: 'Logic',
  severity: 'High',
  description: 'Fires the same state-changing request concurrently and counts how many succeed. More than one success on a one-use action (coupon, invite, withdrawal, vote) is the signature of a TOCTOU race. Use a unique throwaway value.',
  tags: ['race', 'toctou', 'logic', 'intrusive'],
  intrusive: true,
  params: [
    { name: 'path', label: 'Action endpoint', default: '/redeem', placeholder: '/api/coupon/redeem' },
    { name: 'body', label: 'JSON body', type: 'textarea', default: '{"code":"NEXUS-RACE"}', help: 'Use a unique code per run' },
    { name: 'concurrency', label: 'Concurrent requests', type: 'number', default: 20 },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/redeem');
    let body;
    try { body = JSON.parse(String(ctx.params.body || '{}')); } catch (_) { ctx.log('body is not valid JSON'); return; }
    body.code = `${body.code || 'NEXUS-RACE'}-${ctx.marker('')}`;
    const concurrency = Math.max(2, Math.min(50, Number(ctx.params.concurrency) || 20));
    ctx.log(`firing ${concurrency} concurrent requests with code ${body.code}`);
    const results = await Promise.all(Array.from({ length: concurrency }, () =>
      ctx.http(path, { method: 'POST', body })
    ));
    const ok = results.filter((res) => res.ok && res.status >= 200 && res.status < 300);
    const statuses = results.map((res) => (res.ok ? res.status : res.error)).reduce((acc, status) => {
      acc[status] = (acc[status] || 0) + 1;
      return acc;
    }, {});
    ctx.log(`statuses ${JSON.stringify(statuses)}, successes=${ok.length}`);
    if (ok.length < 2) return;
    ctx.finding({
      severity: 'High',
      title: `Race condition: ${ok.length}/${concurrency} concurrent requests succeeded`,
      endpoint: ok[0].url,
      confidence: 'confirmed',
      evidence: { concurrency, successes: ok.length, statuses, body: body.code, sample: String(ok[0].body || '').slice(0, 300) },
    });
  },
};
