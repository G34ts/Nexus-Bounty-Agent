'use strict';

module.exports = {
  id: 'cache-poisoning',
  name: 'Unkeyed header cache poisoning',
  category: 'Browser',
  severity: 'High',
  description: 'Checks whether a cache stores a response that was generated with an unkeyed forwarding header. The probe uses a unique query marker, poisons only that URL, and immediately re-fetches it without the header to prove the stored copy came from the poisoned request.',
  tags: ['cache', 'poisoning', 'proxy'],
  intrusive: true,
  params: [
    { name: 'path', label: 'Cacheable path', default: '/', placeholder: '/' },
    { name: 'header', label: 'Unkeyed header', default: 'X-Forwarded-Host' },
    { name: 'value', label: 'Header value', default: 'nexus-probe.example' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/');
    const header = String(ctx.params.header || 'X-Forwarded-Host');
    const value = String(ctx.params.value || 'nexus-probe.example');
    const marker = ctx.marker('cache');
    const poisonedUrl = `${path}${path.includes('?') ? '&' : '?'}nx=${marker}`;
    const first = await ctx.http(poisonedUrl, { headers: { [header]: value } });
    if (!first.ok) { ctx.log(`poison request failed: ${first.error}`); return; }
    const firstCache = String(first.headers['x-cache'] || first.headers['cf-cache-status'] || '').toUpperCase();
    ctx.log(`poison request → ${first.status} cache=${firstCache || '-'} reflected=${first.body.includes(value)}`);
    if (!first.body.includes(value) && !String(first.location || '').includes(value)) {
      ctx.log('header value was not reflected; nothing to cache');
      return;
    }
    const second = await ctx.http(poisonedUrl);
    if (!second.ok) { ctx.log(`verify request failed: ${second.error}`); return; }
    const secondCache = String(second.headers['x-cache'] || second.headers['cf-cache-status'] || '').toUpperCase();
    const hit = /HIT/.test(secondCache) || second.body === first.body;
    ctx.log(`verify request → ${second.status} cache=${secondCache || '-'} poisoned=${second.body.includes(value)}`);
    if (!hit || !second.body.includes(value)) return;
    ctx.finding({
      severity: 'High',
      title: `Cache poisoned via unkeyed ${header}`,
      endpoint: second.url,
      confidence: 'confirmed',
      evidence: {
        header,
        value,
        marker,
        firstCache: firstCache || null,
        secondCache: secondCache || null,
        sample: second.body.slice(0, 500),
      },
    });
  },
};
