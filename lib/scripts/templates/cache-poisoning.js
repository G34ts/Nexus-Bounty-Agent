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

    /* Control: the claim is CACHING, so require evidence of caching rather than a
       byte-equal pair. `second.body === first.body` is true when nothing is
       cached at all - an origin that reflects the header looks identical twice -
       and reporting that as cache poisoning is a false positive.
       The differential that origin reflection cannot produce is the cache status
       itself: the poison request MISSes and stores, the replay HITs and is served
       the stored copy. No cache header at all means there is no cache in front,
       so nothing was poisoned. */
    const stored = /HIT/.test(secondCache);
    const coldFirst = /MISS|EXPIRED|REVALIDATED/.test(firstCache);
    ctx.log(`verify request → ${second.status} cache=${secondCache || '-'} poisoned=${second.body.includes(value)} stored=${stored} coldFirst=${coldFirst}`);
    if (typeof ctx.control === 'function') ctx.control('control:poison-request-missed-and-replay-hit');
    if (!stored || !coldFirst) {
      ctx.log(`no MISS→HIT transition (first=${firstCache || 'none'}, second=${secondCache || 'none'}); a matching body without cache evidence is not poisoning`);
      return;
    }
    if (!second.body.includes(value)) return;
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
        control: { first: firstCache, second: secondCache, meaning: 'the poison request MISSed and stored; the headerless replay HIT and was served that stored copy' },
      },
      note: `Reproduce with two requests to the SAME URL (${poisonedUrl}): the first sends ${header}: ${value} and answers ${firstCache || 'MISS'}, the second sends no ${header} and answers ${secondCache || 'HIT'} with the value still in the body. Purge the entry after testing.`,
      remediation: 'Include every header the response depends on in the cache key, or strip and normalise them at the edge. Never let an unkeyed header influence a cached response body or redirect.',
    });
  },
};
