'use strict';
const util = require('../util');

module.exports = {
  id: 'cache-key-poisoning-detect',
  name: 'Unkeyed header reflected into a cacheable response',
  category: 'Logic',
  severity: 'Med',
  description: 'Sends a marker in headers caches often forget to key on (X-Forwarded-Host, X-Host, X-Original-URL) and checks whether the marker comes back in the response AND the response is cacheable. Both halves are required: a reflection in a no-store response cannot poison anything.',
  tags: ['cache', 'poisoning', 'host-header'],
  params: [
    { name: 'path', label: 'Path', default: '/', placeholder: '/' },
    { name: 'markerHost', label: 'Marker host', default: 'nexus-cache.example' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/');
    const markerHost = String(ctx.params.markerHost || 'nexus-cache.example');
    const headers = ['X-Forwarded-Host', 'X-Host', 'X-Forwarded-Server', 'X-Original-URL'];

    const baseline = await ctx.http(path);
    if (!baseline.ok) { ctx.log(`baseline failed: ${baseline.error}`); return; }

    for (const header of headers) {
      const res = await ctx.http(path, { headers: { [header]: markerHost } });
      if (!res.ok) { ctx.log(`${header}: ${res.error}`); continue; }
      const body = String(res.body || '');
      const reflected = body.includes(markerHost);
      const cacheControl = util.header(res, 'cache-control');
      const age = util.header(res, 'age');
      const cacheable = !/no-store|private/i.test(cacheControl) && (Boolean(age) || /public|max-age/i.test(cacheControl) || Boolean(util.header(res, 'x-cache')));
      ctx.log(`${header} → ${res.status} reflected=${reflected} cacheable=${cacheable} cc=${cacheControl || '-'}`);
      if (!reflected || !cacheable) continue;
      /* A reflection that lives in the response but not the cache key is a
         poison candidate; confirm the marker survives a second, unmarked
         request before calling it one. */
      const replay = await ctx.http(path);
      const persists = replay.ok && String(replay.body || '').includes(markerHost);
      ctx.log(`replay without the header → ${replay.ok ? replay.status : replay.error} · persists=${persists}`);
      ctx.finding({
        severity: persists ? 'High' : 'Med',
        title: persists
          ? `${header} reflected into a cached response (poisoning)`
          : `${header} reflected into a cacheable response (unconfirmed)`,
        endpoint: res.url,
        confidence: persists ? 'confirmed' : 'likely',
        evidence: {
          status: res.status,
          header,
          marker: markerHost,
          cacheControl,
          age: age || null,
          persistedOnReplay: persists,
          note: persists
            ? 'the marker survived a request that did not send it'
            : 'cacheable and reflected, but the replay did not reproduce it — likely per-request',
        },
      });
      return;
    }
  },
};