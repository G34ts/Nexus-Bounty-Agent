'use strict';

/**
 * Web cache deception (WCD).
 *
 * Different from cache poisoning: nothing is injected. The cache is tricked
 * into storing a private response by making a private URL look static
 * (`/account/profile.css`), then the stored copy is served to anyone who asks
 * for that path. The proof is a private marker in the body of a request that
 * carried no session cookie, plus a cache HIT / public Cache-Control.
 */
module.exports = {
  id: 'cache-deception',
  name: 'Web cache deception',
  category: 'Browser',
  severity: 'High',
  description: 'Requests a private page with the victim session, repeats it under a static-looking extension, then fetches that URL with no cookie. A private marker in the unauthenticated response, with a cache HIT or a public Cache-Control, means the cache stored another user data and will hand it to anyone.',
  tags: ['cache', 'deception', 'idor', 'web'],
  params: [
    { name: 'privatePath', label: 'Private path', default: '/account', placeholder: '/account/settings' },
    { name: 'staticPath', label: 'Static-looking path', default: '/account/nexus.css', placeholder: '/account/settings.css' },
    { name: 'cookie', label: 'Victim Cookie', default: 'session=alice', help: 'A session that can read the private page' },
    { name: 'marker', label: 'Private marker', default: 'alice@lab', help: 'A string only the private page contains' },
  ],
  async run(ctx) {
    const privatePath = String(ctx.params.privatePath || '/account');
    const staticPath = String(ctx.params.staticPath || '/account/nexus.css');
    const cookie = String(ctx.params.cookie || '');
    const marker = String(ctx.params.marker || 'alice@lab');

    const control = await ctx.http(privatePath, cookie ? { headers: { Cookie: cookie } } : {});
    if (!control.ok) { ctx.log(`private baseline failed: ${control.error}`); return; }
    const controlBody = String(control.body || '');
    ctx.log(`private baseline ${control.status} marker=${controlBody.includes(marker)}`);
    if (control.status !== 200 || !controlBody.includes(marker)) {
      ctx.log('the private page does not contain the marker with this session; nothing to cache');
      return;
    }

    const seed = await ctx.http(staticPath, cookie ? { headers: { Cookie: cookie } } : {});
    if (!seed.ok) { ctx.log(`static-path seed failed: ${seed.error}`); return; }
    const seedCache = String(seed.headers['x-cache'] || seed.headers['cf-cache-status'] || '').toUpperCase();
    const seedControl = String(seed.headers['cache-control'] || '');
    ctx.log(`seed ${staticPath} → ${seed.status} cache=${seedCache || '-'} cache-control=${seedControl || '-'}`);

    /* The verifier: same URL, no credential. A shared cache answers from its
       store; the origin would have to answer 401. */
    const stolen = await ctx.http(staticPath);
    if (!stolen.ok) { ctx.log(`unauthenticated fetch failed: ${stolen.error}`); return; }
    const stolenBody = String(stolen.body || '');
    const stolenCache = String(stolen.headers['x-cache'] || stolen.headers['cf-cache-status'] || '').toUpperCase();
    const exposed = stolen.status === 200 && stolenBody.includes(marker);
    /* The claim is that a SHARED CACHE served this. A byte-equal pair with no
       cache header is also what a dynamic route with no session check looks
       like - that is an access-control bug, not cache deception, and it is the
       false positive this class is prone to. Require the cache to say so. */
    const cachedHit = /HIT/.test(stolenCache);
    const seedWasCold = /MISS|EXPIRED|REVALIDATED/.test(seedCache);
    const cacheEvidence = cachedHit && (seedWasCold || /HIT/.test(seedCache));
    ctx.log(`unauthenticated fetch → ${stolen.status} cache=${stolenCache || '-'} marker=${stolenBody.includes(marker)} cacheEvidence=${cacheEvidence}`);

    /* Control: without the credential the PRIVATE path must not answer the
       marker. If it does, the page is simply public and nothing was deceived -
       the vulnerability would be "no auth at all", a different finding. */
    const privateNoCookie = await ctx.http(privatePath);
    const privateLeaks = privateNoCookie.ok && String(privateNoCookie.body || '').includes(marker);
    ctx.log(`control ${privatePath} without the session → ${privateNoCookie.ok ? privateNoCookie.status : privateNoCookie.error} leaks=${privateLeaks}`);
    if (typeof ctx.control === 'function') ctx.control('control:poison-request-missed-and-replay-hit');
    if (privateLeaks) {
      ctx.log('the private path itself answers the marker without a session; this is missing authentication, not cache deception');
      return;
    }
    if (!exposed || !cacheEvidence) {
      ctx.log(`no cache evidence (seed=${seedCache || 'none'}, stolen=${stolenCache || 'none'}); a matching body without a cache HIT is not deception`);
      return;
    }

    ctx.finding({
      severity: 'High',
      title: `Web cache deception: ${staticPath} serves a private page without a session`,
      endpoint: stolen.url,
      confidence: 'confirmed',
      evidence: {
        privatePath,
        staticPath,
        seedStatus: seed.status,
        seedCache: seedCache || null,
        cacheControl: seedControl || null,
        unauthenticatedStatus: stolen.status,
        unauthenticatedCache: stolenCache || null,
        marker,
        sample: stolenBody.slice(0, 500),
        control: { privatePathWithoutSession: privateNoCookie.status || privateNoCookie.error, meaning: 'the private path did not answer the marker without a session, so the unauthenticated copy came from the cache' },
      },
      note: `Reproduce: request ${staticPath} WITH the session (answers ${seedCache || 'MISS'} and stores), then request it WITHOUT the session and receive the cached private page.`,
      remediation: 'Key the cache on the full path plus the session (or mark authenticated responses private/no-store), and normalise the path before the cache rule runs so an extension cannot change the cacheability of a dynamic route.',
    });
  },
};

function seedBody(res) {
  return String((res && res.body) || '');
}

function seedBodyEquals(first, second) {
  return first.length > 0 && first === second;
}