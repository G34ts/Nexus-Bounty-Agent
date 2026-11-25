'use strict';

/**
 * NEXUS-BOUNTY :: JavaScript endpoint mining
 * ---------------------------------------------------------------------------
 * A crawler only finds what is linked. Single-page apps put almost nothing in
 * the HTML - the routes live as string literals inside a bundle, and the API
 * paths they call are the actual attack surface. This is why a katana crawl of
 * a React app returns one homepage and the same app has forty API endpoints.
 *
 * Two sources, in order of value:
 *
 *   1. **source maps** (`//# sourceMappingURL=` or a `.map` file). `sourcesContent`
 *      is the un-minified original: route tables, feature flags, internal host
 *      names, and the string literals a minifier could not inline away.
 *   2. **bundles** - the initial chunk plus every lazy chunk it names.
 *
 * What comes out is candidate paths and hosts, NOT findings. A path in a bundle
 * is a path the app *knows about*; whether it exists, is authorised, or is
 * interesting is for the probe stages to decide. This module is deliberately
 * silent about severity: it feeds the pipeline, it does not grade it.
 *
 * The false-positive risk here is different from a probe's. A bad extraction
 * does not produce a wrong finding, it produces a wrong URL that wastes scan
 * budget and pollutes the endpoint list - so the filters below are about
 * plausibility (is this a path or a sentence?) rather than proof.
 */

/** Paths that are library internals, not application routes. */
const NOISE = [
  /^\/?(node_modules|webpack|\.well-known\/acme|__webpack)/i,
  /\.(png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|css|less|scss|map|mp4|webm)(\?|$)/i,
  /^\/(assets|static|images|img|fonts|media|dist|build)\//i,
  /^\/[0-9a-f]{32,}$/i,                       // a content hash, not a route
  /^\/\d{1,2}$/,                              // a bare number
];

/** A path segment so long it cannot be a route the app author wrote. */
const MAX_SEGMENT = 80;

/**
 * Extract candidate paths from arbitrary JavaScript/text.
 *
 * The regexes match the shapes a route actually takes in source: a quoted
 * literal starting with `/`, and the argument of a fetch/axios/open call. They
 * intentionally do NOT try to resolve template literals with variables - a
 * half-resolved `/api/user/${id}` is worse than nothing, because the crawler
 * then probes a URL containing `$`.
 *
 * @param {string} text
 * @param {object} [opts] { basePath, limit }
 * @returns {string[]} unique paths, each starting with '/'
 */
function extractPaths(text, opts = {}) {
  const src = String(text || '');
  if (!src) return [];
  const limit = Math.max(1, Math.min(5000, Number(opts.limit) || 800));
  const basePath = String(opts.basePath || '').replace(/\/+$/, '');
  const preserveQuery = opts.preserveQuery === true;
  const expandTemplates = opts.expandTemplates === true;
  const found = new Set();

  const expandTemplate = (raw) => raw.replace(/\$\{([^}]{1,60})\}|\{\{([^}]{1,60})\}\}/g, (_, a, b) => {
    const expr = String(a || b || '').trim().toLowerCase();
    return /(?:^|_|\.)(?:id|num|count|page|limit|offset|index|idx|year|month|day)$|id$/i.test(expr) ? '1' : 'test';
  });

  const accept = (raw) => {
    let p = String(raw || '').trim();
    if (!p.startsWith('/')) return;
    if (p.includes('${') || p.includes('{{')) {
      if (!expandTemplates) return;
      p = expandTemplate(p);
      if (p.includes('${') || p.includes('{{') || /[\s"'`<>]/.test(p)) return;
    }
    p = p.split('#')[0];
    const [pathname, query = ''] = p.split('?');
    const cleanPath = pathname || '';
    if (cleanPath.length < 2 || cleanPath.length > 300) return;
    if (cleanPath.split('/').some((seg) => seg.length > MAX_SEGMENT)) return;
    if (NOISE.some((re) => re.test(cleanPath))) return;
    const candidate = preserveQuery && query && query.length <= 200
      ? `${cleanPath}?${query}`
      : cleanPath;
    if (candidate.length > 340) return;
    if (found.size >= limit) return;
    found.add(candidate);
  };

  /* 1. quoted literals that look like an absolute path. */
  for (const m of src.matchAll(/['"`](\/[A-Za-z0-9_\-./~@:?&=#%${}]{2,300})['"`]/g)) accept(m[1]);

  /* 2. the argument of a request helper, which is often a bare relative path */
  const CALLS = /(?:fetch|axios\.[a-z]+|axios|\$\.(?:get|post|ajax)|\.open|url)\s*\(\s*['"`]([^'"`]{2,300})['"`]/gi;
  for (const m of src.matchAll(CALLS)) {
    const value = m[1];
    if (value.startsWith('http://') || value.startsWith('https://')) continue;
    if (value.startsWith('/')) { accept(value); continue; }
    /* 'api/v1/users' without a leading slash is still a route. */
    if (/^[A-Za-z0-9_-]+\//.test(value) && !/\.(js|json|css|html)$/i.test(value)) accept(`/${value}`);
  }

  /* 3. a route table written as a list of path strings - this is the SPA case
     where nothing above fires but the app has forty pages. */
  for (const m of src.matchAll(/path\s*:\s*['"`]([^'"`]{2,300})['"`]/gi)) accept(m[1]);

  /* 4. a bare assignment to a relative route (`const rel = 'api/v2/orders'`).
     Not a call, so the CALLS pass misses it, and without a leading slash the
     literal pass skips it too - yet this is exactly how a route constant is
     written. Only a segment-looking value qualifies, so a prose string or a
     filename does not become a URL. */
  for (const m of src.matchAll(/=\s*['"`]([A-Za-z0-9_-]+\/[A-Za-z0-9_\-./]*[^'"`]*)['"`]/g)) {
    const value = m[1];
    if (/\.(js|mjs|json|css|html|png|jpe?g|svg|gif|woff2?)$/i.test(value)) continue;
    if (/\s/.test(value)) continue;
    if (!/^[A-Za-z0-9_-]+\//.test(value)) continue;
    accept(`/${value}`);
  }

  if (!basePath) return [...found];
  /* When the bundle lives under /static/js and the routes are absolute, the
     base does not apply. Only prefix a route that would otherwise be root. */
  return [...found];
}

/**
 * Extract absolute URLs (a different signal: internal hostnames and API bases
 * that the crawl never reached because they are not linked from HTML).
 *
 * Only same-registrable-domain hosts are useful to the pipeline; an external
 * CDN or an analytics endpoint is not attack surface. The caller decides which
 * domain counts, so this returns everything and lets the scope guard filter.
 */
function extractUrls(text) {
  const src = String(text || '');
  const out = new Set();
  for (const m of src.matchAll(/https?:\/\/[A-Za-z0-9][A-Za-z0-9.-]{1,250}(?::\d{2,5})?(?:\/[^\s'"`<>)\\]{0,200})?/g)) {
    const url = m[0];
    if (out.size >= 300) break;
    out.add(url);
  }
  return [...out];
}

/**
 * Pull the script URLs out of an HTML document, including lazy chunks named in
 * a manifest or a `import()` call.
 */
function scriptUrls(html, pageUrl) {
  const src = String(html || '');
  const out = new Set();
  const push = (href) => {
    const raw = String(href || '').trim();
    if (!raw || raw.startsWith('data:')) return;
    try {
      const abs = new URL(raw, pageUrl).toString();
      if (/^https?:/i.test(abs)) out.add(abs);
    } catch (_) { /* relative to nothing */ }
  };
  for (const m of src.matchAll(/<script[^>]+src\s*=\s*["']([^"']+)["']/gi)) push(m[1]);
  for (const m of src.matchAll(/<link[^>]+href\s*=\s*["']([^"']+\.(?:m?js)[^"']*)["']/gi)) push(m[1]);
  for (const m of src.matchAll(/["']([^"'<>\s]+?(?:chunk|app|main|routes|pages|_buildManifest|_ssgManifest)[^"'<>\s]*\.m?js(?:\?[^"'<>\s]*)?)["']/gi)) push(m[1]);
  for (const m of src.matchAll(/["']([^"'<>\s]+?\.js)["']/gi)) push(m[1]);
  /* Prefer app/manifest/route chunks over generic vendor bundles when callers slice. */
  const list = [...out];
  const score = (u) => {
    const low = u.toLowerCase();
    if (/_buildmanifest|_ssgmanifest|routes|pages|app|main/.test(low)) return 0;
    if (/vendor|polyfill|framework|jquery|analytics|gtag/.test(low)) return 2;
    return 1;
  };
  return list.sort((a, b) => score(a) - score(b));
}

/**
 * Extract Next.js page routes and build manifest URLs from __NEXT_DATA__ or
 * _buildManifest.js text.
 */
function nextManifestRoutes(text, pageUrl) {
  const src = String(text || '');
  const routes = new Set();
  const manifests = new Set();
  const nd = /<script[^>]+id=["']__NEXT_DATA__["'][^>]*>([\s\S]*?)<\/script>/i.exec(src);
  if (nd) {
    try {
      const data = JSON.parse(nd[1]);
      if (data && typeof data.page === 'string' && data.page.startsWith('/')) routes.add(data.page);
      if (data && typeof data.buildId === 'string' && /^[A-Za-z0-9_-]{4,80}$/.test(data.buildId)) {
        try {
          manifests.add(new URL(`/_next/static/${data.buildId}/_buildManifest.js`, pageUrl).toString());
        } catch (_) { /* ignore */ }
      }
    } catch (_) { /* invalid JSON */ }
  }
  const sp = /sortedPages\s*:\s*\[([^\]]{1,4000})\]/.exec(src);
  if (sp) {
    for (const m of sp[1].matchAll(/["'](\/[^"']{1,200})["']/g)) {
      const route = m[1].replace(/\[[^\]]+\]/g, '1');
      if (!NOISE.some((re) => re.test(route))) routes.add(route);
    }
  }
  return { routes: [...routes], manifests: [...manifests] };
}

/**
 * Find the source map for a script: an explicit `sourceMappingURL` comment, or
 * the conventional `<script>.map` next to it.
 */
function sourceMapFor(scriptBody, scriptUrl) {
  const m = /\/\/[#@]\s*sourceMappingURL=(\S+)/.exec(String(scriptBody || ''));
  if (m) {
    try { return new URL(m[1], scriptUrl).toString(); } catch (_) { /* fall through */ }
  }
  /* A guess is only a guess when scriptUrl is a URL. `new URL(undefined)` throws
     ERR_INVALID_URL, which used to surface as "js mining: no script fetched
     (ERR_INVALID_URL)" on every scan whose crawl list was bare. */
  try {
    const u = new URL(String(scriptUrl || ''));
    /* Only the conventional shape: guessing `.map` for every bundle is a
       request per script that usually 404s. */
    if (/\.js$/i.test(u.pathname)) return `${u.toString()}.map`;
  } catch (_) { /* not a URL */ }
  return null;
}

/**
 * Original sources out of a source map. `sourcesContent` carries the real
 * pre-minified files; when it is absent the map still names them, which tells
 * the operator the build layout without giving code.
 */
function sourcesFromMap(mapText) {
  let doc;
  try { doc = JSON.parse(String(mapText || '')); } catch (_) { return { sources: [], contents: [] }; }
  if (!doc || typeof doc !== 'object') return { sources: [], contents: [] };
  const sources = Array.isArray(doc.sources) ? doc.sources.map(String) : [];
  const contents = Array.isArray(doc.sourcesContent)
    ? doc.sourcesContent.filter((c) => typeof c === 'string' && c.length)
    : [];
  return { sources, contents };
}

/** Is this text plausibly a source map, rather than an HTML error page? */
function looksLikeMap(text) {
  const head = String(text || '').slice(0, 4000).trim();
  if (!head.startsWith('{')) return false;
  return /"sources"\s*:|"mappings"\s*:|"sourcesContent"\s*:/.test(head);
}

/**
 * Extract candidate routes and child sitemap URLs from robots.txt or sitemap.xml.
 * Pure parser: caller enforces scope and request budgets.
 */
function extractSitemapRoutes(text, pageUrl, { limit = 200 } = {}) {
  const src = String(text || '');
  if (!src) return { routes: [], sitemaps: [] };
  const routes = new Set();
  const sitemaps = new Set();
  const cap = Math.max(1, Math.min(1000, Number(limit) || 200));

  /* XML sitemap <loc>...</loc> entries */
  for (const m of src.matchAll(/<loc>\s*([^<\s]{1,500})\s*<\/loc>/gi)) {
    const loc = m[1].trim();
    if (!loc) continue;
    if (/sitemap[^/]*\.xml(\?|$)/i.test(loc)) {
      if (sitemaps.size < 10) sitemaps.add(loc);
      continue;
    }
    try {
      const u = new URL(loc, pageUrl);
      if (/^https?:$/i.test(u.protocol) && !NOISE.some((re) => re.test(u.pathname))) {
        if (routes.size < cap) routes.add(u.toString());
      }
    } catch (_) { /* ignore malformed loc */ }
  }

  /* robots.txt Sitemap / Allow / Disallow directives */
  for (const line of src.split(/\r?\n/)) {
    const clean = line.split('#')[0].trim();
    if (!clean) continue;
    const sm = /^sitemap:\s*(\S+)/i.exec(clean);
    if (sm && sitemaps.size < 10) {
      try { sitemaps.add(new URL(sm[1], pageUrl).toString()); } catch (_) { /* ignore */ }
      continue;
    }
    const dir = /^(?:allow|disallow):\s*(\/[^\s*]{1,200})/i.exec(clean);
    if (dir && routes.size < cap) {
      const p = dir[1].replace(/\$$/, '');
      if (p.length >= 2 && !NOISE.some((re) => re.test(p))) {
        try { routes.add(new URL(p, pageUrl).toString()); } catch (_) { /* ignore */ }
      }
    }
  }
  return { routes: [...routes], sitemaps: [...sitemaps] };
}

/**
 * Extract lightweight framework, component, and external API origin intel from
 * HTML/JS so both Nexus and ARTEX avoid re-fingerprinting the app from scratch.
 */
function extractFrameworkIntel(text, pageUrl) {
  const src = String(text || '');
  const frameworks = new Set();
  const externalApiOrigins = new Set();
  const extraProbes = new Set();
  let pageHost = '';
  try { pageHost = new URL(String(pageUrl || '')).hostname.toLowerCase(); } catch (_) { pageHost = ''; }

  if (/__NEXT_DATA__|\/_next\/static\//i.test(src)) frameworks.add('Next.js');
  if (/window\.__NUXT__|\/_nuxt\//i.test(src)) {
    frameworks.add(/__NUXT_DATA__|_nuxt\/entry\./i.test(src) ? 'Nuxt 3' : 'Nuxt 2 SSR');
    if (pageUrl) {
      try { extraProbes.add(new URL('/_nuxt/LICENSES', pageUrl).toString()); } catch (_) {}
    }
  }
  if (/ng-version=["'][^"']+["']/i.test(src)) frameworks.add('Angular');
  if (/__remixContext|\/build\/_shared\//i.test(src)) frameworks.add('Remix');
  if (/astro-island|data-astro-/i.test(src)) frameworks.add('Astro');
  if (/__sveltekit_/i.test(src)) frameworks.add('SvelteKit');
  if (/\bgraphql\b|__typename/i.test(src)) frameworks.add('GraphQL');

  /* Detect external backend API origins referenced in runtime config keys
     (e.g. ex_api_url, apiBase, backendUrl, graphqlEndpoint) so ARTEX knows
     immediately when auth/API traffic lives off-origin. */
  const cfgRe = /(?:api[_-]?url|ex_api_url|api[_-]?base|base[_-]?url|backend[_-]?url|graphql[_-]?url|auth[_-]?url|endpoint)\s*["']?\s*[:=]\s*["'](https?:\/\/[A-Za-z0-9.-]+(?::\d{2,5})?[^"']{0,120})["']/gi;
  for (const m of src.matchAll(cfgRe)) {
    try {
      const u = new URL(m[1]);
      const h = u.hostname.toLowerCase();
      if (h && pageHost && h !== pageHost && !h.endsWith(`.${pageHost}`)) {
        externalApiOrigins.add(u.origin);
      }
    } catch (_) { /* ignore */ }
  }

  return {
    frameworks: [...frameworks],
    externalApiOrigins: [...externalApiOrigins].slice(0, 15),
    extraProbes: [...extraProbes],
  };
}

module.exports = {
  extractPaths,
  extractUrls,
  scriptUrls,
  nextManifestRoutes,
  extractSitemapRoutes,
  extractFrameworkIntel,
  sourceMapFor,
  sourcesFromMap,
  looksLikeMap,
  NOISE,
};