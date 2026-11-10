'use strict';

const util = require('../util');

/**
 * NEXUS-BOUNTY :: deep secret scan (bundles, source maps, lazy chunks)
 * ---------------------------------------------------------------------------
 * `api-key-leak` matches six well-known credential shapes in the page and its
 * same-host scripts. That is the cheap pass. This is the pass that finds the
 * leaks that actually pay, because it looks where the first one does not:
 *
 *   1. **source maps** — `sourcesContent` is the original TypeScript, and
 *      minifiers drop comments but not string literals, so a key that is
 *      computed at build time is still a key here;
 *   2. **lazy chunks** — a router that imports a chunk per route never puts
 *      the admin chunk in the initial bundle; that is where internal admin
 *      keys live;
 *   3. **high-entropy strings** — the keys no regex knows: internal service
 *      tokens, HMAC secrets, JWT signing secrets pasted into a config object.
 *
 * Every match is classified before it is reported, because the false-positive
 * rate on secret scanning is what makes programs ignore secret reports:
 *
 *   - `public-by-design`   pk_live_, AIza browser keys, Firebase apiKey,
 *                          reCAPTCHA site keys, segment write keys shipped in
 *                          client code — these are in the bundle on purpose;
 *   - `placeholder`        EXAMPLE, XXXXXX, your-key-here, <KEY>, test_,
 *                          1234567890, changeme;
 *   - `entropy-only`       a long random-looking string with no provider
 *                          shape; reported as `heuristic`, never `confirmed`;
 *   - `credential`         a provider-shaped secret with a real-looking body.
 *
 * Only `credential` is reported as confirmed. The other three go into the log
 * with the reason, so the operator sees what was discarded instead of a clean
 * wall of bullets. The evidence is redacted through util.redactSecret().
 */

const BOILER = new Set([
  'function', 'return', 'object', 'string', 'number', 'boolean', 'undefined',
  'window', 'document', 'exports', 'module', 'require', 'default', 'constructor',
  'prototype', 'length', 'toString', 'valueOf', 'children', 'parentNode',
]);

const PATTERNS = [
  /* Cloud + payment + VCS providers. `public` marks the publishable shapes. */
  { id: 'aws-access-key', re: /(?:AKIA|ASIA)[0-9A-Z]{16}/g, severity: 'High', kind: 'credential' },
  { id: 'aws-secret-key', re: /(?:aws_secret_access_key|secretAccessKey)\s*[:=]\s*['"]([A-Za-z0-9/+=]{40})['"]/g, severity: 'Critical', kind: 'credential', group: 1 },
  { id: 'stripe-secret', re: /sk_(?:live|test)_[0-9A-Za-z]{20,}/g, severity: 'Critical', kind: 'credential' },
  { id: 'stripe-public', re: /pk_(?:live|test)_[0-9A-Za-z]{20,}/g, severity: 'Low', kind: 'public-by-design' },
  { id: 'google-api-key', re: /AIza[0-9A-Za-z_-]{35}/g, severity: 'Med', kind: 'credential', note: 'A browser Maps key is public-by-design; treat as credential only with an unreferenced server API' },
  { id: 'firebase-api-key', re: /apiKey\s*:\s*['"]AIza[0-9A-Za-z_-]{35}['"]/g, severity: 'Low', kind: 'public-by-design' },
  { id: 'github-token', re: /gh[pousr]_[A-Za-z0-9_]{36,}/g, severity: 'Critical', kind: 'credential' },
  { id: 'gitlab-token', re: /glpat-[A-Za-z0-9_-]{20,}/g, severity: 'Critical', kind: 'credential' },
  { id: 'slack-token', re: /xox[baprs]-[0-9A-Za-z-]{10,}/g, severity: 'High', kind: 'credential' },
  { id: 'slack-webhook', re: /hooks\.slack\.com\/services\/T[0-9A-Z]+\/B[0-9A-Z]+\/[0-9A-Za-z]{20,}/g, severity: 'High', kind: 'credential' },
  { id: 'sendgrid-key', re: /SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}/g, severity: 'Critical', kind: 'credential' },
  { id: 'twilio-key', re: /SK[0-9a-fA-F]{32}/g, severity: 'High', kind: 'credential' },
  { id: 'npm-token', re: /npm_[0-9A-Za-z]{36}/g, severity: 'Critical', kind: 'credential' },
  { id: 'private-key', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----/g, severity: 'Critical', kind: 'credential' },
  { id: 'jwt-signed', re: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, severity: 'Med', kind: 'credential', note: 'A real signed token in a bundle may still be valid; check exp before reporting' },
  { id: 'gcp-service-account', re: /"type"\s*:\s*"service_account"/g, severity: 'Critical', kind: 'credential' },
  { id: 'supabase-service-role', re: /service_role[^A-Za-z0-9]{1,6}eyJ[A-Za-z0-9_-]{20,}/g, severity: 'Critical', kind: 'credential' },
  { id: 'openai-key', re: /sk-(?:proj-)?[A-Za-z0-9_-]{20,}/g, severity: 'Critical', kind: 'credential', note: 'Overlaps the Stripe shape; the sk-proj- prefix disambiguates OpenAI' },
];

const PLACEHOLDER = /example|sample|placeholder|your[-_]?(?:key|token|here)|xxxx+|1234567890|changeme|dummy|fake|redacted|todo|<[^>]+>|\$\{|\{\{/i;

/** Shannon entropy per character, rounded. ~4.0+ is worth a look on a >20 char string. */
function entropy(text) {
  const counts = new Map();
  for (const ch of String(text)) counts.set(ch, (counts.get(ch) || 0) + 1);
  let h = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Random-looking base64/hex runs, minus the JS syntax noise. */
function entropyCandidates(body) {
  const out = [];
  const re = /['"`]([A-Za-z0-9+/=_-]{24,120})['"`]/g;
  let m;
  while ((m = re.exec(body))) {
    const value = m[1];
    if (BOILER.has(value.toLowerCase())) continue;
    /* A path, a class name or a long word is not a secret. Require mixed
       case plus a digit or symbol, and an entropy floor. */
    if (!/[A-Z]/.test(value) || !/[a-z]/.test(value)) continue;
    if (!/[\d+/=_-]/.test(value)) continue;
    if (/^[a-z]+$/i.test(value)) continue;
    const h = entropy(value);
    if (h < 3.6) continue;
    out.push({ value, entropy: h });
  }
  return out;
}

function classify(id, pattern, match, body) {
  const text = String(match);
  if (PLACEHOLDER.test(text)) return { kind: 'placeholder', reason: 'matches a placeholder shape' };
  if (pattern.kind === 'public-by-design') return { kind: 'public-by-design', reason: 'publishable key, public by design' };
  /* A provider shape embedded inside a longer identifier or a URL path is
     usually a fixture, a docs example or a test vector. */
  const around = body.slice(Math.max(0, body.indexOf(text) - 40), body.indexOf(text) + text.length + 40);
  if (/(?:\/test|\/mock|\/fixture|\/docs?\/|readme|\.md)/i.test(around)) {
    return { kind: 'placeholder', reason: 'appears in a docs/test context' };
  }
  return { kind: pattern.kind || 'credential', reason: pattern.note || '' };
}

module.exports = {
  id: 'secret-in-js',
  name: 'Deep secret scan (bundles, maps, lazy chunks)',
  category: 'Recon',
  severity: 'High',
  description:
    'Crawls the page bundle, its source map (sourcesContent), and same-host lazy chunks, then classifies every secret-shaped match as credential, public-by-design, placeholder or entropy-only. Only provider-shaped credentials are reported as confirmed; the rest are logged with the reason, so a secret report does not become the noise that gets ignored.',
  tags: ['secrets', 'javascript', 'sourcemap', 'credentials', 'entropy'],
  params: [
    { name: 'path', label: 'Page path', default: '/', placeholder: '/' },
    { name: 'maxScripts', label: 'Max scripts/chunks', type: 'number', default: 30 },
    { name: 'entropyScan', label: 'Entropy scan', type: 'boolean', default: true, help: 'Look for random strings no provider regex knows' },
    { name: 'minEntropy', label: 'Minimum entropy', type: 'number', default: 3.8, help: '3.6-4.6; higher means fewer, more random candidates' },
  ],

  async run(ctx) {
    const pagePath = String(ctx.params.path || '/');
    const maxScripts = Math.max(1, Math.min(60, Number(ctx.params.maxScripts) || 30));
    const entropyScan = String(ctx.params.entropyScan) !== 'false';
    const minEntropy = Math.max(3.0, Math.min(5.0, Number(ctx.params.minEntropy) || 3.8));

    const page = await ctx.http(pagePath);
    if (!page.ok) { ctx.log(`page failed: ${page.error}`); return; }

    const scripts = util.extractScripts(page.body, page.url);
    /* Lazy chunks: a router usually names them as string literals in the main
       bundle, so the initial page never mentions them. */
    const sources = [{ url: page.url, body: page.body, kind: 'page' }];
    const seen = new Set([page.url]);
    const queue = scripts.slice(0, maxScripts);

    while (queue.length && sources.length <= maxScripts + 1) {
      const script = queue.shift();
      if (seen.has(script)) continue;
      seen.add(script);
      const res = await ctx.http(script);
      if (!res.ok || res.status !== 200) continue;
      sources.push({ url: script, body: res.body, kind: 'bundle' });

      /* Follow the source map for this bundle. */
      const mapRef = /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)/.exec(res.body);
      if (mapRef) {
        let mapUrl;
        try { mapUrl = new URL(mapRef[1], script).toString(); } catch (_) { mapUrl = ''; }
        if (mapUrl && !seen.has(mapUrl)) {
          seen.add(mapUrl);
          const map = await ctx.http(mapUrl);
          if (map.ok && map.status === 200) {
            let parsed = null;
            try { parsed = JSON.parse(map.body); } catch (_) { /* not a map */ }
            if (parsed) {
              if (Array.isArray(parsed.sourcesContent)) {
                const joined = parsed.sourcesContent.filter(Boolean).join('\n/* --- */\n');
                sources.push({ url: mapUrl, body: joined, kind: 'sourcemap' });
                ctx.log(`source map ${new URL(mapUrl).pathname}: ${parsed.sources.length} source(s), ${joined.length} bytes of original source`);
              } else {
                sources.push({ url: mapUrl, body: map.body, kind: 'sourcemap' });
              }
            }
          }
        }
      }

      /* Chunk discovery: string literals that look like script paths. */
      const chunkRe = /['"`]((?:\.\/|\/)?(?:static|assets|js|_next|chunks?)\/[A-Za-z0-9_.\-/]+\.m?js)['"`]/g;
      let m;
      while ((m = chunkRe.exec(res.body))) {
        let chunkUrl;
        try { chunkUrl = new URL(m[1], script).toString(); } catch (_) { continue; }
        if (!seen.has(chunkUrl) && queue.length < maxScripts * 2) queue.push(chunkUrl);
      }
    }
    ctx.log(`scanned ${sources.length} source(s): ${sources.map((s) => s.kind).reduce((acc, k) => { acc[k] = (acc[k] || 0) + 1; return acc; }, {}) && Object.entries(sources.reduce((acc, s) => { acc[s.kind] = (acc[s.kind] || 0) + 1; return acc; }, {})).map(([k, v]) => `${v} ${k}`).join(', ')}`);

    const reported = new Set();
    let confirmed = 0;
    let discarded = 0;

    for (const source of sources) {
      for (const pattern of PATTERNS) {
        pattern.re.lastIndex = 0;
        let match;
        while ((match = pattern.re.exec(source.body))) {
          const value = pattern.group ? match[pattern.group] : match[0];
          if (!value) continue;
          const key = `${pattern.id}:${value}`;
          if (reported.has(key)) continue;
          const verdict = classify(pattern.id, pattern, value, source.body);
          if (verdict.kind !== 'credential') {
            discarded += 1;
            ctx.log(`discard ${pattern.id} (${verdict.kind}) in ${new URL(source.url).pathname}: ${util.redactSecret(value)} — ${verdict.reason}`);
            continue;
          }
          reported.add(key);
          confirmed += 1;
          ctx.finding({
            severity: pattern.severity,
            title: `${pattern.id} exposed in ${new URL(source.url).pathname}${source.kind === 'sourcemap' ? ' (source map)' : ''}`,
            endpoint: source.url,
            param: pattern.id,
            payload: util.redactSecret(value),
            confidence: 'confirmed',
            evidence: {
              type: pattern.id,
              sourceKind: source.kind,
              redacted: util.redactSecret(value),
              length: value.length,
              context: util.snippet(source.body, value, 70),
              note: pattern.note || '',
            },
            remediation: 'Rotate the credential, remove it from the build, and move the call server-side behind a short-lived scoped token.',
          });
          if (confirmed >= 20) break;
        }
        if (confirmed >= 20) break;
      }
      if (confirmed >= 20) break;
    }

    if (entropyScan) {
      const candidates = [];
      for (const source of sources) {
        for (const candidate of entropyCandidates(source.body)) {
          if (candidate.entropy < minEntropy) continue;
          if (PLACEHOLDER.test(candidate.value)) continue;
          candidates.push({ ...candidate, source });
        }
      }
      /* Rank by entropy, cap the output, and report as heuristic: an
         unexplained random string is a lead, not a credential. */
      candidates.sort((a, b) => b.entropy - a.entropy);
      for (const candidate of candidates.slice(0, 10)) {
        const key = `entropy:${candidate.value}`;
        if (reported.has(key)) continue;
        reported.add(key);
        ctx.finding({
          severity: 'Med',
          title: `High-entropy string in ${new URL(candidate.source.url).pathname} (unclassified)`,
          endpoint: candidate.source.url,
          confidence: 'heuristic',
          evidence: {
            redacted: util.redactSecret(candidate.value),
            entropy: Math.round(candidate.entropy * 100) / 100,
            length: candidate.value.length,
            context: util.snippet(candidate.source.body, candidate.value, 60),
            note: 'No provider shape. Check the variable name and the surrounding object before reporting; most of these are build hashes, nonces and crypto salts.',
          },
        });
      }
    }

    ctx.log(`${confirmed} credential-shaped finding(s), ${discarded} discarded (public/placeholder), ${sources.length} source(s)`);
    if (!confirmed && !discarded) ctx.log('clean negative: no secret-shaped string in the scanned surface');
  },
};