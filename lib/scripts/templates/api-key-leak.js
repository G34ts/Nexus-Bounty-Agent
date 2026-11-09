'use strict';
const util = require('../util');

const PATTERNS = [
  { id: 'aws-access-key', re: /AKIA[0-9A-Z]{16}/g, severity: 'High' },
  { id: 'google-api-key', re: /AIza[0-9A-Za-z_-]{35}/g, severity: 'High' },
  { id: 'slack-token', re: /xox[baprs]-[0-9A-Za-z-]{10,}/g, severity: 'High' },
  { id: 'stripe-secret', re: /sk_live_[0-9A-Za-z]{20,}/g, severity: 'Critical' },
  { id: 'github-token', re: /gh[pousr]_[A-Za-z0-9_]{36,}/g, severity: 'High' },
  { id: 'private-key', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, severity: 'Critical' },
];

module.exports = {
  id: 'api-key-leak',
  name: 'API key in client-side JavaScript',
  category: 'Recon',
  severity: 'High',
  description: 'Fetches the page and its same-host bundles, then matches known credential shapes (AWS, Google, Slack, Stripe, GitHub, private keys). The evidence is redacted; the finding tells you where to look without copying the secret into a report by accident.',
  tags: ['secrets', 'javascript', 'credentials'],
  params: [
    { name: 'path', label: 'Page path', default: '/', placeholder: '/' },
    { name: 'maxScripts', label: 'Max scripts', type: 'number', default: 25 },
  ],
  async run(ctx) {
    const page = await ctx.http(ctx.params.path);
    if (!page.ok) { ctx.log(`page failed: ${page.error}`); return; }
    const scripts = util.extractScripts(page.body, page.url).slice(0, Math.max(1, Number(ctx.params.maxScripts) || 25));
    const sources = [{ url: page.url, body: page.body }, ...[]];
    for (const script of scripts) {
      const res = await ctx.http(script);
      if (res.ok && res.status === 200) sources.push({ url: script, body: res.body });
    }
    ctx.log(`scanned ${sources.length} source(s)`);
    let hits = 0;
    for (const source of sources) {
      for (const pattern of PATTERNS) {
        pattern.re.lastIndex = 0;
        let match;
        while ((match = pattern.re.exec(source.body))) {
          hits += 1;
          ctx.finding({
            severity: pattern.severity,
            title: `${pattern.id} exposed in ${new URL(source.url).pathname}`,
            endpoint: source.url,
            confidence: 'confirmed',
            evidence: {
              type: pattern.id,
              match: util.redactSecret(match[0]),
              context: util.snippet(source.body, match[0], 80),
            },
          });
          if (hits >= 25) break;
        }
        if (hits >= 25) break;
      }
      if (hits >= 25) break;
    }
    ctx.log(`${hits} credential-shaped match(es)`);
  },
};
