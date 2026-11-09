'use strict';
const util = require('../util');

module.exports = {
  id: 'source-map-exposure',
  name: 'JavaScript source map exposed',
  category: 'Recon',
  severity: 'Low',
  description: 'Finds production JavaScript bundles that ship a sourceMappingURL and a readable .map file. The map often contains the original TypeScript or framework source, internal API paths and occasionally secrets.',
  tags: ['javascript', 'sourcemap', 'exposure'],
  params: [
    { name: 'path', label: 'Page path', default: '/', placeholder: '/' },
    { name: 'maxScripts', label: 'Max scripts', type: 'number', default: 20 },
  ],
  async run(ctx) {
    const page = await ctx.http(ctx.params.path);
    if (!page.ok) { ctx.log(`page failed: ${page.error}`); return; }
    const scripts = util.extractScripts(page.body, page.url).slice(0, Math.max(1, Number(ctx.params.maxScripts) || 20));
    ctx.log(`found ${scripts.length} same-host script(s)`);
    let hits = 0;
    for (const script of scripts) {
      const js = await ctx.http(script);
      if (!js.ok || js.status !== 200) continue;
      const ref = /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)/.exec(js.body);
      const candidates = [];
      if (ref) candidates.push(new URL(ref[1], script).toString());
      candidates.push(`${script.replace(/\?.*$/, '')}.map`);
      for (const candidate of [...new Set(candidates)]) {
        const map = await ctx.http(candidate);
        if (!map.ok || map.status !== 200) continue;
        let parsed;
        try { parsed = JSON.parse(map.body); } catch (_) { continue; }
        if (!Array.isArray(parsed.sources)) continue;
        hits += 1;
        ctx.finding({
          severity: parsed.sourcesContent ? 'Med' : 'Low',
          title: `Source map exposed: ${new URL(candidate).pathname}`,
          endpoint: candidate,
          confidence: 'confirmed',
          evidence: {
            bundle: script,
            sources: parsed.sources.slice(0, 20),
            sourcesContent: Boolean(parsed.sourcesContent),
            bytes: map.body.length,
          },
        });
        break;
      }
    }
    ctx.log(`${hits} readable source map(s)`);
  },
};
