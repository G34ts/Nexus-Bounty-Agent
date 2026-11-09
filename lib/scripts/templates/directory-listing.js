'use strict';

const DEFAULT_PATHS = ['/uploads/', '/backup/', '/files/', '/images/', '/logs/', '/tmp/', '/static/'];

module.exports = {
  id: 'directory-listing',
  name: 'Directory listing enabled',
  category: 'Recon',
  severity: 'Low',
  description: 'Checks common upload, backup and log directories for automatic indexing. Listings are low severity on their own, but they expose filenames that feed higher-impact paths (backups, exports, private uploads).',
  tags: ['exposure', 'listing'],
  params: [
    { name: 'paths', label: 'Paths (one per line)', type: 'textarea', default: DEFAULT_PATHS.join('\n'), help: 'Directories to test' },
  ],
  async run(ctx) {
    const paths = String(ctx.params.paths || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean).slice(0, 20);
    let hits = 0;
    for (const path of paths) {
      const res = await ctx.http(path);
      if (!res.ok || res.status !== 200) continue;
      const body = String(res.body || '');
      if (/<title>\s*Index of\s+/i.test(body) || /Directory listing for/i.test(body) || /\[To Parent Directory\]/i.test(body)) {
        hits += 1;
        ctx.finding({
          severity: 'Low',
          title: `Directory listing enabled: ${path}`,
          endpoint: res.url,
          confidence: 'confirmed',
          evidence: { path, status: res.status, sample: body.slice(0, 500) },
        });
      }
    }
    ctx.log(`checked ${paths.length} director(ies), ${hits} listing(s)`);
  },
};
