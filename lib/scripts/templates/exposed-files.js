'use strict';
const util = require('../util');

const DEFAULT_PATHS = [
  '/.git/HEAD', '/.env', '/.svn/entries', '/.DS_Store',
  '/server-status', '/phpinfo.php', '/web.config',
  '/.aws/credentials', '/config.php.bak', '/backup.zip', '/db.sql',
];

module.exports = {
  id: 'exposed-files',
  name: 'Exposed repository and secret files',
  category: 'Recon',
  severity: 'High',
  description: 'Probes for source-control metadata, dotenv files, cloud credentials, server-status pages and common backups. A readable .git/HEAD or .env is usually a high-severity finding because it leaks source or secrets, not just a path.',
  tags: ['exposure', 'git', 'env', 'backup'],
  params: [
    { name: 'paths', label: 'Extra paths (one per line)', type: 'textarea', default: '', placeholder: '/.git/config\n/backup.tar.gz', help: 'Optional additional paths' },
  ],
  async run(ctx) {
    const extra = String(ctx.params.paths || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    const paths = [...new Set([...DEFAULT_PATHS, ...extra])].slice(0, 30);
    let hits = 0;
    for (const path of paths) {
      const res = await ctx.http(path);
      if (!res.ok || res.status !== 200) { ctx.log(`${path} → ${res.status || res.error}`); continue; }
      const body = String(res.body || '');
      const type = util.header(res, 'content-type');
      let severity = 'Med';
      let title = '';
      if (/^\/\.git\/HEAD/i.test(path) && /^ref:\s+refs\//m.test(body)) { severity = 'High'; title = 'Git metadata exposed (.git/HEAD)'; }
      else if (/^\/\.env/i.test(path) && /(^|\n)[A-Z0-9_]{2,}=/m.test(body) && !/<html/i.test(body)) { severity = 'High'; title = 'Environment file exposed (.env)'; }
      else if (/\.aws\/credentials/i.test(path) && /aws_access_key_id/i.test(body)) { severity = 'High'; title = 'AWS credentials file exposed'; }
      else if (/web\.config/i.test(path) && /<configuration/i.test(body)) { severity = 'Med'; title = 'IIS web.config exposed'; }
      else if (/server-status/i.test(path) && /Apache Server Status/i.test(body)) { severity = 'Med'; title = 'Apache server-status exposed'; }
      else if (/phpinfo/i.test(path) && /phpinfo\(\)/i.test(body)) { severity = 'Med'; title = 'phpinfo() exposed'; }
      else if (/\.DS_Store/i.test(path) && /Bud1/.test(body)) { severity = 'Low'; title = '.DS_Store exposed'; }
      else if (/\.(zip|tar|gz|sql|bak)$/i.test(path) && !/text\/html/i.test(type)) { severity = 'Med'; title = `Backup file exposed (${path})`; }
      else continue;
      hits += 1;
      ctx.finding({
        severity, title, endpoint: res.url, confidence: 'confirmed',
        evidence: { path, status: res.status, contentType: type, sample: util.snippet(body, '', 120) },
      });
    }
    ctx.log(`checked ${paths.length} path(s), ${hits} hit(s)`);
  },
};
