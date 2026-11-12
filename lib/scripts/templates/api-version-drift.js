'use strict';
const util = require('../util');

module.exports = {
  id: 'api-version-drift',
  name: 'API version drift (older version still served)',
  category: 'API',
  severity: 'Med',
  description: 'Walks the version prefixes on one endpoint and reports a version that answers while a newer one also does. Old API versions routinely predate the authorisation fix that landed on the current one; this finds the surface, it does not prove the bypass.',
  tags: ['api', 'versioning', 'access-control'],
  params: [
    { name: 'path', label: 'Path after the version', default: '/users/me', placeholder: '/users/me' },
    { name: 'versions', label: 'Version prefixes', default: '/v1,/v2,/v3,/api/v1,/api/v2', help: 'Comma-separated' },
  ],
  async run(ctx) {
    const tail = String(ctx.params.path || '/users/me');
    const versions = String(ctx.params.versions || '/v1,/v2,/v3')
      .split(',').map((part) => part.trim()).filter(Boolean);

    const answered = [];
    for (const version of versions) {
      const url = `${version.replace(/\/$/, '')}${tail}`;
      const res = await ctx.http(url);
      if (!res.ok) { ctx.log(`${version}: ${res.error}`); continue; }
      const body = String(res.body || '');
      const jsonish = /^\s*[[{]/.test(body);
      const isAuthError = res.status === 401 || res.status === 403;
      ctx.log(`${version}${tail} → ${res.status}${jsonish ? ' · json' : ''}`);
      if (res.status === 200 && jsonish) answered.push({ version, status: res.status, size: body.length });
    }

    if (answered.length < 2) {
      ctx.log(`${answered.length} version(s) answered; nothing to compare`);
      return;
    }
    /* More than one live version is the finding: the older one is the surface
       an authorisation fix usually misses. */
    ctx.finding({
      severity: 'Med',
      title: `${answered.length} API versions answer the same endpoint`,
      endpoint: `${ctx.base.origin}${answered[0].version}${tail}`,
      confidence: 'confirmed',
      evidence: {
        versions: answered,
        note: 'test the oldest version against the same authorisation checks as the newest; drift is where the bypass lives',
      },
    });
  },
};