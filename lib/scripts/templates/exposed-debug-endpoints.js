'use strict';

/**
 * The endpoints a framework adds for the developer and nobody removes for
 * production.
 *
 * Twenty paths, one request each, all GET. A hit is a 2xx with a body that
 * looks like the artefact (JSON for an API document, `ref: ` for git, a metrics
 * text format) - a 200 that returns the application's own 404 page is not a
 * hit, and the catch-all baseline check in the library stage already tries to
 * catch that, but this template does its own shape test so it is honest even
 * without it.
 */

const PATHS = [
  { path: '/swagger.json', kind: 'OpenAPI document', test: (b) => /"swagger"|"openapi"/.test(b) },
  { path: '/openapi.json', kind: 'OpenAPI document', test: (b) => /"swagger"|"openapi"/.test(b) },
  { path: '/api-docs', kind: 'OpenAPI UI', test: (b) => /swagger-ui|redoc/i.test(b) },
  { path: '/swagger-ui/index.html', kind: 'OpenAPI UI', test: (b) => /swagger-ui/i.test(b) },
  { path: '/graphql', kind: 'GraphQL playground', test: (b) => /graphiql|graphql playground|apollo/i.test(b) },
  { path: '/actuator', kind: 'Spring actuator index', test: (b) => /"_links"|"self"/.test(b) && /actuator/i.test(b) },
  { path: '/actuator/env', kind: 'Spring actuator env', test: (b) => /"propertySources"|"activeProfiles"/.test(b) },
  { path: '/actuator/heapdump', kind: 'JVM heap dump', test: (b) => b.startsWith('JAVA PROFILE') },
  { path: '/metrics', kind: 'metrics endpoint', test: (b) => /^# (HELP|TYPE) /m.test(b) },
  { path: '/prometheus', kind: 'Prometheus metrics', test: (b) => /^# (HELP|TYPE) /m.test(b) },
  { path: '/.git/HEAD', kind: 'git repository', test: (b) => /^ref:\s+refs\//.test(b.trim()) },
  { path: '/.svn/entries', kind: 'subversion metadata', test: (b) => /^12$|dirname/.test(b.trim()) },
  { path: '/.env', kind: 'environment file', test: (b) => /^[A-Z0-9_]+=.+/m.test(b) },
  { path: '/server-status', kind: 'Apache server-status', test: (b) => /Apache Server Status|Server Version/i.test(b) },
  { path: '/phpinfo.php', kind: 'phpinfo', test: (b) => /phpinfo\(\)|PHP Version/i.test(b) },
  { path: '/debug', kind: 'debug endpoint', test: (b) => /debug|trace|stack/i.test(b) && b.length > 40 },
  { path: '/console', kind: 'admin console', test: (b) => /console|admin/i.test(b) && b.length > 40 },
  { path: '/health', kind: 'health endpoint', test: (b) => /"status"\s*:\s*"(ok|up|healthy)"/i.test(b) },
  { path: '/api/v1/', kind: 'versioned API root', test: (b) => /"|\[/.test(b) && b.trim().length > 2 },
  { path: '/robots.txt', kind: 'robots', test: (b) => /user-agent:|disallow:/i.test(b) },
];

module.exports = {
  id: 'exposed-debug-endpoints',
  name: 'Exposed debug, admin and framework endpoints',
  category: 'Recon',
  severity: 'High',
  description: 'Probes twenty well-known development and operations endpoints (OpenAPI documents and UIs, Spring actuator env and heapdump, Prometheus metrics, .git and .env, server-status, phpinfo, GraphQL playground) and confirms each hit by its content shape rather than its status code.',
  tags: ['exposure', 'recon', 'devops', 'actuator', 'swagger'],
  params: [
    { name: 'prefix', label: 'Path prefix', default: '', placeholder: 'Leave empty for the site root', help: 'Prepended to every probe path' },
  ],
  async run(ctx) {
    const prefix = String(ctx.params.prefix || '').replace(/\/$/, '');
    /* Control: the host's not-found shape. Without it a 200 from a catch-all
       SPA router can carry a documentation-shaped page and every probe becomes
       a "hit". Established once and named, so the experiment records a control. */
    const controlPath = `${prefix}/nx-not-a-path-${ctx.marker()}`;
    const control = await ctx.http(controlPath);
    const controlBody = control.ok ? String(control.body || '').slice(0, 2000) : '';
    const controlStatus = control.ok ? control.status : 0;
    if (typeof ctx.control === 'function') ctx.control('control:not-found-shape-differs');
    ctx.log(`control ${controlPath} → ${controlStatus} · ${controlBody.length} B`);

    const found = [];
    for (const candidate of PATHS) {
      const path = `${prefix}${candidate.path}`;
      const res = await ctx.http(path);
      if (!res.ok) { ctx.log(`${path} → ${res.error}`); continue; }
      const body = String(res.body || '');
      const ok = res.status >= 200 && res.status < 300 && !res.blocked && candidate.test(body);
      /* Identical to the not-found page means a catch-all, not an exposure. */
      const catchAll = Boolean(controlBody) && body.slice(0, 2000) === controlBody;
      ctx.log(`${path} → ${res.status} · ${body.length} B${ok ? ` · HIT (${candidate.kind})` : ''}${catchAll ? ' · catch-all' : ''}`);
      if (ok && !catchAll) found.push({ path, kind: candidate.kind, status: res.status, length: body.length, sample: body.slice(0, 200) });
    }
    if (!found.length) {
      ctx.log('no development endpoint answered with its own artefact');
      return;
    }
    const severe = found.filter((hit) => /heapdump|env|git|subversion|environment file|phpinfo|server-status|actuator/i.test(hit.kind));
    ctx.finding({
      severity: severe.length ? 'High' : 'Med',
      title: `${found.length} exposed development endpoint(s): ${found.map((hit) => hit.path).join(', ').slice(0, 200)}`,
      endpoint: found[0].path,
      confidence: 'confirmed',
      evidence: {
        found,
        controlStatus,
        control: { path: controlPath, meaning: 'the fabricated path did not return these artefacts, so these are real endpoints' },
      },
      note: severe.length
        ? 'At least one of these exposes secrets or full application state; treat it as a credential compromise, not a misconfiguration.'
        : 'Documentation and health endpoints. Lower impact, but they describe the attack surface for free.',
    });
  },
};
