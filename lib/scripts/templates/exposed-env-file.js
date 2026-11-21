'use strict';
const util = require('../util');

module.exports = {
  id: 'exposed-env-file',
  name: 'Exposed .env / config secrets',
  category: 'Recon',
  severity: 'High',
  description: 'Requests the credential files a leaked deployment leaves at the web root (.env, .git/config, docker-compose.yml, .aws/credentials). A hit is proven by the file body, never by a 200: a SPA that answers every path with index.html would otherwise look like 40 findings.',
  tags: ['exposure', 'secrets', 'dotenv', 'git'],
  params: [
    { name: 'path', label: 'Base path', default: '/', placeholder: '/', help: 'Where the app is mounted' },
  ],
  async run(ctx) {
    const base = String(ctx.params.path || '/');
    const targets = [
      { file: '.env', proof: /^\s*[A-Z][A-Z0-9_]{2,}\s*=/m, label: 'environment file' },
      { file: '.git/config', proof: /\[core\]|\[remote "origin"\]/i, label: 'git config' },
      { file: 'docker-compose.yml', proof: /^\s*services\s*:/m, label: 'compose file' },
      { file: '.aws/credentials', proof: /\[default\]\s*\n\s*aws_access_key_id/i, label: 'aws credentials' },
      { file: 'config.json', proof: /"(password|secret|api_?key|token)"\s*:/i, label: 'config with secret keys' },
      { file: '.npmrc', proof: /(_authToken|_auth)\s*=/i, label: 'npm token' },
    ];
    /* A control request first: if a random path returns the same body as the
       candidate, the server is answering everything with one page and a match
       means nothing. */
    const controlPath = `${base.replace(/\/$/, '')}/nx-control-${ctx.marker()}`;
    const control = await ctx.http(controlPath);
    const controlBody = control.ok ? String(control.body || '') : '';
    /* The fabricated path IS the control: it proves the host answers 404 (or a
       distinct page) for paths that do not exist, so a 200 with a real file
       shape is an exposure rather than the SPA catch-all. Recorded explicitly -
       ran here for a while without ever being named, so findings carried a null
       control_ref and had to be re-verified by hand. */
    if (typeof ctx.control === 'function') ctx.control('control:fabricated-path-shape');

    for (const target of targets) {
      const url = `${base.replace(/\/$/, '')}/${target.file}`;
      const res = await ctx.http(url);
      if (!res.ok) { ctx.log(`${target.file}: ${res.error}`); continue; }
      if (res.status !== 200) { ctx.log(`${target.file}: ${res.status}`); continue; }
      const body = String(res.body || '');
      if (!target.proof.test(body)) { ctx.log(`${target.file}: 200 but no ${target.label} shape`); continue; }
      if (controlBody && body === controlBody) {
        ctx.log(`${target.file}: body is identical to a random path — catch-all page, not a file`);
        continue;
      }
      const lines = body.split('\n').filter((line) => target.proof.test(line) || /^\s*[A-Za-z_]+=/.test(line));
      ctx.finding({
        severity: 'High',
        title: `Exposed ${target.label} at /${target.file}`,
        endpoint: res.url,
        confidence: 'confirmed',
        evidence: {
          status: res.status,
          contentType: util.header(res, 'content-type'),
          matchedLines: lines.slice(0, 5).map((line) => util.redactSecret(line.trim()).slice(0, 160)),
          controlDiffers: Boolean(controlBody) && body !== controlBody,
        },
      });
      return;
    }
  },
};