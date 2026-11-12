'use strict';
const util = require('../util');

module.exports = {
  id: 'cookie-attribute-audit',
  name: 'Session cookie missing security attributes',
  category: 'Browser',
  severity: 'Med',
  description: 'Reads Set-Cookie and reports a session cookie without Secure, HttpOnly or SameSite. A session cookie without HttpOnly is readable by any XSS; without Secure it travels over plaintext. Scored Med because it is a real weakness that needs a second primitive to become exploitable.',
  tags: ['cookies', 'session', 'hardening'],
  params: [
    { name: 'path', label: 'Path', default: '/', placeholder: '/' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/');
    const res = await ctx.http(path);
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }

    /* node folds repeated Set-Cookie into one comma-joined string, which is
       ambiguous because Expires also contains commas. Split on the attribute
       boundary instead: a new cookie starts at `name=`. */
    const raw = String(res.headers?.['set-cookie'] || '');
    if (!raw) { ctx.log('no Set-Cookie on this response'); return; }
    const cookies = raw.split(/,(?=\s*[A-Za-z0-9_\-]+=)/).map((part) => part.trim()).filter(Boolean);
    const weak = [];
    for (const cookie of cookies) {
      const name = cookie.split('=')[0].trim();
      if (!name) continue;
      const lower = cookie.toLowerCase();
      const missing = [];
      if (!/;\s*secure/.test(lower)) missing.push('Secure');
      if (!/;\s*httponly/.test(lower)) missing.push('HttpOnly');
      if (!/;\s*samesite/.test(lower)) missing.push('SameSite');
      ctx.log(`${name}: ${missing.length ? `missing ${missing.join(', ')}` : 'attributes ok'}`);
      if (missing.length) weak.push({ name, missing, sample: cookie.slice(0, 200) });
    }
    if (!weak.length) return;
    ctx.finding({
      severity: 'Med',
      title: `Cookie missing security attributes: ${weak.map((row) => row.name).join(', ')}`,
      endpoint: res.url,
      confidence: 'confirmed',
      evidence: {
        status: res.status,
        cookies: weak.map((row) => ({ name: row.name, missing: row.missing, attributes: row.sample })),
        note: 'a session cookie without HttpOnly is readable by any XSS on the origin',
      },
    });
  },
};