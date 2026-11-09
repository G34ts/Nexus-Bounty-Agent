'use strict';

module.exports = {
  id: 'idor-numeric',
  name: 'IDOR on numeric object IDs',
  category: 'Access control',
  severity: 'High',
  description: 'Requests your own object and a neighbouring ID with the same token. If the second object is returned with someone else data, the endpoint is missing an ownership check. This is a two-account test in production; the template uses one token and a guessed ID.',
  tags: ['idor', 'access-control', 'api'],
  params: [
    { name: 'path', label: 'Object path', default: '/api/reports/', placeholder: '/api/invoices/' },
    { name: 'id', label: 'Your ID', default: '1' },
    { name: 'otherId', label: 'Other ID', default: '3' },
    { name: 'auth', label: 'Authorization header', default: 'Bearer alice-lab', help: 'Token for the first account' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/api/reports/');
    const id = String(ctx.params.id || '1');
    const otherId = String(ctx.params.otherId || '3');
    const auth = String(ctx.params.auth || '');
    const headers = auth ? { Authorization: auth } : {};
    const own = await ctx.http(`${path}${id}`, { headers });
    const other = await ctx.http(`${path}${otherId}`, { headers });
    if (!own.ok || !other.ok) { ctx.log('one of the requests failed'); return; }
    ctx.log(`own ${id} → ${own.status}, other ${otherId} → ${other.status}`);
    if (own.status !== 200 || other.status !== 200) return;
    if (String(own.body || '') === String(other.body || '')) {
      ctx.log('responses are identical; no object separation to prove');
      return;
    }
    ctx.finding({
      severity: 'High',
      title: `IDOR: object ${otherId} readable with the ${id} token`,
      endpoint: other.url,
      confidence: 'likely',
      evidence: { ownStatus: own.status, otherStatus: other.status, ownSample: own.body.slice(0, 250), otherSample: other.body.slice(0, 250) },
    });
  },
};
