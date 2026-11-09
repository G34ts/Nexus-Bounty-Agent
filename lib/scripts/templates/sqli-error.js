'use strict';
const util = require('../util');

module.exports = {
  id: 'sqli-error',
  name: 'SQL injection (error-based)',
  category: 'Injection',
  severity: 'Critical',
  description: 'Breaks the quoting around a parameter and looks for a database error in the response. An error string is the cheapest proof of injection; the finding records the exact payload and the DB banner fragment so it can be reproduced in Burp.',
  tags: ['sqli', 'database', 'error'],
  params: [
    { name: 'path', label: 'Endpoint path', default: '/sqli', placeholder: '/product' },
    { name: 'param', label: 'Parameter', default: 'id', placeholder: 'id' },
    { name: 'value', label: 'Base value', default: '1' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/sqli');
    const param = String(ctx.params.param || 'id');
    const value = String(ctx.params.value || '1');
    const payloads = [`${value}'`, `${value}"`, `${value}')`, `${value}'--`, `${value} AND 1=1--`];
    for (const payload of payloads) {
      const url = `${path}${path.includes('?') ? '&' : '?'}${encodeURIComponent(param)}=${encodeURIComponent(payload)}`;
      const res = await ctx.http(url);
      if (!res.ok) { ctx.log(`${payload}: ${res.error}`); continue; }
      const error = util.dbError(res.body);
      ctx.log(`${payload} → ${res.status}${error ? ` · ${error}` : ''}`);
      if (!error) continue;
      ctx.finding({
        severity: 'Critical',
        title: `Error-based SQL injection in "${param}"`,
        endpoint: res.url,
        param,
        payload,
        confidence: 'confirmed',
        evidence: { status: res.status, dbError: error, sample: util.snippet(res.body, error, 160) },
      });
      return;
    }
  },
};
