'use strict';
const util = require('../util');

module.exports = {
  id: 'sqli-error',
  name: 'SQL injection (error-based)',
  category: 'Injection',
  severity: 'Critical',
  proofVersion: 2,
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

      const send = async (payload) => {
        const url = `${path}${path.includes('?') ? '&' : '?'}${encodeURIComponent(param)}=${encodeURIComponent(payload)}`;
        return ctx.http(url);
      };

      /* Negative control: a broken application prints a database error on every
         request, including a benign one. Without this baseline the template
         reports Critical SQLi on a site that is simply down, and the "proof" is
         an error string the payload never caused. */
      const base = await send(value);
      if (!base.ok) { ctx.log(`baseline request failed: ${base.error}`); return; }
      const baseError = util.dbError(base.body);
      if (typeof ctx.control === 'function') ctx.control('control:no-db-error-on-benign-value');
      if (baseError) {
        ctx.log(`the benign value already produces a database error (${baseError}); the application is erroring on its own, so an error string cannot prove injection`);
        return;
      }
      ctx.log(`baseline ${value} -> ${base.status}, no database error`);

      const payloads = [`${value}'`, `${value}"`, `${value}')`, `${value}'--`, `${value} AND 1=1--`];
      for (const payload of payloads) {
        const res = await send(payload);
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
          evidence: {
            status: res.status,
            dbError: error,
            control: { value, status: base.status, dbError: null, meaning: 'the error appears only when the quoting is broken' },
            sample: util.snippet(res.body, error, 160),
          },
        });
        return;
      }
    },
};
