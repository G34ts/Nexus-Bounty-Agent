'use strict';

module.exports = {
  id: 'sqli-boolean',
  name: 'SQL injection (boolean differential)',
  category: 'Injection',
  severity: 'High',
  description: 'Compares the response to a true predicate and a false predicate against a baseline. A stable baseline, a true branch that matches it, and a false branch that changes shape is the signature of blind boolean SQL injection even when no error is shown.',
  tags: ['sqli', 'blind', 'boolean'],
  params: [
    { name: 'path', label: 'Endpoint path', default: '/sqli', placeholder: '/product' },
    { name: 'param', label: 'Parameter', default: 'id' },
    { name: 'value', label: 'Base value', default: '1' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/sqli');
    const param = String(ctx.params.param || 'id');
    const value = String(ctx.params.value || '1');
    const get = async (suffix) => {
      const url = `${path}${path.includes('?') ? '&' : '?'}${encodeURIComponent(param)}=${encodeURIComponent(value + suffix)}`;
      return ctx.http(url);
    };
    const baseline = await get('');
    if (typeof ctx.control === 'function') ctx.control(`baseline:${param}`);
    const truthy = await get(' AND 1=1');
    const falsy = await get(' AND 1=2');
    if (!baseline.ok || !truthy.ok || !falsy.ok) { ctx.log('one of the probes failed'); return; }
    const len = (res) => String(res.body || '').length;
    const baseLen = len(baseline);
    const trueLen = len(truthy);
    const falseLen = len(falsy);
    const trueDelta = Math.abs(trueLen - baseLen) / Math.max(1, baseLen);
    const falseDelta = Math.abs(falseLen - trueLen) / Math.max(1, trueLen);
    ctx.log(`baseline=${baseLen} true=${trueLen} false=${falseLen} trueDelta=${(trueDelta * 100).toFixed(1)}% falseDelta=${(falseDelta * 100).toFixed(1)}%`);
    if (trueDelta > 0.15 || falseDelta < 0.15) return;
    ctx.finding({
      severity: 'High',
      title: `Boolean-based SQL injection in "${param}"`,
      endpoint: truthy.url,
      param,
      payload: `${value} AND 1=1 / ${value} AND 1=2`,
      confidence: 'likely',
      evidence: { baseLen, trueLen, falseLen, trueDelta, falseDelta, baselineSample: String(baseline.body || '').slice(0, 300) },
    });
  },
};
