'use strict';

module.exports = {
  id: 'ssti',
  name: 'Server-side template injection',
  category: 'Injection',
  severity: 'Critical',
  description: 'Sends arithmetic expressions in the syntax of the common template engines. A response containing the evaluated result proves the input reached the template compiler, which is usually a direct path to RCE.',
  tags: ['ssti', 'template', 'rce'],
  params: [
    { name: 'path', label: 'Endpoint path', default: '/ssti', placeholder: '/greet' },
    { name: 'param', label: 'Parameter', default: 'name', placeholder: 'name' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/ssti');
    const param = String(ctx.params.param || 'name');
    const payloads = [
      { engine: 'twig/jinja', payload: '{{1337*7}}' },
      { engine: 'freemarker', payload: '${1337*7}' },
      { engine: 'erb', payload: '<%= 1337*7 %>' },
      { engine: 'ruby', payload: '#{1337*7}' },
      { engine: 'thymeleaf', payload: '*{1337*7}' },
    ];
    for (const test of payloads) {
      const url = `${path}${path.includes('?') ? '&' : '?'}${encodeURIComponent(param)}=${encodeURIComponent(test.payload)}`;
      const res = await ctx.http(url);
      if (!res.ok) { ctx.log(`${test.engine}: ${res.error}`); continue; }
      const hit = String(res.body || '').includes('9359');
      ctx.log(`${test.engine} ${test.payload} → ${res.status} evaluated=${hit}`);
      if (!hit) continue;
      ctx.finding({
        severity: 'Critical',
        title: `SSTI in "${param}" (${test.engine})`,
        endpoint: res.url,
        param,
        payload: test.payload,
        confidence: 'confirmed',
        evidence: { engine: test.engine, status: res.status, expected: '9359', sample: String(res.body).slice(0, 500) },
      });
      return;
    }
  },
};
