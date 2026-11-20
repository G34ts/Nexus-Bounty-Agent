'use strict';

module.exports = {
  id: 'ssti',
  name: 'Server-side template injection',
  category: 'Injection',
  severity: 'Critical',
  proofVersion: 2,
  description: 'Sends arithmetic expressions in the syntax of the common template engines. A response containing the evaluated result proves the input reached the template compiler, which is usually a direct path to RCE.',
  tags: ['ssti', 'template', 'rce'],
  params: [
    { name: 'path', label: 'Endpoint path', default: '/ssti', placeholder: '/greet' },
    { name: 'param', label: 'Parameter', default: 'name', placeholder: 'name' },
  ],
  async run(ctx) {
      const path = String(ctx.params.path || '/ssti');
      const param = String(ctx.params.param || 'name');

      const send = async (value) => {
        const url = `${path}${path.includes('?') ? '&' : '?'}${encodeURIComponent(param)}=${encodeURIComponent(value)}`;
        return ctx.http(url);
      };

      /* Random factors, not the textbook 1337*7. A fixed product like 9359 is
         page furniture on a real site - a price, an order id, a byte count - and
         matching it proves nothing. Two random four-digit factors give a product
         that is vanishingly unlikely to pre-exist, and the baseline check below
         confirms it does not. */
      const a = 1000 + Math.floor(Math.random() * 8000);
      const b = 1000 + Math.floor(Math.random() * 8000);
      const expected = String(a * b);

      /* Negative control: the product must be absent before any expression is
         sent. Without this, a page that already contains the number reads as
         template evaluation. */
      const base = await send('nexus');
      if (!base.ok) { ctx.log(`baseline request failed: ${base.error}`); return; }
      if (typeof ctx.control === 'function') ctx.control('control:product-absent-from-baseline');
      if (String(base.body || '').includes(expected)) {
        ctx.log(`the product ${expected} is already in the baseline response; it cannot serve as proof`);
        return;
      }
      ctx.log(`baseline -> ${base.status}, ${a}*${b}=${expected} absent`);

      const payloads = [
        { engine: 'twig/jinja', payload: `{{${a}*${b}}}` },
        { engine: 'freemarker', payload: `\${${a}*${b}}` },
        { engine: 'erb', payload: `<%= ${a}*${b} %>` },
        { engine: 'ruby', payload: `#{${a}*${b}}` },
        { engine: 'thymeleaf', payload: `*{${a}*${b}}` },
        { engine: 'smarty', payload: `{${a}*${b}}` },
        { engine: 'velocity', payload: `#set($x=${a}*${b})$x` },
      ];
      for (const test of payloads) {
        const res = await send(test.payload);
        if (!res.ok) { ctx.log(`${test.engine}: ${res.error}`); continue; }
        const body = String(res.body || '');
        const hit = body.includes(expected);
        ctx.log(`${test.engine} ${test.payload} → ${res.status} evaluated=${hit}`);
        if (!hit) continue;
        /* A reflection of the expression itself is not evaluation: the request
           text contains the factors, never the product, so a hit here means the
           engine computed it. Record that reasoning as the evidence. */
        ctx.finding({
          severity: 'Critical',
          title: `SSTI in "${param}" (${test.engine})`,
          endpoint: res.url,
          param,
          payload: test.payload,
          confidence: 'confirmed',
          evidence: {
            engine: test.engine,
            status: res.status,
            computation: { expression: `${a}*${b}`, result: expected, inRequest: false },
            control: { value: 'nexus', status: base.status, productPresent: false },
            sample: body.slice(0, 500),
          },
        });
        return;
      }
      ctx.log('no engine evaluated the expression; the parameter is not template-compiled (not a negative for other classes)');
    },
};
