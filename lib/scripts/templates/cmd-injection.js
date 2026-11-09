'use strict';

module.exports = {
  id: 'cmd-injection',
  name: 'OS command injection',
  category: 'Injection',
  severity: 'Critical',
  description: 'Appends shell separators to a parameter and looks for a unique marker echoed back. A reflected marker is proof the shell parsed the value; the template never runs a destructive command.',
  tags: ['rce', 'command-injection', 'shell'],
  intrusive: true,
  params: [
    { name: 'path', label: 'Endpoint path', default: '/ping', placeholder: '/ping' },
    { name: 'param', label: 'Parameter', default: 'host', placeholder: 'host' },
    { name: 'value', label: 'Base value', default: '127.0.0.1' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/ping');
    const param = String(ctx.params.param || 'host');
    const value = String(ctx.params.value || '127.0.0.1');
    const marker = ctx.marker('cmd');
    const payloads = [
      `${value}; echo ${marker}`,
      `${value} && echo ${marker}`,
      `${value} | echo ${marker}`,
      `${value} $(echo ${marker})`,
      `${value} \`echo ${marker}\``,
      `${value}%0aecho ${marker}`,
    ];
    for (const payload of payloads) {
      const url = `${path}${path.includes('?') ? '&' : '?'}${encodeURIComponent(param)}=${encodeURIComponent(payload)}`;
      const res = await ctx.http(url);
      if (!res.ok) { ctx.log(`${payload}: ${res.error}`); continue; }
      const hit = String(res.body || '').includes(marker);
      ctx.log(`${payload} → ${res.status} marker=${hit}`);
      if (!hit) continue;
      ctx.finding({
        severity: 'Critical',
        title: `OS command injection in "${param}"`,
        endpoint: res.url,
        param,
        payload,
        confidence: 'confirmed',
        evidence: { status: res.status, marker, sample: String(res.body).slice(0, 500) },
      });
      return;
    }
  },
};
