'use strict';

/**
 * The read that must not work: another account's basket.
 *
 * Juice Shop's basket endpoint is the canonical shape - `/rest/basket/{id}`
 * keyed by a small integer - and so is every "view invoice" route that increments
 * an id. The template asks for three ids and reports only when the neighbours
 * answer 2xx with a body that differs from the requested one and from an error.
 *
 * It does not guess whether the content belongs to someone else: it records the
 * three bodies, their lengths and the ids so the operator can confirm. That is
 * the difference between a lead and a fabricated finding.
 */

module.exports = {
  id: 'basket-idor',
  name: 'Object-level authorisation (basket / invoice id)',
  category: 'Access control',
  severity: 'High',
  description: 'Requests a numeric object id and its two neighbours (a template path such as /rest/basket/{id}), then reports when a neighbouring id answers 2xx with different content. The three bodies are recorded so cross-account ownership can be confirmed, not assumed.',
  tags: ['idor', 'bola', 'basket', 'access-control'],
  params: [
    { name: 'pathTemplate', label: 'Path template', default: '/rest/basket/{id}', help: 'Use {id} where the identifier goes' },
    { name: 'id', label: 'Object id', type: 'number', default: 1 },
  ],
  async run(ctx) {
    const template = String(ctx.params.pathTemplate || '/rest/basket/{id}');
    const id = Math.max(1, Number(ctx.params.id) || 1);
    if (!template.includes('{id}')) {
      ctx.log('the path template has no {id} placeholder; nothing to vary');
      return;
    }
    const urls = [id, id + 1, id + 2].map((value) => ({ value, url: template.replace('{id}', String(value)) }));
    const results = [];
    for (const item of urls) {
      const res = await ctx.http(item.url);
      const body = String(res.body || '');
      results.push({ id: item.value, status: res.ok ? res.status : 0, length: body.length, sample: body.slice(0, 300), url: res.url || item.url, ok: Boolean(res.ok) });
      ctx.log(`id=${item.value} → ${res.ok ? res.status : res.error} · ${body.length} B`);
    }

    const usable = results.filter((row) => row.ok && row.status >= 200 && row.status < 300);
    if (usable.length < 2) {
      ctx.log('fewer than two ids answered 2xx; there is no neighbour to compare (authentication may be required)');
      return;
    }
    const lengths = new Set(usable.map((row) => row.length));
    const bodies = new Set(usable.map((row) => row.sample));
    if (lengths.size === 1 && bodies.size === 1) {
      ctx.log('every id returned the same body: a shared object or a catch-all page, not an IDOR');
      return;
    }

    ctx.finding({
      severity: 'High',
      title: `Numeric object ids answer with different content: ${template}`,
      endpoint: usable[1].url || ctx.target,
      confidence: 'likely',
      evidence: {
        template,
        results: results.map((row) => ({ id: row.id, status: row.status, length: row.length, sample: row.sample })),
        distinctLengths: [...lengths],
      },
      note: 'Different bodies for neighbouring ids is the precondition for BOLA, not proof: confirm the neighbour belongs to another account before calling it an IDOR.',
    });
  },
};
