'use strict';

module.exports = {
  id: 'graphql-introspection',
  name: 'GraphQL introspection enabled',
  category: 'API',
  severity: 'Med',
  description: 'Sends the standard __schema introspection query. An enabled schema is not a vulnerability by itself, but it maps every type, mutation and field for the rest of the engagement and is often the difference between guessing and knowing.',
  tags: ['graphql', 'introspection', 'api'],
  params: [
    { name: 'path', label: 'GraphQL endpoint', default: '/graphql', placeholder: '/graphql' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/graphql');
    const query = 'query NexusIntrospection { __schema { queryType { name } types { name kind } } }';
    const res = await ctx.http(path, { method: 'POST', body: { query } });
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }
    const body = String(res.body || '');
    const enabled = res.status === 200 && /"__schema"|"types"\s*:/.test(body) && /"name"\s*:/.test(body);
    ctx.log(`POST ${path} → ${res.status} schema=${enabled}`);
    if (!enabled) return;
    let names = [];
    try {
      const json = JSON.parse(body);
      names = (json.data?.__schema?.types || []).map((type) => type.name).filter(Boolean);
    } catch (_) { /* still a finding if the shape matched */ }
    ctx.finding({
      severity: 'Med',
      title: 'GraphQL introspection is enabled',
      endpoint: res.url,
      confidence: 'confirmed',
      evidence: { status: res.status, typeCount: names.length, types: names.slice(0, 40), sample: body.slice(0, 500) },
    });
  },
};
