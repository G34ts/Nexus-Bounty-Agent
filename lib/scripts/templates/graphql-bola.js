'use strict';

/**
 * GraphQL BOLA through aliases.
 *
 * One GraphQL request can carry many aliased lookups, so an object-level
 * authorization bug is cheap to prove: ask for your own id and a neighbour in
 * the same query. A resolver that trusts the id argument returns both.
 */
module.exports = {
  id: 'graphql-bola',
  name: 'GraphQL BOLA via aliases',
  category: 'API',
  severity: 'High',
  description: 'Sends one aliased GraphQL query that asks for the caller object and neighbouring ids with the same token. Any neighbour object with data in the response is a broken object-level authorization check, the API equivalent of IDOR.',
  tags: ['graphql', 'bola', 'idor', 'api', 'access-control'],
  params: [
    { name: 'path', label: 'GraphQL endpoint', default: '/graphql/bola', placeholder: '/graphql' },
    { name: 'auth', label: 'Authorization header', default: 'Bearer alice-lab' },
    { name: 'ownId', label: 'Your user id', default: '1' },
    { name: 'ids', label: 'Neighbour ids', default: '2,3', placeholder: '2,3,4' },
    { name: 'fields', label: 'Fields', default: 'id email role' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/graphql/bola');
    const auth = String(ctx.params.auth || '');
    const ownId = String(ctx.params.ownId || '1');
    const ids = String(ctx.params.ids || '2,3').split(',').map((id) => id.trim()).filter(Boolean);
    const fields = String(ctx.params.fields || 'id email role');
    const headers = { 'Content-Type': 'application/json', ...(auth ? { Authorization: auth } : {}) };

    const selections = [ownId, ...ids].map((id, i) => {
      const literal = /^\d+$/.test(String(id)) ? String(id) : JSON.stringify(String(id));
      return `a${i}: user(id: ${literal}) { ${fields} }`;
    });
    const query = `query NexusBola { ${selections.join(' ')} }`;
    const res = await ctx.http(path, { method: 'POST', headers, body: { query } });
    if (!res.ok) { ctx.log(`query failed: ${res.error}`); return; }
    if (res.status !== 200) { ctx.log(`query → ${res.status}`); return; }

    let json;
    try { json = JSON.parse(String(res.body || '')); } catch (_) { ctx.log('response is not JSON'); return; }
    if (!json || !json.data || typeof json.data !== 'object') { ctx.log('no data object in the response'); return; }
    ctx.log(`aliases returned: ${Object.keys(json.data).join(', ') || 'none'}`);

    const leaked = [];
    for (const [alias, object] of Object.entries(json.data)) {
      if (!object || typeof object !== 'object') continue;
      const id = String(object.id ?? '');
      if (!id || id === ownId) continue;
      leaked.push({ alias, object });
    }
    if (!leaked.length) return;

    ctx.finding({
      severity: 'High',
      title: `GraphQL BOLA: token for user ${ownId} read ${leaked.length} other object(s)`,
      endpoint: res.url,
      param: 'id',
      payload: query.slice(0, 500),
      confidence: 'confirmed',
      evidence: {
        ownId,
        requested: ids,
        leaked: leaked.map((entry) => entry.object).slice(0, 5),
        sample: String(res.body || '').slice(0, 600),
      },
      remediation: 'Authorize each resolver against the session principal, not the id argument; use per-object ownership checks or a policy layer, and cap alias/batch depth so one request cannot enumerate the graph.',
    });
  },
};