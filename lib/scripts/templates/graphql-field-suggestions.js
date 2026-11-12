'use strict';
const util = require('../util');

module.exports = {
  id: 'graphql-field-suggestions',
  name: 'GraphQL field suggestions leak the schema',
  category: 'API',
  severity: 'Low',
  description: 'Sends a deliberately misspelled field and reads the "Did you mean" hint back. With introspection disabled this is the remaining schema oracle, but only when the hint is a real field name; a generic error is not a finding.',
  tags: ['graphql', 'schema', 'enumeration'],
  params: [
    { name: 'path', label: 'GraphQL endpoint', default: '/graphql', placeholder: '/graphql' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/graphql');
    const marker = ctx.marker('zz');
    const query = `query { ${marker}field }`;
    const res = await ctx.http(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query }),
    });
    if (!res.ok) { ctx.log(`request failed: ${res.error}`); return; }
    const body = String(res.body || '');
    /* GraphQL JSON-escapes quotes, so a suggestion arrives as \"user\" -
       normalise before parsing or every match fails for the wrong reason. */
    const normalised = body.replace(/\\"/g, '"');
    const suggestion = /Did you mean\s+"?([A-Za-z_][A-Za-z0-9_]*)"/i.exec(normalised);
    if (!suggestion) {
      ctx.log(`${res.status} · no suggestion hint`);
      return;
    }
    const field = suggestion[1];
    if (field.toLowerCase() === marker.toLowerCase()) { ctx.log('hint echoed the marker; not a field'); return; }
    ctx.finding({
      severity: 'Low',
      title: `GraphQL schema leaks field name "${field}" via suggestions`,
      endpoint: res.url,
      confidence: 'confirmed',
      evidence: {
        status: res.status,
        query,
        suggestedField: field,
        suggestion: util.snippet(normalised, field, 160),
        note: 'introspection may still be disabled; the hint is the oracle',
      },
    });
  },
};