'use strict';

/**
 * NEXUS-BOUNTY :: GraphQL schema recovery via field suggestions
 * ---------------------------------------------------------------------------
 * When introspection is disabled, the schema is still often one typo away.
 * GraphQL servers (Apollo, graphql-js, Hasura) answer a misspelled field with
 * `Did you mean "user", "users"?` — which is a schema leak with no
 * introspection query to block.
 *
 * The probe does what the error-message class actually requires:
 *
 *   - it first *confirms* introspection really is off, because if it is on,
 *     `graphql-introspection` is the better template and this one is noise;
 *   - it sends a small set of near-miss field names and parses the suggestion
 *     list out of the error text;
 *   - it *verifies* every recovered name with a real query — a suggestion that
 *     does not resolve is a typo handler, not a schema leak, and is reported
 *     as a clean negative.
 *
 * Severity is Low on purpose. The finding is the recovered schema, not the
 * error message; it becomes High only when a recovered name is a mutation or
 * a field that returns another tenant's data, which is the next test, not this
 * one. Anyone who files "field suggestions enabled" as Medium gets an
 * informational.
 */

const MISSES = ['usr', 'userr', 'emai', 'pasword', 'acount', 'admn', 'orgnization', 'invoce', 'sessoin', 'mutationX'];

function parseSuggestions(body) {
  const names = new Set();
  /* A JSON-encoded GraphQL body double-escapes its quotes, so `\"user\"`
     arrives with a backslash in front of each one. Normalising first is the
     difference between extracting `user` and extracting `user\`. */
  const text = String(body || '').replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  /* graphql-js: Did you mean "a", "b" or "c"? */
  const didYouMean = /did you mean ([^?.\n]+)/i.exec(text);
  if (didYouMean) {
    for (const m of didYouMean[1].matchAll(/"([^"]+)"/g)) names.add(m[1].trim());
  }
  /* Hasura / Apollo style: "field 'x' not found; did you mean: y, z" */
  for (const m of text.matchAll(/(?:suggestions?|did you mean)[:\s]+([a-zA-Z0-9_,\s'"]+)/gi)) {
    for (const part of m[1].split(/[,\s]+/)) {
      const clean = part.replace(/['"]/g, '').trim();
      if (/^[A-Za-z_][A-Za-z0-9_]{1,40}$/.test(clean)) names.add(clean);
    }
  }
  return [...names].filter((name) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(name)
    && !/^(did|you|mean|and|or|not)$/i.test(name));
}

module.exports = {
  id: 'graphql-suggestions',
  name: 'GraphQL schema leak via field suggestions',
  category: 'API',
  severity: 'Low',
  description:
    'Confirms introspection is disabled, then recovers schema names from "Did you mean" error responses and verifies each recovered name with a real query. A name that resolves is a schema leak without introspection; a name that does not is a typo handler and is reported as a clean negative.',
  tags: ['graphql', 'schema-leak', 'api', 'recon'],
  params: [
    { name: 'path', label: 'GraphQL endpoint', default: '/graphql', placeholder: '/graphql' },
    { name: 'maxRequests', label: 'Request budget', type: 'number', default: 16, help: '10-30: one introspection check, ten misses, up to five verifications' },
  ],

  async run(ctx) {
    /* An operator who points the run at the full endpoint URL
       (https://host/graphql-locked) should not have to also retype the path.
       The target's own pathname wins; the `path` param wins over that. */
    const declared = String(ctx.params.path || '');
    const defaultPath = '/graphql';
    const path = declared && declared !== defaultPath
      ? declared
      : (ctx.base.pathname && ctx.base.pathname !== '/' ? ctx.base.pathname : defaultPath);

    /* Step 1 — is introspection actually off? If it is on, this template has
       nothing to add and says so instead of double-reporting. */
    /* `__typename` is a valid field on every type and is NOT introspection:
       a server that only blocks __schema still answers it. Probing with
       __typename therefore tests the wrong thing and can make a locked
       schema look open. */
    const intro = await ctx.http(path, {
      method: 'POST',
      body: { query: '{__schema{queryType{name}}}' },
    });
    if (!intro.ok) { ctx.log(`endpoint unreachable: ${intro.error}`); return; }
    const introOn = intro.status === 200 && /"__schema"/.test(String(intro.body || ''));
    if (introOn) {
      ctx.log(`introspection is enabled on ${path}: use graphql-introspection (this template only covers the disabled case)`);
      return;
    }
    ctx.log(`introspection blocked or disabled (${intro.status}); testing field suggestions`);

    /* Step 2 — collect suggestions from near-miss fields. */
    const recovered = new Map();
    for (const miss of MISSES) {
      const res = await ctx.http(path, {
        method: 'POST',
        body: { query: `{ ${miss} { __typename } }` },
      });
      if (!res.ok) continue;
      const body = String(res.body || '');
      /* The miss must be named back in the error, otherwise the endpoint is
         not answering a schema question at all. */
      if (!new RegExp(miss, 'i').test(body)) continue;
      const names = parseSuggestions(body);
      for (const name of names) if (!recovered.has(name)) recovered.set(name, miss);
      if (names.length) ctx.log(`${miss} → suggested ${names.slice(0, 6).join(', ')}`);
    }

    if (!recovered.size) {
      ctx.log('no suggestions: the endpoint returns a generic error, which is the correct behaviour');
      return;
    }

    /* Step 3 — verify the recovered names. A suggestion that does not resolve
       is a typo handler with a static word list, not a schema leak. */
    const verified = [];
    for (const [name] of [...recovered].slice(0, 8)) {
      const res = await ctx.http(path, {
        method: 'POST',
        body: { query: `{ ${name} { __typename } }` },
      });
      if (!res.ok) continue;
      const body = String(res.body || '');
      const resolved = res.status === 200 && (
        !new RegExp(`cannot query field "${name}"`, 'i').test(body)
        || /"data"\s*:\s*\{\s*"[^"]+"\s*:\s*(?:\{|\[)/.test(body)
      );
      if (resolved) verified.push(name);
    }

    if (!verified.length) {
      ctx.log(`control: ${recovered.size} suggested name(s) but none resolved; the "Did you mean" text is a static handler, not the schema`);
      return;
    }

    const mutationish = verified.filter((name) => /^(add|create|update|delete|remove|grant|set|admin|invite|reset|impersonate)/i.test(name));
    ctx.finding({
      severity: mutationish.length ? 'Med' : 'Low',
      title: `GraphQL schema recovered without introspection: ${verified.length} verified field(s)`,
      endpoint: intro.url,
      confidence: 'confirmed',
      evidence: {
        introspection: introOn ? 'enabled' : 'blocked/disabled',
        recovered: [...recovered.keys()].slice(0, 20),
        verified,
        mutationish,
        sample: String(verified.length ? '' : '').trim() || undefined,
        note: 'Next: query each recovered field with and without credentials, and test the mutation-shaped names for a missing auth check.',
      },
      remediation:
        'Disable field suggestions in production (graphql-js: `didYouMean` off; Apollo: `validationRules`), and return a generic '
        + '"Cannot query field" error. Suggestions are a schema-disclosure shortcut that survives an introspection block.',
    });
  },
};