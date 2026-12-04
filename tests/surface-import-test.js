'use strict';

const { importSurface } = require('../lib/surface-import');

let passed = 0;
let failed = 0;

function check(label, cond, detail = '') {
  if (cond) {
    passed += 1;
    console.log(`  PASS  ${label}${detail ? `  (${detail})` : ''}`);
  } else {
    failed += 1;
    console.error(`  FAIL  ${label}${detail ? `  (${detail})` : ''}`);
  }
}

(function main() {
  // 1. HAR 1.2 parsing, scope filtering, static/tracker dropping, UUID dedup, JSON keys & auth extraction
  const sampleHar = {
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'GET',
            url: 'https://api.example-target.test/api/v2/orgs/550e8400-e29b-41d4-a716-446655440000/members?role=admin',
            headers: [{ name: 'Authorization', value: 'Bearer sample-jwt-abc' }],
          },
          response: { status: 200, content: { mimeType: 'application/json' } },
        },
        {
          request: {
            method: 'GET',
            url: 'https://api.example-target.test/api/v2/orgs/11111111-2222-3333-4444-555555555555/members?page=2',
            headers: [{ name: 'Authorization', value: 'Bearer sample-jwt-abc' }],
          },
          response: { status: 200, content: { mimeType: 'application/json' } },
        },
        {
          request: {
            method: 'POST',
            url: 'https://api.example-target.test/api/v2/deployments',
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            postData: { mimeType: 'application/json', text: '{"name":"rel1","plan":"enterprise","nested":{"tenant_id":"t1"}}' },
          },
          response: { status: 201, content: { mimeType: 'application/json' } },
        },
        {
          request: { method: 'GET', url: 'https://api.example-target.test/static/logo.png', headers: [] },
          response: { status: 200, content: { mimeType: 'image/png' } },
        },
        {
          request: { method: 'GET', url: 'https://www.google-analytics.com/g/collect?v=2', headers: [] },
          response: { status: 204, content: { mimeType: 'text/plain' } },
        },
        {
          request: { method: 'GET', url: 'https://oos.example-target.test/admin', headers: [] },
          response: { status: 200, content: { mimeType: 'application/json' } },
        },
      ],
    },
  };

  const harRes = importSurface(sampleHar, {
    includeAuth: true,
    isOutOfScope: (h) => h === 'oos.example-target.test',
  });
  check('HAR parses and deduplicates UUID routes', harRes.ok && harRes.format === 'har' && harRes.inScopeCount === 2, `count=${harRes.inScopeCount}`);
  check('HAR drops static assets, trackers, and out-of-scope hosts', harRes.droppedStatic === 1 && harRes.droppedOutOfScope === 2, `static=${harRes.droppedStatic} oos=${harRes.droppedOutOfScope}`);
  const getEp = harRes.endpoints.find((e) => e.method === 'GET');
  const postEp = harRes.endpoints.find((e) => e.method === 'POST');
  check('HAR merges queryKeys across deduplicated UUID hits', Boolean(getEp && getEp.hits === 2 && getEp.queryKeys.includes('role') && getEp.queryKeys.includes('page')));
  check('HAR extracts nested JSON body keys', Boolean(postEp && postEp.bodyKeys.includes('plan') && postEp.bodyKeys.includes('nested.tenant_id')));
  check('HAR extracts opt-in auth candidates only when requested', harRes.authCandidates.length === 1 && harRes.authCandidates[0].authorization === 'Bearer sample-jwt-abc');

  const harNoAuth = importSurface(sampleHar, { includeAuth: false });
  check('HAR omits authCandidates by default', Array.isArray(harNoAuth.authCandidates) && harNoAuth.authCandidates.length === 0);

  // 2. OpenAPI 3.0 parsing
  const openApiDoc = {
    openapi: '3.0.3',
    servers: [{ url: 'https://api.demo-saas.test/v1' }],
    paths: {
      '/projects/{id}/tokens': {
        get: {
          summary: 'List tokens',
          parameters: [{ name: 'limit', in: 'query' }],
        },
        post: {
          summary: 'Create token',
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: { scope: { type: 'string' }, expires_at: { type: 'string' } },
                },
              },
            },
          },
        },
      },
    },
  };
  const oaRes = importSurface(openApiDoc);
  check('OpenAPI 3.0 extracts endpoints, query params, and requestBody schema keys',
    oaRes.ok
      && oaRes.format === 'openapi3'
      && oaRes.inScopeCount === 2
      && oaRes.endpoints.some((e) => e.method === 'GET' && e.queryKeys.includes('limit'))
      && oaRes.endpoints.some((e) => e.method === 'POST' && e.bodyKeys.includes('scope') && e.bodyKeys.includes('expires_at'))
      && /\/v1\/projects\/\*/.test(oaRes.suggestedFocus));

  // 3. GraphQL introspection parsing
  const gqlDoc = {
    data: {
      __schema: {
        queryType: { name: 'Query' },
        mutationType: { name: 'Mutation' },
        types: [
          {
            name: 'Query',
            fields: [
              { name: 'organization', args: [{ name: 'id' }], description: 'Read org' },
              { name: '__typename', args: [] },
            ],
          },
          {
            name: 'Mutation',
            fields: [
              { name: 'updateMemberRole', args: [{ name: 'orgId' }, { name: 'memberId' }, { name: 'role' }] },
              { name: 'deleteWallet', args: [{ name: 'walletId' }] },
            ],
          },
        ],
      },
    },
  };
  const gqlRes = importSurface(gqlDoc, { baseUrl: 'https://api.vault.chiatest.net/graphql' });
  check('GraphQL introspection extracts mutations, queries, arguments & focus pin',
    gqlRes.ok
      && gqlRes.format === 'graphql'
      && gqlRes.mutationsCount === 2
      && gqlRes.queriesCount === 1
      && gqlRes.endpoints.some((e) => e.pathShape === 'mutation:updateMemberRole' && e.bodyKeys.includes('role'))
      && /updateMemberRole/.test(gqlRes.suggestedFocus));

  // 4. Invalid format rejected cleanly
  const bad = importSurface({ hello: 'world' });
  check('Unsupported JSON format returns clean UNSUPPORTED_FORMAT error', !bad.ok && bad.error === 'UNSUPPORTED_FORMAT');

  console.log(`\n  ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
})();
