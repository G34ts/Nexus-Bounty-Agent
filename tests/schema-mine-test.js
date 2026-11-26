'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.4 OpenAPI / Swagger / GraphQL Schema Extractor tests
 * ---------------------------------------------------------------------------
 * Verifies:
 *   1. OpenAPI 3.x fixture parsing (paths, $ref body schemas, BOLA/IDOR tagging).
 *   2. Swagger 2.0 fixture parsing (host/basePath, body params, IDOR tagging).
 *   3. GraphQL Introspection parsing (queries, mutations, input args, BOLA tagging).
 *   4. Oversized payload rejection (> 2 MB -> SCHEMA_TOO_LARGE).
 *   5. SSRF & out-of-scope blocking on extractFromUrl.
 *   6. POST /api/schemas/extract persists <scanId>.schemas.json and surfaces
 *      `apiOperations` in MCP `nexus_scan_surface`.
 *
 * Run: node tests/schema-mine-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-schema-mine-'));
const DB = path.join(TMP, 'schema.db');
const LOGS = path.join(TMP, 'logs');
fs.mkdirSync(LOGS, { recursive: true });

process.env.NEXUS_DB_PATH = DB;
process.env.NEXUS_LOG_DIR = LOGS;

const store = require('../database/db');
const schemaMine = require('../lib/schema-mine');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

function reqJson(port, method, pathname, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = typeof body === 'string' ? body : (body === undefined ? null : JSON.stringify(body));
    const hdrs = { ...headers };
    if (payload !== null) {
      if (!hdrs['content-type']) hdrs['content-type'] = 'application/json';
      hdrs['content-length'] = Buffer.byteLength(payload);
    }
    const req = http.request({ host: '127.0.0.1', port, path: pathname, method, headers: hdrs }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(text); } catch (_) { json = null; }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function waitHealth(port) {
  return new Promise((resolve, reject) => {
    let n = 0;
    const tick = () => {
      n += 1;
      reqJson(port, 'GET', '/api/health').then((r) => {
        if (r.status === 200) return resolve();
        if (n > 60) return reject(new Error('nexus server did not become healthy'));
        setTimeout(tick, 150);
      }).catch(() => {
        if (n > 60) return reject(new Error('nexus server did not become healthy'));
        setTimeout(tick, 150);
      });
    };
    tick();
  });
}

(async () => {
  /* -------------------------------- 1. OpenAPI 3.x fixture */
  const oa3 = {
    openapi: '3.0.3',
    info: { title: 'Billing API', version: '1.2' },
    servers: [{ url: 'https://api.billing.test' }],
    components: {
      schemas: {
        InvoicePatch: {
          type: 'object',
          required: ['amount'],
          properties: {
            amount: { type: 'number' },
            tenantId: { type: 'string' },
          },
        },
      },
    },
    paths: {
      '/v1/invoices/{invoiceId}': {
        patch: {
          operationId: 'updateInvoice',
          security: [{ bearerAuth: [] }],
          requestBody: {
            content: {
              'application/json': { schema: { $ref: '#/components/schemas/InvoicePatch' } },
            },
          },
        },
      },
      '/v1/health': {
        get: { operationId: 'healthCheck' },
      },
    },
  };

  const rOa3 = schemaMine.parseSchemaPayload(oa3);
  const patchOp = rOa3.operations?.find((o) => o.operationId === 'updateInvoice');
  const healthOp = rOa3.operations?.find((o) => o.operationId === 'healthCheck');
  check('parses OpenAPI 3.x, resolves $ref body schema, and flags BOLA candidates',
    rOa3.ok
    && rOa3.format === 'openapi3'
    && rOa3.totalOperations === 2
    && rOa3.bolaCandidateCount === 1
    && patchOp?.bolaCandidate === true
    && patchOp?.idParams.includes('invoiceId')
    && patchOp?.idParams.includes('tenantId')
    && patchOp?.bodyFields.some((f) => f.name === 'amount' && f.required)
    && healthOp?.bolaCandidate === false,
  );

  /* -------------------------------- 2. Swagger 2.0 fixture */
  const sw2 = {
    swagger: '2.0',
    host: 'legacy.billing.test',
    basePath: '/api',
    schemes: ['https'],
    paths: {
      '/users/{userId}': {
        get: {
          parameters: [{ name: 'userId', in: 'path', type: 'integer' }],
        },
      },
    },
  };
  const rSw2 = schemaMine.parseSchemaPayload(sw2);
  check('parses Swagger 2.0 and constructs full endpoint URL + IDOR flag',
    rSw2.ok
    && rSw2.format === 'swagger2'
    && rSw2.operations[0].url === 'https://legacy.billing.test/api/users/{userId}'
    && rSw2.operations[0].bolaCandidate === true,
  );

  /* -------------------------------- 3. GraphQL Introspection fixture */
  const gql = {
    data: {
      __schema: {
        queryType: { name: 'Query' },
        mutationType: { name: 'Mutation' },
        types: [
          {
            name: 'Query',
            fields: [
              {
                name: 'order',
                args: [{ name: 'orderId', type: { kind: 'NON_NULL', ofType: { kind: 'SCALAR', name: 'ID' } } }],
                type: { kind: 'OBJECT', name: 'Order' },
              },
            ],
          },
          {
            name: 'Mutation',
            fields: [
              {
                name: 'deleteUser',
                args: [{ name: 'userId', type: { kind: 'SCALAR', name: 'ID' } }],
                type: { kind: 'SCALAR', name: 'Boolean' },
              },
            ],
          },
        ],
      },
    },
  };
  const rGql = schemaMine.parseSchemaPayload(gql, { endpointUrl: 'https://api.billing.test/graphql' });
  check('parses GraphQL introspection queries & mutations with non-null types & BOLA flags',
    rGql.ok
    && rGql.format === 'graphql'
    && rGql.totalOperations === 2
    && rGql.bolaCandidateCount === 2
    && rGql.operations.some((o) => o.operationId === 'query.order' && o.args[0].type === 'ID!')
    && rGql.operations.some((o) => o.operationId === 'mutation.deleteUser' && o.idParams.includes('userId')),
  );

  /* -------------------------------- 4. Oversized payload + SSRF checks */
  const oversized = schemaMine.parseSchemaPayload('{"pad":"' + 'A'.repeat(2 * 1024 * 1024 + 50) + '"}');
  check('rejects oversized schema payloads above 2 MB', !oversized.ok && oversized.error === 'SCHEMA_TOO_LARGE');

  const ssrfRes = await schemaMine.extractFromUrl('http://169.254.169.254/openapi.json', {
    assertPublicHost: async () => ({ ok: false, reason: 'blocked metadata IP' }),
  });
  check('extractFromUrl blocks SSRF before fetching', !ssrfRes.ok && ssrfRes.error === 'SSRF_BLOCKED');

  check('isSchemaCandidateUrl matches OpenAPI, Swagger, and GraphQL URLs',
    schemaMine.isSchemaCandidateUrl('https://a.test/openapi.json')
    && schemaMine.isSchemaCandidateUrl('https://a.test/v3/api-docs')
    && schemaMine.isSchemaCandidateUrl('https://a.test/graphql')
    && !schemaMine.isSchemaCandidateUrl('https://a.test/static/logo.png'),
  );

  /* -------------------------------- 5. Live HTTP + MCP surface check */
  const target = store.createTarget({ apexDomain: 'billing.test' });
  store.createScan('scan_schema_1', target.id);
  store.finishScan('scan_schema_1', 'completed', 'done');

  const API_TOKEN = 'schema-token-44';
  const BRIDGE_TOKEN = 'schema-bridge-44';
  const port = 40200 + Math.floor(Math.random() * 400);
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      NEXUS_API_TOKEN: API_TOKEN,
      ARTEX_BRIDGE_TOKEN: BRIDGE_TOKEN,
      NEXUS_DB_PATH: DB,
      NEXUS_LOG_DIR: LOGS,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    await waitHealth(port);
    const authHdr = { 'X-Nexus-Token': API_TOKEN };

    const ext = await reqJson(port, 'POST', '/api/schemas/extract', {
      scanId: 'scan_schema_1',
      schema: oa3,
    }, authHdr);
    check('POST /api/schemas/extract extracts & persists <scanId>.schemas.json',
      ext.status === 200 && ext.json?.ok === true && ext.json?.persistedForScan === 'scan_schema_1',
    );

    /* Verify MCP nexus_scan_surface includes apiOperations */
    const init = await reqJson(port, 'POST', '/mcp', {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
    }, { Authorization: `Bearer ${BRIDGE_TOKEN}`, Accept: 'application/json, text/event-stream' });
    const sid = init.headers['mcp-session-id'];

    const surf = await reqJson(port, 'POST', '/mcp', {
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'nexus_scan_surface', arguments: { scanId: 'scan_schema_1' } },
    }, {
      Authorization: `Bearer ${BRIDGE_TOKEN}`,
      'mcp-session-id': sid,
      Accept: 'application/json, text/event-stream',
    });
    const parsedSurf = JSON.parse(surf.json?.result?.content?.[0]?.text || '{}');
    check('MCP nexus_scan_surface surfaces extracted apiOperations & bolaCandidates',
      surf.status === 200
      && Array.isArray(parsedSurf.apiOperations)
      && parsedSurf.apiOperations.length === 2
      && parsedSurf.counts?.bolaCandidates === 1,
    );
  } finally {
    try { child.kill(); } catch (_) {}
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
  }

  console.log(`\nSchema extractor: ${passed} passed, ${failures.length} failed.`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
