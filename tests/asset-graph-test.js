'use strict';

/**
 * NEXUS-BOUNTY :: asset graph — the write path, and the rules it must not break
 * ---------------------------------------------------------------------------
 * `asset_edges` and store.addEdge()/assetIdFor() landed with the scaffolding
 * commit and had NO callers, so `assets` was a pile of nodes nobody could relate
 * and sibling-deviation ranking had no parent to group by. This is the missing
 * write path.
 *
 * The assertions that matter are the ones about what must NOT happen:
 *
 *   - an off-domain XHR a page made never becomes a node (scope precedes
 *     persistence, and the gate is a required argument);
 *   - an edge never points at asset `true` (the addAsset-returns-a-boolean bug);
 *   - the graph survives a restart and is queryable by scan;
 *   - a missing gate writes nothing rather than writing ungated.
 *
 * Run: node tests/asset-graph-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-graph-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'graph.db');

const store = require('../database/db');
const assetGraph = require('../lib/asset-graph');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

const target = store.createTarget({ apexDomain: 'graph.test', wildcardScope: true, blacklistCidrs: [] });
store.createScan('scan_graph', target.id, {});

/* The same gate the crawler used. An off-domain request is dropped here, not
   persisted and filtered later. */
const allowUrl = (url) => {
  try {
    const host = new URL(String(url)).hostname.toLowerCase();
    return host === 'graph.test' || host.endsWith('.graph.test');
  } catch (_) { return false; }
};

console.log('\nrelation mapping');

check('a query parameter maps onto endpoint_has_parameter',
  assetGraph.relationForPoint({ in: 'query' }) === 'endpoint_has_parameter');
check('a form field maps onto form_submits_to (or a body relation)',
  ['form_submits_to', 'endpoint_has_body_field'].includes(assetGraph.relationForPoint({ in: 'form' })),
  assetGraph.relationForPoint({ in: 'form' }));
check('a JSON body field maps onto endpoint_has_body_field',
  assetGraph.relationForPoint({ in: 'body-json' }) === 'endpoint_has_body_field');
check('a GraphQL query maps onto graphql_calls',
  assetGraph.relationForPoint({ in: 'graphql-query', method: 'POST' }) === 'graphql_calls');
check('every mapped relation is in the store\'s closed vocabulary', (() => {
  const allowed = new Set(['page_emits_script', 'page_calls_xhr', 'page_calls_fetch', 'form_submits_to',
    'graphql_calls', 'source_map_names', 'endpoint_has_parameter',
    'endpoint_has_body_field', 'endpoint_same_template', 'asset_redirects_to']);
  const kinds = ['query', 'form', 'body-json', 'body-form', 'graphql-variables', 'graphql-query', 'numeric-id', 'uuid', 'opaque-id', 'path-id'];
  return kinds.every((kind) => allowed.has(assetGraph.relationForPoint({ in: kind })));
})());

console.log('\nthe write path: a real SPA harvest');

const harvest = {
  pageUrls: ['https://graph.test/account', 'https://graph.test/dashboard'],
  captured: [
    { url: 'https://graph.test/api/orders/123', method: 'GET', postData: '', contentType: '' },
    { url: 'https://graph.test/api/graphql', method: 'POST', postData: '{"operationName":"Me"}', contentType: 'application/json' },
    /* The page made this call. It is not the program's asset. */
    { url: 'https://analytics.thirdparty.invalid/collect', method: 'POST', postData: '{}', contentType: 'application/json' },
  ],
  surface: {
    points: [
      { url: 'https://graph.test/api/orders/123', method: 'GET', param: 'include', in: 'query' },
      { url: 'https://graph.test/api/graphql', method: 'POST', param: 'operationName', in: 'graphql-variables' },
      { url: 'https://login.graph.test/submit', method: 'POST', param: 'username', in: 'body-form', source: 'form' },
    ],
    byUrl: {
      'https://graph.test/api/orders/123': [{ url: 'https://graph.test/api/orders/123', method: 'GET', param: 'include', in: 'query' }],
    },
  },
};

const linked = assetGraph.link({
  store,
  targetId: target.id,
  scanId: 'scan_graph',
  allowUrl,
  harvest,
});
check('edges were written', linked.written > 0, String(linked.written));
check('no relation was refused', linked.refused === 0, linked.errors.join(' | '));
check('an off-domain XHR was dropped by scope', linked.skipped >= 1, String(linked.skipped));

const edges = store.edgesForScan('scan_graph');
check('the graph has edges', edges.length > 0, `${edges.length} edge(s)`);
check('every edge joins to two real asset values',
  edges.every((row) => row.from_value && row.to_value), JSON.stringify(edges[0] || {}));
check('no edge points at asset "true"',
  edges.every((row) => row.from_value !== 'true' && row.to_value !== 'true'));
check('the third-party host is not in the graph',
  !edges.some((row) => /thirdparty\.invalid/.test(row.from_value) || /thirdparty\.invalid/.test(row.to_value)));

console.log('\nthe relations the plan names');

const counts = store.edgeCounts('scan_graph');
const relations = new Set(counts.byRelation.map((row) => row.relation));
check('a page-to-XHR edge exists', relations.has('page_calls_xhr'), [...relations].join(','));
check('a graphql call edge exists', relations.has('graphql_calls'), [...relations].join(','));
check('an endpoint-to-parameter edge exists', relations.has('endpoint_has_parameter'), [...relations].join(','));

console.log('\nJS mining writes source-map / script edges');

assetGraph.link({
  store,
  targetId: target.id,
  scanId: 'scan_graph',
  allowUrl,
  jsMined: [
    { script: 'https://graph.test/app.js', paths: ['https://graph.test/api/internal/health', 'https://graph.test/api/internal/metrics'] },
  ],
});
const afterJs = store.edgesForScan('scan_graph');
check('a script-to-endpoint edge exists',
  afterJs.some((row) => row.relation === 'page_emits_script' && /app\.js/.test(row.from_value)),
  [...new Set(afterJs.map((r) => r.relation))].join(','));
check('the mined endpoint became a node',
  afterJs.some((row) => /api\/internal\/metrics/.test(row.to_value)));

console.log('\nscope precedes persistence');

const before = store.edgeCounts('scan_graph').total;
assetGraph.link({
  store,
  targetId: target.id,
  scanId: 'scan_graph',
  allowUrl: () => false,
  harvest,
  jsMined: [{ script: 'https://graph.test/app.js', paths: ['https://graph.test/api/x'] }],
});
check('a gate that refuses everything writes nothing', store.edgeCounts('scan_graph').total === before,
  `${store.edgeCounts('scan_graph').total} vs ${before}`);

/* A missing gate is a programmer error, and the safe outcome is that nothing is
   written - not that the gate is skipped. */
const refused = assetGraph.link({ store, targetId: target.id, scanId: 'scan_graph', harvest });
check('a missing gate is refused rather than skipped', refused.written === 0 && refused.errors.length > 0,
  refused.errors.join(' | '));
const refusedTarget = assetGraph.link({ store, targetId: 0, scanId: 'scan_graph', allowUrl });
check('a missing target is refused', refusedTarget.written === 0 && refusedTarget.errors.length > 0);

console.log('\ncounting reports nodes and edges separately');

const graphCounts = assetGraph.counts(store, 'scan_graph');
check('edges are counted', graphCounts.edges > 0, String(graphCounts.edges));
check('nodes are counted from the edges, not from the crawl', graphCounts.nodes > 0 && graphCounts.nodes <= graphCounts.edges * 2,
  `nodes ${graphCounts.nodes} · edges ${graphCounts.edges}`);
check('the note says which number is which', /nodes are/.test(graphCounts.note), graphCounts.note);

console.log('\nthe graph survives a restart');

/* The acceptance criterion is that the graph is queryable after a restart. The
   store is a single module instance, so the honest test is to close it and open
   a SECOND connection to the same file, then read the edges back from disk. */
const dbFile = process.env.NEXUS_DB_PATH;
/* Capture the count at the moment of closing: `edges` is a snapshot taken before
   the JS-mining link ran, so comparing against it would test the test, not the
   persistence. */
const beforeRestart = store.edgesForScan('scan_graph');
const restartCount = store.edgeCounts('scan_graph').total;
try { store.raw.close(); } catch (_) { /* ignore */ }
delete require.cache[require.resolve('../database/db')];
const reopened = require('../database/db');
const survivors = reopened.edgesForScan('scan_graph');
check('edges are still there after reopening the database', reopened.edgeCounts('scan_graph').total === restartCount,
  `${reopened.edgeCounts('scan_graph').total} vs ${restartCount}`);
check('every edge the run wrote came back', survivors.length === beforeRestart.length,
  `${survivors.length} vs ${beforeRestart.length}`);
check('and they still join to their asset values',
  survivors.every((row) => row.from_value && row.to_value));
check('the relation vocabulary survived', reopened.edgeCounts('scan_graph').byRelation.length > 0);

/* A duplicate edge must not multiply the graph on a rescan. */
const dupBefore = reopened.edgeCounts('scan_graph').total;
assetGraph.link({ store: reopened, targetId: target.id, scanId: 'scan_graph', allowUrl, harvest });
check('a rescan does not duplicate the graph', reopened.edgeCounts('scan_graph').total === dupBefore,
  `${reopened.edgeCounts('scan_graph').total} vs ${dupBefore}`);

try { reopened.raw.close(); } catch (_) { /* ignore */ }
fs.rmSync(TMP, { recursive: true, force: true });
console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
