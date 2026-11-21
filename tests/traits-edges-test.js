'use strict';

/**
 * NEXUS-BOUNTY :: target traits and asset edges
 * ---------------------------------------------------------------------------
 * Two new stores, and both have a failure mode worth pinning:
 *
 *   traits — a stale observation must NOT order a probe. An expired trait stays
 *            in the table so the history is auditable, but never comes back from
 *            traitsFor().
 *   edges  — the relation vocabulary is closed. A typo like `page_calls_xh` would
 *            otherwise persist and silently disconnect part of the graph.
 *
 * Run: node tests/traits-edges-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-traits-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'traits.db');
const store = require('../database/db');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

const target = store.createTarget({ apexDomain: 'traits.example', wildcardScope: false, blacklistCidrs: [] });
store.createScan('scan_traits', target.id, {});

console.log('\ntraits');

const stored = store.addTrait({ host: 'WWW.Traits.Example', trait: 'waf.vendor', value: 'cloudflare', targetId: target.id, scanId: 'scan_traits' });
check('a trait is recorded', stored.host === 'www.traits.example' && stored.trait === 'waf.vendor');
check('the host is normalised to lowercase', stored.host === 'www.traits.example');
check('an expiry is set by default', Boolean(stored.expires_at));

const read = store.traitsFor('www.traits.example');
check('a live trait is returned', read.length === 1 && read[0].value === 'cloudflare');
check('the provenance scan is kept', read[0].source_scan_id === 'scan_traits');
check('a different host sees nothing', store.traitsFor('other.example').length === 0);

/* Re-observation must refresh, not duplicate. */
store.addTrait({ host: 'www.traits.example', trait: 'waf.vendor', value: 'cloudflare', targetId: target.id, scanId: 'scan_traits' });
check('a repeat sighting does not duplicate the row', store.traitsFor('www.traits.example').length === 1);

/* A second value for the same trait is a separate observation, not an overwrite. */
store.addTrait({ host: 'www.traits.example', trait: 'waf.vendor', value: 'akamai', targetId: target.id, scanId: 'scan_traits' });
check('a conflicting value is kept beside the first', store.traitsFor('www.traits.example').length === 2);

/* The important one: expired means invisible. */
store.addTrait({ host: 'www.traits.example', trait: 'param.keyed', value: 'next', targetId: target.id, scanId: 'scan_traits', ttlDays: 0.00001 });
store.addTrait({ host: 'www.traits.example', trait: 'expired.probe', value: 'x', targetId: target.id, scanId: 'scan_traits', ttlDays: -1 });
const visible = store.traitsFor('www.traits.example');
check('a trait with no expiry is live',
  visible.some((row) => row.trait === 'waf.vendor'));
check('an expired trait is withheld', !visible.some((row) => row.trait === 'expired.probe'),
  visible.map((r) => r.trait).join(','));
check('but includeExpired still shows it',
  store.traitsFor('www.traits.example', { includeExpired: true }).some((row) => row.trait === 'expired.probe'));

let refused = null;
try { store.addTrait({ host: '', trait: 'x' }); } catch (err) { refused = err.code; }
check('a trait with no host is refused', refused === 'INVALID_TRAIT', String(refused));
refused = null;
try { store.addTrait({ host: 'a.test', trait: '' }); } catch (err) { refused = err.code; }
check('a trait with no name is refused', refused === 'INVALID_TRAIT', String(refused));

console.log('\nedges');

/* addAsset returns a boolean, not the row - so the ids are read back by value.
   Assuming a returned id made both ends point at asset `true`, which looked
   like a working edge between one asset and itself. */
store.addAsset({ targetId: target.id, kind: 'url', value: 'https://www.traits.example/account', scanId: 'scan_traits' });
store.addAsset({ targetId: target.id, kind: 'endpoint', value: 'https://www.traits.example/api/orders/123', scanId: 'scan_traits' });
const assetIdOf = (value) => store.assetIdFor(target.id, value);
const page = { id: assetIdOf('https://www.traits.example/account') };
const api = { id: assetIdOf('https://www.traits.example/api/orders/123') };
if (!page.id || !api.id) { console.error('fixture assets were not stored'); process.exit(1); }

const edge = store.addEdge({
  scanId: 'scan_traits', targetId: target.id,
  fromAssetId: page.id ?? page, toAssetId: api.id ?? api,
  relation: 'page_calls_xhr', source: 'net-harvest',
});
check('an edge is recorded', edge.relation === 'page_calls_xhr');

const edges = store.edgesForScan('scan_traits');
check('the edge joins back to both asset values',
  edges.length === 1 && edges[0].from_value.includes('/account') && edges[0].to_value.includes('/api/orders'), `${edges.length} edge(s)`);
check('edgeCounts reports the total and the relation', (() => {
  const counts = store.edgeCounts('scan_traits');
  return counts.total === 1 && counts.byRelation[0].relation === 'page_calls_xhr';
})());

/* The closed vocabulary is the guard against a silently broken graph. */
let badRelation = null;
try {
  store.addEdge({ scanId: 'scan_traits', targetId: target.id, fromAssetId: 1, toAssetId: 2, relation: 'page_calls_xh' });
} catch (err) { badRelation = err.code; }
check('an unknown relation is refused', badRelation === 'INVALID_EDGE', String(badRelation));

let badIds = null;
try {
  store.addEdge({ scanId: 'scan_traits', targetId: target.id, fromAssetId: 'nope', toAssetId: 2, relation: 'page_calls_xhr' });
} catch (err) { badIds = err.code; }
check('a non-numeric asset id is refused', badIds === 'INVALID_EDGE', String(badIds));

check('every allowed relation is accepted', (() => {
  const allowed = ['page_emits_script', 'page_calls_xhr', 'page_calls_fetch', 'form_submits_to',
    'graphql_calls', 'source_map_names', 'endpoint_has_parameter',
    'endpoint_has_body_field', 'endpoint_same_template', 'asset_redirects_to'];
  for (const relation of allowed) {
    store.addEdge({ scanId: 'scan_traits', targetId: target.id, fromAssetId: page.id ?? page, toAssetId: api.id ?? api, relation });
  }
  return store.edgeCounts('scan_traits').byRelation.length === allowed.length;
})());

/* A duplicate edge must not multiply the graph. */
const beforeDup = store.edgeCounts('scan_traits').total;
store.addEdge({ scanId: 'scan_traits', targetId: target.id, fromAssetId: page.id ?? page, toAssetId: api.id ?? api, relation: 'page_calls_xhr' });
check('a duplicate edge does not add a row', store.edgeCounts('scan_traits').total === beforeDup,
  `${store.edgeCounts('scan_traits').total} vs ${beforeDup}`);

try { store.raw.close(); } catch (_) { /* ignore */ }
fs.rmSync(TMP, { recursive: true, force: true });
console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);