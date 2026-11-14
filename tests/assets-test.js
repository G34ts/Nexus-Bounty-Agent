'use strict';

/**
 * Asset persistence and scan-to-scan delta.
 *
 * The property that matters: the second scan reports only what is GENUINELY
 * new. An asset seen in scan 1 and again in scan 2 is `seen`, not `added`, and
 * getting that wrong turns every rescan into a page of false "new subdomain"
 * alerts - which is how a monitoring feature trains its operator to ignore it.
 *
 * Runs against a real SQLite file in a temp dir, because the upsert conflict
 * clause is the thing under test and a fake store would not exercise it.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-assets-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'assets.db');

const store = require('../database/db');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

try {
  console.log('\nasset storage');

  const target = store.createTarget({ apexDomain: 'assets.example', wildcardScope: true });
  const targetId = target.id;

  check('a fresh target has no assets', store.assetsForTarget(targetId).length === 0);
  check('counts are empty', Object.keys(store.assetCounts(targetId)).length === 0);

  store.addAsset({ targetId, kind: 'subdomain', value: 'api.assets.example', scanId: 'scanA' });
  store.addAsset({ targetId, kind: 'subdomain', value: 'dev.assets.example', scanId: 'scanA' });
  store.addAsset({ targetId, kind: 'host', value: 'api.assets.example', scanId: 'scanA', meta: { ip: '1.2.3.4' } });
  check('three assets stored', store.assetsForTarget(targetId).length === 3,
    `${store.assetsForTarget(targetId).length} rows`);
  check('counts split by kind', store.assetCounts(targetId).subdomain === 2 && store.assetCounts(targetId).host === 1,
    JSON.stringify(store.assetCounts(targetId)));

  /* the same asset in the same scan twice must not duplicate */
  store.addAsset({ targetId, kind: 'subdomain', value: 'api.assets.example', scanId: 'scanA' });
  check('a repeated sighting does not duplicate', store.assetsForTarget(targetId).length === 3);

  /* meta survives and is not clobbered by a later null */
  const hostRow = store.assetsForTarget(targetId).find((r) => r.kind === 'host');
  check('meta is stored', /1\.2\.3\.4/.test(hostRow.meta || ''));
  store.addAsset({ targetId, kind: 'host', value: 'api.assets.example', scanId: 'scanB' });
  const hostAfter = store.assetsForTarget(targetId).find((r) => r.kind === 'host');
  check('a later sighting does not erase meta', /1\.2\.3\.4/.test(hostAfter.meta || ''));

  console.log('\nscan delta');

  /* Two, not three: the meta test above re-asserted the host row under scanB,
     which moved its last_scan. That is the intended behaviour - the row belongs
     to the most recent scan that saw it - so the assertion follows it. */
  const a = store.assetDelta(targetId, 'scanA');
  check('scan A saw the two it last touched', a.seen.length === 2, `${a.seen.length}`);
  check('scan A added all three (first ever run)', a.added.length === 3, `${a.added.length}`);

  store.addAsset({ targetId, kind: 'subdomain', value: 'api.assets.example', scanId: 'scanB' });
  store.addAsset({ targetId, kind: 'subdomain', value: 'new.assets.example', scanId: 'scanB' });

  const b = store.assetDelta(targetId, 'scanB');
  /* Three: the host row was reassigned here by the meta test. */
  check('scan B saw what it last touched', b.seen.length === 3, `${b.seen.length}`);
  check('scan B added only the new one', b.added.length === 1, b.added.map((r) => r.value).join(','));
  check('the added one is the right asset', b.added[0] && b.added[0].value === 'new.assets.example');
  check('a re-seen asset is not reported as added',
    !b.added.some((r) => r.value === 'api.assets.example'));
  check('total inventory grew to four', store.assetsForTarget(targetId).length === 4);

  console.log('\nrescan with nothing new');

  store.addAsset({ targetId, kind: 'subdomain', value: 'api.assets.example', scanId: 'scanC' });
  const c = store.assetDelta(targetId, 'scanC');
  check('a rescan with no discovery adds nothing', c.added.length === 0);
  check('but it still reports what it saw', c.seen.length === 1);

  console.log('\nisolation and guards');

  const other = store.createTarget({ apexDomain: 'other.example', wildcardScope: false });
  check('a second target starts empty', store.assetsForTarget(other.id).length === 0);
  store.addAsset({ targetId: other.id, kind: 'subdomain', value: 'api.assets.example', scanId: 'scanA' });
  check('the same value under another target is a separate row',
    store.assetsForTarget(other.id).length === 1 && store.assetsForTarget(targetId).length === 4);

  check('an empty kind is refused', store.addAsset({ targetId, kind: '', value: 'x', scanId: 's' }) === false);
  check('an empty value is refused', store.addAsset({ targetId, kind: 'host', value: '  ', scanId: 's' }) === false);
  store.addAsset({ targetId, kind: 'url', value: 'https://assets.example/' + 'a'.repeat(4000), scanId: 'scanD' });
  const longRow = store.assetsForTarget(targetId).find((r) => r.kind === 'url');
  check('an over-long value is truncated, not rejected', Boolean(longRow) && longRow.value.length <= 2048,
    longRow ? `${longRow.value.length} chars` : 'missing');

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) {
    process.exitCode = 1;
  }
} finally {
  /* Close before removing the tree: an open handle keeps a lock on Windows and
     rmSync fails with EPERM while every assertion passed. */
  try { store.close(); } catch (_) { /* already closed */ }
  try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) { /* best effort */ }
}