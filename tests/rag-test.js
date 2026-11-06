'use strict';
/**
 * RAG tests: index, retrieve, commit draft, snapshot round-trip.
 *
 * Runs against a throwaway SQLite file so it never touches database/rag.db, and
 * uses synthetic diffs for the commit draft so the result does not depend on
 * whatever happens to be staged in this checkout.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-rag-'));
process.env.NEXUS_RAG_DB = path.join(tmp, 'rag.db');

const rag = require('../lib/rag');

let passed = 0;
let failed = 0;

async function check(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.log(`  FAIL  ${name} -> ${err.message}`);
  }
}

(async () => {
  await check('indexes the tree into chunks', async () => {
    const result = rag.index({ includeEngagement: false });
    assert.ok(result.files > 5, `expected files, got ${result.files}`);
    assert.ok(result.chunks > 20, `expected chunks, got ${result.chunks}`);
    assert.equal(result.byKind.source, result.chunks);
  });

  await check('retrieves a known sentence with its path and lines', async () => {
    const res = rag.query('shell false argv only', { limit: 5 });
    assert.ok(res.count > 0, 'no hits');
    assert.ok(res.hits.every((hit) => hit.path && hit.snippet));
    const hit = res.hits.find((row) => /README|docs|server\.js/.test(row.path));
    assert.ok(hit, 'expected a source hit');
  });

  await check('rejects a query with no usable tokens', async () => {
    const res = rag.query('   !! ??  ', { limit: 3 });
    assert.equal(res.count, 0);
  });

  await check('drafts a conventional commit from a synthetic diff', async () => {
    const draft = rag.commitMessage({
      diff: '+++ b/server.js\n+app.get(\'/api/new\', handler);\n',
      files: [
        { status: 'M', path: 'server.js' },
        { status: 'A', path: 'lib/new.js' },
        { status: 'M', path: 'tests/new-test.js' },
      ],
    });
    assert.equal(draft.ok, true);
    assert.ok(draft.subject.startsWith('feat'), draft.subject);
    assert.ok(draft.subject.length <= 72, `subject too long: ${draft.subject.length}`);
    assert.equal(draft.stats.added, 1);
    assert.equal(draft.stats.tests, 1);
    assert.ok(draft.body.includes('server.js'));
  });

  await check('docs-only change drafts a docs commit', async () => {
    const draft = rag.commitMessage({ diff: '+hello', files: [{ status: 'M', path: 'README.md' }] });
    assert.ok(draft.subject.startsWith('docs'), draft.subject);
  });

  await check('empty stage is reported, not invented', async () => {
    const draft = rag.commitMessage({ diff: '', files: [] });
    assert.equal(draft.ok, false);
    assert.equal(draft.error, 'NOTHING_STAGED');
  });

  await check('exports a portable snapshot and imports it back', async () => {
    const snap = path.join(tmp, 'rag-index.jsonl');
    const exported = rag.exportTo(snap);
    assert.equal(exported.ok, true);
    assert.ok(exported.chunks > 0);
    const before = rag.stats().total;
    const imported = rag.importFrom(snap);
    assert.equal(imported.ok, true);
    assert.equal(rag.stats().total, before);
  });

  await check('missing snapshot fails closed', async () => {
    const res = rag.importFrom(path.join(tmp, 'nope.jsonl'));
    assert.equal(res.ok, false);
    assert.equal(res.error, 'SNAPSHOT_MISSING');
  });

  rag.close();
  fs.rmSync(tmp, { recursive: true, force: true });

  console.log(`\n  ${passed} passed, ${failed} failed`);
  process.exitCode = failed ? 1 : 0;
})();