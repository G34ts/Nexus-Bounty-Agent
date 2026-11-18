'use strict';

/**
 * NEXUS-BOUNTY :: one-time evidence backfill
 * ---------------------------------------------------------------------------
 * Before the vocabulary fix, the family stage wrote two states that its outcome
 * mapper did not know:
 *
 *   inject.js status        stored as        should be
 *   no-signal               inconclusive     no-signal
 *   not-applicable          inconclusive     untested
 *
 * and it wrote bare detector ids (`xss`) while applicability/planner looked for
 * `family-xss`. This script repairs historical rows. It is dry-run by default;
 * pass --write to apply, and it prints exactly what it will change first.
 *
 *   node scripts/backfill-experiments.js           # report only
 *   node scripts/backfill-experiments.js --write   # apply in one transaction
 */

const path = require('node:path');

const WRITE = process.argv.includes('--write');

let Database;
try {
  Database = require('better-sqlite3');
} catch (_) {
  const { DatabaseSync } = require('node:sqlite');
  Database = class { constructor(file) { return new DatabaseSync(file); } };
}

const file = process.env.NEXUS_DB_PATH
  ? path.resolve(process.env.NEXUS_DB_PATH)
  : path.join(__dirname, '..', 'database', 'nexus.db');

const db = new Database(file);

const notApplicable = db.prepare(`
  SELECT COUNT(*) AS n FROM experiments
   WHERE stage = 'family' AND outcome = 'inconclusive'
     AND (reason LIKE '%no endpoint with the shape%' OR reason LIKE '%not-applicable%')
`).get().n;

const cleanMiss = db.prepare(`
  SELECT COUNT(*) AS n FROM experiments
   WHERE stage = 'family' AND outcome = 'inconclusive'
     AND reason LIKE '%verifier did not fire%'
`).get().n;

const bareDetector = db.prepare(`
  SELECT COUNT(*) AS n FROM experiments
   WHERE stage = 'family' AND detector NOT LIKE 'family-%'
     AND detector NOT LIKE 'nuclei:%' AND detector NOT LIKE 'script:%'
`).get().n;

console.log(`database: ${file}`);
console.log(`family 'not applicable' rows stored as inconclusive : ${notApplicable}`);
console.log(`family clean-miss rows stored as inconclusive        : ${cleanMiss}`);
console.log(`family rows with a bare detector id                  : ${bareDetector}`);

if (!WRITE) {
  console.log('\ndry run — pass --write to apply these changes');
  process.exit(0);
}

const tx = db.transaction(() => {
  const a = db.prepare(`
    UPDATE experiments SET outcome = 'untested'
     WHERE stage = 'family' AND outcome = 'inconclusive'
       AND (reason LIKE '%no endpoint with the shape%' OR reason LIKE '%not-applicable%')
  `).run().changes;
  const b = db.prepare(`
    UPDATE experiments SET outcome = 'no-signal'
     WHERE stage = 'family' AND outcome = 'inconclusive'
       AND reason LIKE '%verifier did not fire%'
  `).run().changes;
  const c = db.prepare(`
    UPDATE experiments SET detector = 'family-' || detector
     WHERE stage = 'family' AND detector NOT LIKE 'family-%'
       AND detector NOT LIKE 'nuclei:%' AND detector NOT LIKE 'script:%'
  `).run().changes;
  return { untested: a, noSignal: b, prefixed: c };
});

const applied = tx();
console.log(`\napplied: ${JSON.stringify(applied)}`);
console.log('coverage and planner now read these rows as the same detector/vocabulary as new runs.');