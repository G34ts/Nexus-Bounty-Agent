'use strict';

/**
 * Backfill triage experiments for reviewed findings that predate the
 * experiment-backed label rule. Dry-run by default; --apply writes one triage
 * experiment per refuted / manually-confirmed eligible finding that has none.
 * Informational and duplicate rows are deliberately skipped.
 *
 * Run: node scripts/backfill-triage-labels.js [--apply]
 */

const store = require('../database/db');

const APPLY = process.argv.includes('--apply');

const candidates = store.listFindings(5000).filter((finding) => {
  const assessment = String(finding.technical_assessment || '');
  if (assessment !== 'confirmed' && assessment !== 'refuted') return false;
  if (finding.reporting_disposition === 'informational' || finding.reporting_disposition === 'duplicate') return false;
  if (assessment === 'confirmed' && finding.reporting_disposition !== 'eligible') return false;
  return !store.hasExperiment(finding.id);
});

console.log(`reviewed findings without an experiment: ${candidates.length}`);
for (const finding of candidates.slice(0, 20)) {
  console.log(`  #${finding.id} ${finding.technical_assessment}/${finding.reporting_disposition} · ${finding.template_id || 'manual'} · ${finding.title}`);
}
if (candidates.length > 20) console.log(`  … ${candidates.length - 20} more`);

if (!APPLY) {
  console.log('\nDRY RUN — pass --apply to attach triage experiments.');
  process.exit(0);
}

let added = 0;
for (const finding of candidates) {
  const assessment = String(finding.technical_assessment);
  const reason = String(finding.review_reason || '');
  const code = reason.split(':')[0] || (assessment === 'refuted' ? 'refutation' : 'manual-confirmation');
  store.addExperiment({
    scanId: finding.scan_id || null,
    targetId: finding.target_id,
    findingId: finding.id,
    stage: 'triage',
    detector: finding.template_id || 'manual-review',
    detectorVersion: 'triage-backfill/1',
    endpoint: finding.endpoint,
    outcome: assessment === 'confirmed' ? 'proven' : 'no-signal',
    reason,
    baselineRef: 'triage:baseline',
    controlRef: assessment === 'refuted' ? `triage:${code}` : 'manual-confirmation',
    evidence: { source: 'triage-backfill', assessment, reason_code: code },
  });
  added += 1;
}
console.log(`\nattached ${added} triage experiment(s).`);
process.exit(0);