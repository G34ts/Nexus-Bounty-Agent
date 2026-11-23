'use strict';

/**
 * Label provenance, read-only.
 *
 * The learned-ranking gate refuses below 40 labels, and the operator-facing
 * count used to be just `labels.length`. A saved verdict with no linked
 * experiment is excluded by design, but nothing said so: a review could look
 * "done" on the Reviews page and still never count. This report separates:
 *
 *   labelled       verdict + linked attempt  -> counts toward the gate
 *   orphaned       verdict, no link          -> kept, but cannot be a label
 *     recoverable  the scan has an attempt with the same detector; the id is
 *                  printed as a CANDIDATE link. It is not applied here.
 *     unrecoverable no attempt exists anywhere; the review is evidence the
 *                  judgement happened, not a training example.
 *
 * Triage closures are counted separately: they are the scanner's own
 * disposition and must never be read as analyst labels.
 *
 * Run: node scripts/label-provenance.js [--json]
 */

const store = require('../database/db');
const ranking = require('../lib/ranking');

const asJson = process.argv.includes('--json');
const corpus = store.learningCorpus();
const labels = ranking.labels(corpus);
const provenance = ranking.provenance(corpus);
const gate = ranking.eligible(labels);
const metrics = store.learningMetrics(3650);

if (asJson) {
  console.log(JSON.stringify({ labels: labels.length, gate, provenance, metrics }, null, 2));
  store.close();
  process.exit(0);
}

console.log(`labels usable for ranking : ${labels.length}`);
console.log(`verdicts on record         : ${provenance.reviewed}`);
console.log(`  confirmed                : ${provenance.byAssessment.confirmed}`);
console.log(`  refuted                  : ${provenance.byAssessment.refuted}`);
console.log(`  with a linked attempt    : ${provenance.labelled}`);
console.log(`  without a linked attempt : ${provenance.orphaned} (${provenance.recoverable} recoverable, ${provenance.unrecoverable} unrecoverable)`);

if (Object.keys(provenance.byDisposition).length) {
  console.log('\nlabelled by disposition');
  for (const [disposition, count] of Object.entries(provenance.byDisposition).sort()) {
    console.log(`  ${disposition.padEnd(16)} ${count}`);
  }
}

if (provenance.orphanedRows.length) {
  console.log('\nverdicts excluded from training');
  for (const row of provenance.orphanedRows) {
    const link = row.recoverable ? `candidate experiment #${row.candidate_experiment_id}` : 'no attempt to recover';
    console.log(`  finding #${row.finding_id} · ${row.assessment}/${row.disposition} · ${row.template_id || 'manual'} · ${link}`);
  }
  console.log('\na candidate link is a suggestion, not a backfill: attach it with the');
  console.log('triage backfill only after the attempt really is the one that was judged.');
}

const reasons = store.reviewReasonCounts(3650);
if (reasons.total) {
  console.log('\nreview reason codes (reviewed findings)');
  for (const row of reasons.codes) {
    console.log(`  ${String(row.code).padEnd(26)} ${String(row.total).padStart(4)}  ${row.category || 'unclassified'}`);
  }
  if (reasons.unclassified) console.log(`  ${reasons.unclassified} reviewed row(s) predate reason codes and stay unclassified`);
}

console.log('\ncoverage (not labels)');
console.log(`  auto-closed by triage    : ${metrics.coverage.autoClosed}`);
console.log(`  unreviewed findings      : ${metrics.coverage.unreviewed}`);

console.log('\nprecision readers');
console.log(`  agreement (confirmed/judged)        : ${metrics.reviewed.precision}`);
console.log(`  vulnerability (eligible/eligible+refuted): ${metrics.reviewed.vulnerabilityPrecision}`);
console.log(`  confirmed informational             : ${metrics.reviewed.informational}`);

console.log(`\ngate: ${gate.ok ? 'OPEN' : 'closed'} · ${gate.labels} label(s) · ${gate.classes} class(es) · ${gate.contexts} context(s) · ${gate.hosts} host(s)`);
if (!gate.ok) console.log(`missing: ${gate.missing.join(' · ')}`);

store.close();
process.exit(0);