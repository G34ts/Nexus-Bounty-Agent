'use strict';

/**
 * Backfill missing control_ref on experiment rows — from evidence that exists.
 *
 * A review only becomes a training label when the finding has a linked
 * experiment, and `verified + eligible` needs that experiment to carry a
 * control_ref. Many older attempts ran a control but never recorded the
 * reference, so real work is invisible to the label gate.
 *
 * THE RULE: a reference is attached only when a control is genuinely present in
 * stored evidence. Nothing is inferred from the detector's name, the outcome,
 * or what the template "would have" done. A fabricated control_ref is worse
 * than a missing one: it turns an unverified claim into a label and teaches the
 * ranking a lie.
 *
 * Sources, in order of trust:
 *   1. the experiment's own evidence blob (`control`, `controls`, `sequential`)
 *   2. the linked finding's evidence (`evidence.control`, `evidence.computation`)
 *
 * Dry run by default. `--write` applies, and every change is audited.
 *
 *   node scripts/backfill-control-refs.js
 *   node scripts/backfill-control-refs.js --write
 */

const path = require('node:path');

const ROOT = path.join(__dirname, '..');
process.chdir(ROOT);
const store = require(path.join(ROOT, 'database/db'));

const WRITE = process.argv.includes('--write');

function parse(text) {
  try { return JSON.parse(text); } catch (_) { return null; }
}

/** A control description must be a non-empty string or a non-empty object. */
function meaningful(value) {
  if (typeof value === 'string') return value.trim().length > 0;
  if (value && typeof value === 'object') return Object.keys(value).length > 0;
  return false;
}

/**
 * Recover a control reference from stored evidence, or null.
 * Returns { ref, source } so the operator can see exactly where it came from.
 */
function recover(experiment, finding) {
  const ev = parse(experiment.evidence_json);
  if (ev && typeof ev === 'object') {
    if (meaningful(ev.control)) return { ref: 'control:evidence.control', source: 'experiment.evidence.control' };
    if (Array.isArray(ev.controls) && ev.controls.length) {
      const first = String(ev.controls[0]).slice(0, 120);
      return { ref: first.startsWith('control:') ? first : `control:${first}`, source: 'experiment.evidence.controls[0]' };
    }
    /* A race's sequential control is a control: exactly-one-use was verified. */
    if (ev.sequential && ev.sequential.exactlyOne === true) {
      return { ref: 'control:one-use-value', source: 'experiment.evidence.sequential' };
    }
  }

  const proof = finding ? parse(finding.raw_proof) : null;
  const fev = proof && typeof proof === 'object' ? proof.evidence : null;
  if (fev && typeof fev === 'object') {
    if (meaningful(fev.control)) {
      /* Name the control by what it asserts, not by a generic tag, so a later
         reader can tell which alternative explanation was ruled out. */
      const c = fev.control;
      const tag = typeof c === 'object'
        ? (c.meaning ? 'evidence-described' : Object.keys(c).slice(0, 2).join('-'))
        : 'evidence-described';
      return { ref: `control:${String(tag).slice(0, 100)}`, source: 'finding.evidence.control' };
    }
    if (meaningful(fev.computation)) {
      return { ref: 'control:computed-value', source: 'finding.evidence.computation' };
    }
    if (fev.readback && meaningful(fev.readback)) {
      return { ref: 'control:state-readback', source: 'finding.evidence.readback' };
    }
  }
  return null;
}

function main() {
  const db = store.raw;
  const rows = db.prepare(
    "SELECT id, scan_id, detector, outcome, finding_id, endpoint, evidence_json FROM experiments WHERE control_ref IS NULL OR control_ref = '' ORDER BY id"
  ).all();

  const getFinding = db.prepare('SELECT id, raw_proof FROM findings WHERE id = ?');
  /* Some attempt rows were written before finding_id was populated. Matching
     on (scan, detector, endpoint) is a JOIN, not an inference: it locates the
     finding this attempt produced. The control still has to be present in that
     finding's stored evidence, so nothing is invented by the lookup. */
  const byIdentity = db.prepare(
    'SELECT id, raw_proof FROM findings WHERE scan_id = ? AND template_id IN (?, ?) AND endpoint = ? LIMIT 1'
  );
  const update = db.prepare('UPDATE experiments SET control_ref = ? WHERE id = ?');

  const recoverable = [];
  const notRecoverable = [];

  for (const row of rows) {
    let finding = row.finding_id ? getFinding.get(row.finding_id) : null;
    if (!finding && row.scan_id && row.endpoint) {
      const det = String(row.detector || '');
      finding = byIdentity.get(row.scan_id, det, `script:${det}`, row.endpoint) || null;
    }
    const hit = recover(row, finding);
    if (hit) recoverable.push({ ...row, ...hit });
    else notRecoverable.push(row);
  }

  console.log(`\nNEXUS control_ref backfill — ${WRITE ? 'WRITE' : 'DRY RUN'}\n`);
  console.log(`experiments without a control_ref : ${rows.length}`);
  console.log(`recoverable from stored evidence  : ${recoverable.length}`);
  console.log(`not recoverable (left untouched)  : ${notRecoverable.length}`);

  if (recoverable.length) {
    console.log('\nwould attach:');
    for (const r of recoverable.slice(0, 40)) {
      console.log(`  exp ${r.id} · ${r.detector} [${r.outcome}] → ${r.ref}   (${r.source})`);
    }
    if (recoverable.length > 40) console.log(`  … ${recoverable.length - 40} more`);
  }

  if (notRecoverable.length) {
    const byDetector = {};
    for (const r of notRecoverable) byDetector[r.detector] = (byDetector[r.detector] || 0) + 1;
    console.log('\nno control in evidence, by detector:');
    for (const [det, n] of Object.entries(byDetector).sort((a, b) => b[1] - a[1]).slice(0, 20)) {
      console.log(`  ${String(n).padStart(4)}  ${det}`);
    }
    console.log('\nThese are NOT backfilled. Re-run the detector through Proof Lab to earn a');
    console.log('real control; a reference invented here would become a false training label.');
  }

  if (!WRITE) {
    console.log('\nDry run. Re-run with --write to apply.\n');
    return;
  }

  let applied = 0;
  const tx = db.transaction(() => {
    for (const r of recoverable) {
      update.run(r.ref, r.id);
      applied += 1;
    }
  });
  tx();

  store.audit('experiments.control_backfill', {
    examined: rows.length,
    applied,
    notRecoverable: notRecoverable.length,
    sources: recoverable.reduce((acc, r) => { acc[r.source] = (acc[r.source] || 0) + 1; return acc; }, {}),
  });
  console.log(`\nApplied ${applied} reference(s). Audited as experiments.control_backfill.\n`);
}

main();