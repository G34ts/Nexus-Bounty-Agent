'use strict';

/**
 * NEXUS-BOUNTY :: evidence summary
 * ---------------------------------------------------------------------------
 * A finding row carries two different statements that used to be read as one:
 *
 *   observation  what the scanner recorded when it ran the check
 *                (`experiments.outcome`, the response class, whether a control
 *                was actually requested)
 *   review       what a human decided about that observation
 *                (`technical_assessment`, `reporting_disposition`)
 *
 * The five refuted rows in the 2026-11-23 batch all still had a linked attempt
 * recorded as `proven`, because the library stage marks a template "proven"
 * whenever it produced any hit. That is not a lie about the attempt - the check
 * did fire - but it is not a confirmation, and a report that shows only one of
 * the two fields invites the reader to pick the flattering one.
 *
 * This module never changes either record. It states both, flags a positive
 * attempt against a non-positive review, and computes reportability with the
 * one shared predicate.
 */

const proofGate = require('./proof-gate');

/** The attempt a reviewer would reconstruct: the latest positive one, else latest. */
function primaryAttempt(experiments = []) {
  const rows = (Array.isArray(experiments) ? experiments : [])
    .filter(Boolean)
    .slice()
    .sort((a, b) => Number(b.id || 0) - Number(a.id || 0));
  return rows.find((row) => String(row.outcome) === 'proven') || rows[0] || null;
}

function summarise(finding = {}, experiments = []) {
  const attempt = primaryAttempt(experiments);
  const assessment = String(finding.technical_assessment || 'unreviewed');
  const disposition = String(finding.reporting_disposition || 'not_assessed');

  const observation = attempt
    ? {
      outcome: String(attempt.outcome || 'unknown'),
      stage: attempt.stage || null,
      detector: attempt.detector || null,
      detector_version: attempt.detector_version || null,
      response_class: attempt.response_class || null,
      has_baseline: Boolean(attempt.baseline_ref),
      has_test: Boolean(attempt.test_ref),
      has_control: Boolean(attempt.control_ref),
      recorded_at: attempt.created_at || null,
    }
    : null;

  const review = {
    assessment,
    disposition,
    reviewed_at: finding.reviewed_at || null,
    reason: finding.review_reason || null,
    reportable: proofGate.isReportable(finding),
  };

  /* A positive attempt that a reviewer refused is the exact shape that produced
     five false positives in one batch. It is not an error in the data - the
     review is the authoritative decision - but it must be visible. */
  const conflict = Boolean(observation
    && observation.outcome === 'proven'
    && (assessment === 'refuted' || assessment === 'inconclusive'));

  let note;
  if (!observation) note = 'no attempt record; the review stands without one';
  else if (conflict) note = 'the attempt recorded a positive signal; the review did not confirm it';
  else if (assessment === 'confirmed' && !review.reportable) note = 'confirmed but not reportable under the current disposition';
  else if (assessment === 'unreviewed') note = 'no analyst verdict yet';
  else note = null;

  return {
    observation,
    review,
    conflict,
    reportable: review.reportable,
    note,
  };
}

module.exports = { summarise, primaryAttempt };