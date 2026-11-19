'use strict';

/**
 * NEXUS-BOUNTY :: detector precision
 * ---------------------------------------------------------------------------
 * A detector earns trust from reviewed outcomes, not from how often it fires.
 * Precision = confirmed / (confirmed + refuted). Inconclusive and unreviewed
 * rows are not labels and never enter the denominator.
 *
 * Demotion is deliberately gated: a detector needs at least MIN_LABELS reviewed
 * outcomes before a low precision can change scan behaviour. Below that it is
 * `insufficient`, which is a statement about the sample, not the detector.
 */

const MIN_LABELS = 10;
const DEMOTE_BELOW = 0.5;

function compute(rows = [], { minLabels = MIN_LABELS, threshold = DEMOTE_BELOW } = {}) {
  const byDetector = new Map();
  for (const row of Array.isArray(rows) ? rows : []) {
    const detector = String(row.template_id || row.detector || '(unattributed)');
    if (!byDetector.has(detector)) {
      byDetector.set(detector, { detector, confirmed: 0, refuted: 0, inconclusive: 0, other: 0 });
    }
    const bucket = byDetector.get(detector);
    const assessment = String(row.technical_assessment || '').toLowerCase();
    if (assessment === 'confirmed') bucket.confirmed += 1;
    else if (assessment === 'refuted') bucket.refuted += 1;
    else if (assessment === 'inconclusive') bucket.inconclusive += 1;
    else bucket.other += 1;
  }

  return [...byDetector.values()].map((bucket) => {
    const labels = bucket.confirmed + bucket.refuted;
    const precision = labels ? Number((bucket.confirmed / labels).toFixed(3)) : null;
    const status = !labels
      ? 'unlabelled'
      : labels < minLabels
        ? 'insufficient'
        : precision < threshold
          ? 'demote'
          : 'ok';
    return { ...bucket, labels, precision, status };
  }).sort((a, b) => {
    if (a.status !== b.status) return a.status === 'demote' ? -1 : b.status === 'demote' ? 1 : 0;
    return b.labels - a.labels || a.detector.localeCompare(b.detector);
  });
}

function demoted(rows = [], options = {}) {
  return new Set(compute(rows, options).filter((row) => row.status === 'demote').map((row) => row.detector));
}

module.exports = { MIN_LABELS, DEMOTE_BELOW, compute, demoted };