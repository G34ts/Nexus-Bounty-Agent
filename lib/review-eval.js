'use strict';

/**
 * NEXUS-BOUNTY :: offline review evaluation
 * ---------------------------------------------------------------------------
 * A reviewed batch is the only evidence this tool has about its own judgement.
 * The question is not "how many findings" but whether the four readers agree:
 *
 *   reportability   verified + eligible + open triage (one predicate)
 *   linkage         every verdict has the attempt it judged
 *   evidence        the review names local evidence, or says it cannot
 *   reasons         the recurring mistake, by code, not by regex over prose
 *
 * The evaluation is deterministic: same rows in, same numbers out, no network,
 * no writes. Rates are published with their sample size, and a small sample is
 * labelled as such instead of being rounded into a precision claim.
 */

const proofGate = require('./proof-gate');
const ranking = require('./ranking');

function pct(part, whole) {
  return whole ? Number(((part / whole) * 100).toFixed(1)) : null;
}

function evaluate({
  findings = [],
  corpus = { reviews: [], experiments: [] },
  reasonCounts = null,
  evidence = null,
  telemetry = null,
  windowDays = null,
} = {}) {
  const rows = Array.isArray(findings) ? findings : [];
  const reviewed = rows.filter((f) => ['confirmed', 'refuted'].includes(String(f.technical_assessment || '')));
  const confirmed = reviewed.filter((f) => f.technical_assessment === 'confirmed').length;
  const refuted = reviewed.filter((f) => f.technical_assessment === 'refuted').length;
  const informational = reviewed.filter((f) => f.technical_assessment === 'confirmed'
    && String(f.reporting_disposition || '') === 'informational').length;
  const eligibleConfirmed = reviewed.filter((f) => f.technical_assessment === 'confirmed'
    && String(f.reporting_disposition || '') === 'eligible').length;
  const reportable = rows.filter((f) => proofGate.isReportable(f)).length;
  const closedByTriage = rows.filter((f) => proofGate.closedByTriage(f)).length;

  const byDisposition = {};
  for (const row of reviewed) {
    const key = String(row.reporting_disposition || 'not_assessed');
    byDisposition[key] = (byDisposition[key] || 0) + 1;
  }

  const attemptsByFinding = new Map();
  for (const exp of corpus.experiments || []) {
    const id = Number(exp.finding_id);
    if (!id) continue;
    if (!attemptsByFinding.has(id)) attemptsByFinding.set(id, []);
    attemptsByFinding.get(id).push(exp);
  }
  /* A positive attempt a reviewer refused is the false-positive shape this
     evaluation exists to count. It is not a data error; it is the review doing
     its job, and its frequency says how often the detector over-claims. */
  const conflicts = reviewed.filter((f) => {
    const assessment = String(f.technical_assessment || '');
    if (assessment !== 'refuted' && assessment !== 'inconclusive') return false;
    return (attemptsByFinding.get(Number(f.id)) || []).some((exp) => String(exp.outcome) === 'proven');
  }).length;

  const linkage = ranking.provenance(corpus);
  const judged = confirmed + refuted;

  return {
    windowDays,
    sample: {
      findings: rows.length,
      reviewed: reviewed.length,
      judged,
      confirmed,
      refuted,
      informational,
      eligibleConfirmed,
      closedByTriage,
      smallSample: judged < 30,
      note: judged < 30
        ? 'fewer than 30 judged findings: read rates as descriptions of these rows, not estimates'
        : 'rates are descriptive of this store, not an estimate for other targets',
    },
    reportability: {
      reportable,
      confirmedButWithheld: confirmed - reportable,
      informational,
      byDisposition,
    },
    agreement: {
      confirmed,
      refuted,
      value: judged ? Number((confirmed / judged).toFixed(3)) : null,
      vulnerabilityValue: eligibleConfirmed + refuted
        ? Number((eligibleConfirmed / (eligibleConfirmed + refuted)).toFixed(3))
        : null,
      note: 'agreement counts informational confirmations; vulnerabilityValue counts only eligible ones',
    },
    linkage: {
      reviewed: linkage.reviewed,
      labelled: linkage.labelled,
      orphaned: linkage.orphaned,
      recoverable: linkage.recoverable,
      unrecoverable: linkage.unrecoverable,
      rate: pct(linkage.labelled, linkage.reviewed),
    },
    evidence: evidence
      ? {
        reviews: Number(evidence.reviews) || 0,
        withRefs: Number(evidence.with_refs) || 0,
        withoutRefs: Number(evidence.without_refs) || 0,
        coverage: pct(Number(evidence.with_refs) || 0, Number(evidence.reviews) || 0),
      }
      : null,
    conflicts: {
      count: conflicts,
      rate: pct(conflicts, judged),
      note: 'a positive attempt refused by the review; visible, not an error',
    },
    telemetry: telemetry
      ? {
        scans: Number(telemetry.scans) || 0,
        withTelemetry: Number(telemetry.withTelemetry) || 0,
        withoutTelemetry: Number(telemetry.withoutTelemetry) || 0,
        coverage: pct(Number(telemetry.withTelemetry) || 0, Number(telemetry.scans) || 0),
        legacy: Number(telemetry.legacy) || 0,
      }
      : null,
    reasons: reasonCounts
      ? {
        total: reasonCounts.total,
        unclassified: reasonCounts.unclassified,
        codes: [...(reasonCounts.codes || [])].sort((a, b) => (Number(b.total) || 0) - (Number(a.total) || 0)),
      }
      : null,
  };
}

module.exports = { evaluate };