'use strict';

/**
 * NEXUS-BOUNTY :: proof gate
 * ---------------------------------------------------------------------------
 * A row in `findings` is a candidate until a human or a class verifier says
 * otherwise. The database derives `proof_state` from the review columns:
 *
 *   technical_assessment   proof_state
 *   confirmed              verified
 *   refuted                refuted
 *   inconclusive           untestable
 *   null / unreviewed      candidate
 *
 * Reportability is a second question: a technically confirmed finding is only
 * exportable when `reporting_disposition = 'eligible'`. "Real but not payable"
 * (informational, duplicate, excluded) must never leak into a report as a
 * finding, and a candidate must never be counted as one.
 */

const STATES = ['candidate', 'verified', 'refuted', 'untestable'];

function stateOf(finding) {
  if (!finding) return 'candidate';
  if (finding.proof_state) return String(finding.proof_state);
  switch (String(finding.technical_assessment || '').toLowerCase()) {
    case 'confirmed': return 'verified';
    case 'refuted': return 'refuted';
    case 'inconclusive': return 'untestable';
    default: return 'candidate';
  }
}

function isReportable(finding) {
  return stateOf(finding) === 'verified'
    && String(finding.reporting_disposition || '').toLowerCase() === 'eligible';
}

function reportable(findings = []) {
  return (Array.isArray(findings) ? findings : []).filter(isReportable);
}

function severityCounts(findings = []) {
  const out = { Critical: 0, High: 0, Med: 0, Low: 0 };
  for (const finding of Array.isArray(findings) ? findings : []) {
    if (Object.prototype.hasOwnProperty.call(out, finding.severity)) out[finding.severity] += 1;
  }
  return out;
}

function counts(findings = []) {
  const out = { candidate: 0, verified: 0, refuted: 0, untestable: 0, total: 0, reportable: 0 };
  for (const finding of Array.isArray(findings) ? findings : []) {
    const state = stateOf(finding);
    if (out[state] === undefined) out.candidate += 1;
    else out[state] += 1;
    out.total += 1;
    if (isReportable(finding)) out.reportable += 1;
  }
  return out;
}

module.exports = { STATES, stateOf, isReportable, reportable, severityCounts, counts };