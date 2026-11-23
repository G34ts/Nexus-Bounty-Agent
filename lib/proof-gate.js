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

/**
 * Reportability is a second question: a technically confirmed finding is only
 * exportable when `reporting_disposition = 'eligible'` AND triage did not close
 * it as hardening-only. "Real but not payable" (informational, duplicate,
 * excluded, closed) must never leak into a report as a finding, and a candidate
 * must never be counted as one.
 *
 * This is the ONE predicate. The coverage ledger, the proof chips, the candidate
 * appendix and the PDF export all call it, because they disagreed before: the
 * ledger counted disposition alone (a refuted row with an eligible stamp was
 * "reportable") and the proof summary added a triage clause the export did not.
 */

const STATES = ['candidate', 'verified', 'refuted', 'untestable'];

function closedByTriage(finding) {
  return String((finding && finding.triage) || '').startsWith('closed:');
}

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
    && String(finding.reporting_disposition || '').toLowerCase() === 'eligible'
    && !closedByTriage(finding);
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

/**
 * A human label for a finding's proof status, so a report can show what was
 * withheld and why instead of hiding it behind "0 findings". TP/TP-informational
 * are confirmed; FP is refuted; a candidate is unreviewed (not yet FP or TP).
 * `tone` maps to a badge colour: ok / info / bad / warn / muted.
 */
function statusLabel(finding) {
  const state = stateOf(finding);
  const disp = String((finding && finding.reporting_disposition) || '').toLowerCase();
  const triage = String((finding && finding.triage) || '');
  if (state === 'verified') {
    /* Triage closed it as hardening-only. A reviewer may still have confirmed
       it technically, but the export rule keeps it out, so the chip must say
       the same thing rather than promising a reportable row. */
    if (closedByTriage(finding)) return { code: 'TP', text: 'TP · hardening-only', tone: 'muted' };
    return disp === 'eligible'
      ? { code: 'TP', text: 'TP · reportable', tone: 'ok' }
      : { code: 'TP', text: 'TP · informational', tone: 'info' };
  }
  if (state === 'refuted') return { code: 'FP', text: 'FP · refuted', tone: 'bad' };
  if (state === 'untestable') return { code: 'UNTESTABLE', text: 'untestable · needs evidence', tone: 'warn' };
  if (triage.indexOf('closed:') === 0) return { code: 'CANDIDATE', text: 'candidate · hardening-only', tone: 'muted' };
  if (triage === 'needs-control') return { code: 'CANDIDATE', text: 'candidate · needs control', tone: 'warn' };
  return { code: 'CANDIDATE', text: 'candidate · unreviewed', tone: 'muted' };
}

module.exports = { STATES, stateOf, isReportable, reportable, severityCounts, counts, statusLabel, closedByTriage };