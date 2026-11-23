'use strict';

/**
 * NEXUS-BOUNTY :: tool telemetry
 * ---------------------------------------------------------------------------
 * A zero-match summary is not a clean result on its own. The operator needs the
 * numbers that sit beside it: how many requests the tool sent, how many answers
 * matched, how many failed, and what share of its own estimate it reached.
 *
 * Nuclei already reports all four at the end of a run. Until now they existed
 * only as one human-readable log line, so the coverage ledger and the PDF could
 * not show them next to a zero-match headline.
 *
 * Two sources, one shape:
 *   - `recorded`    the stats object persisted when the stage closed
 *   - `legacy-log`  the last `nuclei finished · ...` operator event, parsed
 *
 * A line that does not parse yields null, not zeros: "unknown" and "no errors"
 * are different answers, and the report must be able to say which one it has.
 */

/* `nuclei finished · 7630 request(s) · 0 matched · 4970 error(s) · 3% of its request estimate` */
const SUMMARY = /nuclei finished\s*·\s*([\d,]+)\s*request\(s\)\s*·\s*([\d,]+)\s*matched\s*·\s*([\d,]+)\s*error\(s\)\s*·\s*([\d.]+)%\s*of its request estimate/i;

function int(value) {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(String(value).replace(/,/g, ''));
  return Number.isFinite(n) ? n : null;
}

function parseSummaryLine(line) {
  const m = SUMMARY.exec(String(line || ''));
  if (!m) return null;
  return {
    requests: int(m[1]),
    matches: int(m[2]),
    errors: int(m[3]),
    percent: Number.isFinite(Number(m[4])) ? Number(m[4]) : null,
  };
}

function describe(bundle = {}) {
  let source = null;
  let raw = null;

  const recorded = bundle && typeof bundle === 'object' ? bundle.recorded : null;
  const legacyLine = bundle && typeof bundle === 'object' ? bundle.legacyLine : null;

  if (recorded && typeof recorded === 'object') {
    source = 'recorded';
    raw = recorded;
  } else if (legacyLine) {
    const parsed = parseSummaryLine(legacyLine);
    if (parsed) {
      source = 'legacy-log';
      raw = { ...parsed, recordedAt: null };
    }
  }
  if (!source) return null;

  const requests = int(raw.requests);
  const matches = int(raw.matches);
  const errors = int(raw.errors);
  const percent = raw.percent === null || raw.percent === undefined || raw.percent === ''
    ? null
    : (Number.isFinite(Number(raw.percent)) ? Number(raw.percent) : null);
  const exitCode = int(raw.exitCode);
  const interrupted = Boolean(raw.interrupted || raw.killed || raw.stageShareExpired);

  const notes = [];
  if (requests === null) notes.push('request statistics unavailable');
  if (percent !== null) notes.push('percent is the share of nuclei\'s own request estimate, not application coverage');
  if (interrupted) notes.push('the stage was stopped before it finished');

  return {
    source,
    requests,
    matches,
    errors,
    percent,
    exitCode,
    interrupted,
    durationMs: int(raw.durationMs),
    recordedAt: raw.recordedAt || null,
    note: notes.join(' · ') || null,
  };
}

module.exports = { parseSummaryLine, describe, SUMMARY };