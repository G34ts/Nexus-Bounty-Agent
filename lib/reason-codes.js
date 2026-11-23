'use strict';

/**
 * NEXUS-BOUNTY :: review reason codes
 * ---------------------------------------------------------------------------
 * The proof route has accepted `reason_code` since the evidence-led batch, but
 * it only prefixed the code into free text (`status-only: ...`). That made
 * trend summaries depend on a regex over prose an operator can reword, and the
 * 2026-11-23 reviews show why it matters: five refutations all described the
 * same redirect-echo failure, but only two of them named a code.
 *
 * One vocabulary, stored as its own column:
 *   category  what kind of mistake the observation is
 *             (edge, route shape, reflection, auth, state, timing, lab, review)
 *   label     what the analyst picks in the UI
 *
 * Adding a code here is the only place a new reason is allowed. Historical free
 * text is never rewritten; a missing code is `null` and counted as unclassified.
 */

const CODES = [
  { code: 'waf-block', label: 'Edge blocked the request', category: 'edge' },
  { code: 'soft-404', label: 'Catch-all page looks like the route', category: 'route-shape' },
  { code: 'reflection-not-execution', label: 'Input echoed, not executed', category: 'reflection' },
  { code: 'status-only', label: 'Status/length differed, content did not', category: 'route-shape' },
  { code: 'auth-redirect', label: 'Redirect to login was read as access', category: 'auth' },
  { code: 'shared-state', label: 'Both identities saw the same public state', category: 'auth' },
  { code: 'timing-noise', label: 'Timing difference did not reproduce', category: 'timing' },
  { code: 'lab-artifact', label: 'Lab or placeholder host, not the engagement', category: 'lab' },
  { code: 'duplicate', label: 'Same fingerprint already reviewed', category: 'review' },
  { code: 'missing-control', label: 'No benign control was sent', category: 'review' },
  { code: 'manual-confirmation', label: 'Confirmed by analyst evidence', category: 'review' },
  { code: 'other', label: 'Other (note required)', category: 'review' },
];

const BY_CODE = new Map(CODES.map((row) => [row.code, row]));

function normalize(value) {
  const code = String(value || '').trim().toLowerCase();
  return code || null;
}

function isKnown(value) {
  const code = normalize(value);
  return code === null || BY_CODE.has(code);
}

function categoryOf(value) {
  const row = BY_CODE.get(normalize(value));
  return row ? row.category : null;
}

function labelOf(value) {
  const row = BY_CODE.get(normalize(value));
  return row ? row.label : null;
}

function list() {
  return CODES.map((row) => ({ ...row }));
}

module.exports = { CODES, normalize, isKnown, categoryOf, labelOf, list };