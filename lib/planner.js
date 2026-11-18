'use strict';

/**
 * NEXUS-BOUNTY :: recommendation-only planner
 * ---------------------------------------------------------------------------
 * The scan already has an authored stage order. This module produces a second,
 * explainable order that says which reviewed classes are worth testing next on
 * a specific target, and why.
 *
 * It is recommendation-only on purpose:
 *   - it sends no request and writes nothing;
 *   - it never removes a class from the authored plan;
 *   - every row carries the evidence it was scored from and the request cost.
 *
 * The score is a ranking heuristic, not a probability and not a verdict. A
 * class with no attempt on the target is the cheapest information available, so
 * it ranks first; a class already proven ranks last until the target changes; a
 * blocked or rate-limited run outranks a clean one because it is an unknown, not
 * a negative. A clean run older than the re-probe window is treated as stale.
 */

const checklist = require('./checklist');

const REPROBE_DAYS = 14;

function familyCosts() {
  try {
    const map = new Map();
    for (const row of require('./scripts/family-scripts').list()) {
      map.set(String(row.id), Number(row.cost) || 4);
    }
    return map;
  } catch (_) {
    return new Map();
  }
}

function ageDays(createdAt, now) {
  const t = createdAt ? new Date(createdAt).getTime() : NaN;
  if (!Number.isFinite(t)) return null;
  return Math.max(0, (now - t) / 86_400_000);
}

/* Latest state per mapped detector. `rows` may already be latest-per-detector
   (target coverage) or a scan's rows; taking the max id per detector makes the
   function correct for both. */
function latestByDetector(rows = []) {
  const map = new Map();
  for (const row of rows) {
    const id = String(row.detector || '');
    if (!id) continue;
    const previous = map.get(id);
    const key = (value) => Number(value.id) || 0;
    if (!previous || key(row) >= key(previous)) map.set(id, row);
  }
  return map;
}

function classify(historyRows, now) {
  if (!historyRows.length) {
    return { state: 'never-attempted', score: 85, rationale: 'no attempt recorded on this target' };
  }
  const outcomes = historyRows.map((row) => String(row.outcome || ''));
  if (outcomes.includes('proven')) {
    return { state: 'proven', score: 15, rationale: 'already proven on this target; retest only after a change' };
  }
  if (outcomes.includes('inconclusive')) {
    return { state: 'inconclusive', score: 75, rationale: 'a signal was seen but the proof contract was not met' };
  }
  if (outcomes.includes('filtered') || outcomes.includes('throttled')) {
    return { state: 'blocked', score: 70, rationale: 'a block page or rate limit stopped the last attempt - unknown, not clean' };
  }
  if (outcomes.includes('untested')) {
    return { state: 'untested', score: 65, rationale: 'a precondition failed and no request was sent' };
  }
  const newest = historyRows.reduce((best, row) => (Number(row.id) > Number(best.id) ? row : best), historyRows[0]);
  const age = ageDays(newest.created_at, now);
  if (age !== null && age <= REPROBE_DAYS) {
    return { state: 'clean-recent', score: 30, rationale: `app answered with no signal ${age.toFixed(1)} day(s) ago` };
  }
  return {
    state: 'clean-stale',
    score: 58,
    rationale: age === null ? 'clean, age unknown - reassess' : `clean ${age.toFixed(1)} day(s) ago - reassess`,
  };
}

function plan({
  target = {},
  options = {},
  experiments = [],
  assets = [],
  now = Date.now(),
  limit = 20,
} = {}) {
  const latest = latestByDetector(experiments);
  const costs = familyCosts();
  const rows = [];

  for (const cls of checklist.CLASSES || []) {
    const mapped = (cls.families || []).map((family) => ({ family, detector: `family-${family}`, cost: costs.get(String(family)) || 4 }));
    if (!mapped.length) continue;
    /* Accept the historical bare id and the canonical family- id. */
    const history = mapped.map((m) => latest.get(m.detector) || latest.get(m.family)).filter(Boolean);
    const verdict = classify(history, now);
    const estimate = mapped.reduce((sum, m) => sum + m.cost, 0) * 3; // three ranked endpoints per class
    rows.push({
      classId: cls.id,
      label: cls.title || cls.id,
      phase: cls.phase || null,
      state: verdict.state,
      score: verdict.score,
      rationale: verdict.rationale,
      detectors: mapped.map((m) => m.detector),
      families: mapped.map((m) => m.family),
      estimatedRequests: estimate,
      evidence: history.slice(0, 3).map((row) => ({
        detector: row.detector,
        outcome: row.outcome,
        reason: row.reason || null,
        at: row.created_at || null,
      })),
    });
  }

  rows.sort((a, b) => b.score - a.score || String(a.label || a.id).localeCompare(String(b.label || b.id)));
  const selected = rows.slice(0, Math.max(1, Math.min(60, Number(limit) || 20)));

  let cumulative = 0;
  for (const row of selected) {
    cumulative += row.estimatedRequests;
    row.cumulativeRequests = cumulative;
  }

  const budget = Math.max(0, Number(options.scriptBudget) || 200);
  const assetCounts = {};
  for (const row of assets) assetCounts[row.kind] = Number(row.n) || 0;

  return {
    mode: 'recommendation-only',
    target: target.apex_domain || null,
    generated_at: new Date(now).toISOString(),
    window: { reprobeDays: REPROBE_DAYS },
    surface: {
      assets: assetCounts,
      seedUrls: Array.isArray(options.seedUrls) ? options.seedUrls.length : 0,
      note: 'pre-scan planning sees the target record and history, not a crawl; endpoint-level applicability is decided after discovery',
    },
    budget: {
      scriptBudget: budget,
      selectedEstimate: cumulative,
      fits: cumulative <= budget,
      note: 'cost is an estimate at three ranked endpoints per class, not a cap',
    },
    summary: {
      classes: rows.length,
      recommended: selected.length,
      neverAttempted: rows.filter((row) => row.state === 'never-attempted').length,
      blocked: rows.filter((row) => row.state === 'blocked').length,
      inconclusive: rows.filter((row) => row.state === 'inconclusive').length,
    },
    order: selected,
    note: 'the authored scan order still runs; this list is an explanation and a recommendation, never a suppression',
  };
}

module.exports = { plan, classify, latestByDetector, REPROBE_DAYS };