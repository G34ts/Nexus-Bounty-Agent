'use strict';

/**
 * NEXUS-BOUNTY :: strategy ranking (P4 shadow / P5 learned)
 * ---------------------------------------------------------------------------
 * P4 asks for an *ordering* recommendation derived from what the host has
 * already shown, with the reason attached, applied in shadow mode: the scan
 * runs in its usual order and the shadow order is recorded next to it. Nothing
 * is suppressed, so a wrong ranking costs budget, never coverage.
 *
 * P5 turns human labels into that ordering. It is deliberately boring and
 * inspectable: Wilson lower bounds per (class, context), compared against the
 * global rate. No opaque model, and a hard gate - below the label threshold the
 * live order stays authoritative.
 *
 * A detector whose last attempt never reached the application is never ranked
 * first and never learned from; see lib/behaviour.js.
 */

const behaviour = require('./behaviour');

/* Higher runs earlier. A proven detector has already answered, so it is the
   least useful use of the remaining budget; an untested one is the most. */
const PRIORITY = {
  untested: 60,
  retry: 30,
  'no-signal': 10,
  proven: 0,
};

/** Score one detector from its history. Returns null when there is no history. */
function scoreDetector(summary) {
  if (!summary) return { score: PRIORITY.untested, action: 'probe', reason: 'no usable history' };
  const next = behaviour.nextAction(summary);
  const base = PRIORITY[next.action === 'skip' && summary.lastOutcome === 'proven' ? 'proven'
    : summary.learnable ? 'no-signal'
      : next.action === 'retry' ? 'retry' : 'untested'];
  let score = base;
  /* Throttles subtract: a host that just asked for time should be probed later
     in the run, after the quieter detectors, not first. */
  score -= Math.min(20, Number(summary.throttles || 0) * 5);
  return { score, action: next.action, reason: next.reason };
}

/**
 * Order detectors for one host context.
 *   detectors: [{ id, ... }] or ['xss', ...]
 *   rows:      experiment rows for this target (P2)
 * Returns [{ id, score, action, reason }] highest first. Never drops an entry.
 */
function plan(detectors = [], rows = []) {
  const summaries = new Map(behaviour.summarise(rows).map((s) => [s.detector, s]));
  return detectors
    .map((entry, index) => {
      const id = typeof entry === 'string' ? entry : String(entry.id || entry.detector || '');
      const { score, action, reason } = scoreDetector(summaries.get(id));
      return { id, score, action, reason, index };
    })
    .sort((a, b) => (b.score - a.score) || (a.index - b.index));
}

/**
 * Compare the order a scan actually used with the shadow recommendation.
 * `improved` is the number of detectors the ranking moved earlier.
 */
function shadow(baseline = [], ranked = []) {
  const basePos = new Map(baseline.map((id, i) => [id, i]));
  const changes = ranked
    .map((entry, pos) => {
      const id = typeof entry === 'string' ? entry : entry.id;
      const was = basePos.has(id) ? basePos.get(id) : null;
      return was === null ? null : { id, from: was, to: pos, delta: was - pos };
    })
    .filter(Boolean);
  return {
    changed: changes.filter((c) => c.delta !== 0).length,
    improved: changes.filter((c) => c.delta > 0).length,
    changes,
  };
}

/* ------------------------------- P5: learning ---------------------------- */

function wilsonLowerBound(successes, total, z = 1.96) {
  if (!total) return 0;
  const p = successes / total;
  const denom = 1 + (z * z) / total;
  const centre = p + (z * z) / (2 * total);
  const margin = z * Math.sqrt((p * (1 - p) + (z * z) / (4 * total)) / total);
  return Math.max(0, (centre - margin) / denom);
}

const MIN_LABELS = 40;
const MIN_CLASSES = 2;
const MIN_CONTEXTS = 2;

/**
 * Gate: a model trained on one class in one context is a lookup table with a
 * confidence problem. Refuse, and say what is missing.
 */
function eligible(labels = []) {
  const classes = new Set(labels.map((l) => String(l.class || l.family || '')));
  const contexts = new Set(labels.map((l) => String(l.context || 'default')));
  const missing = [];
  if (labels.length < MIN_LABELS) missing.push(`${MIN_LABELS - labels.length} more label(s)`);
  if (classes.size < MIN_CLASSES) missing.push(`${MIN_CLASSES - classes.size} more class(es)`);
  if (contexts.size < MIN_CONTEXTS) missing.push(`${MIN_CONTEXTS - contexts.size} more context(s)`);
  return { ok: missing.length === 0, labels: labels.length, classes: classes.size, contexts: contexts.size, missing };
}

/**
 * Weights per (class × context): the Wilson lower bound of the hit rate minus
 * the global hit rate. Positive means "this class pays off in this context",
 * negative means "stop spending the early budget here".
 */
function calibrate(labels = []) {
  const gate = eligible(labels);
  if (!gate.ok) return { ok: false, gate, weights: {} };
  const total = labels.length;
  const hits = labels.filter((l) => String(l.outcome) === 'proven').length;
  const globalRate = total ? hits / total : 0;
  const buckets = new Map();
  for (const label of labels) {
    const key = `${label.class || label.family || 'unknown'}@${label.context || 'default'}`;
    if (!buckets.has(key)) buckets.set(key, { key, hits: 0, total: 0 });
    const bucket = buckets.get(key);
    bucket.total += 1;
    if (String(label.outcome) === 'proven') bucket.hits += 1;
  }
  const weights = {};
  for (const [key, bucket] of buckets) {
    weights[key] = Number((wilsonLowerBound(bucket.hits, bucket.total) - globalRate).toFixed(4));
  }
  return { ok: true, gate, globalRate: Number(globalRate.toFixed(4)), weights };
}

/**
 * Rank detectors by learned weight for a context, falling back to the P4 order
 * for anything unseen. The result carries `because` so a run can be explained.
 */
function rank(detectors = [], rows = [], model = null, context = 'default') {
  const base = plan(detectors, rows);
  if (!model || !model.ok) return base;
  return base
    .map((entry) => {
      const weight = Number(model.weights[`${entry.id}@${context}`] || 0);
      return { ...entry, weight, because: weight === 0 ? 'no labelled history for this context' : `labelled hit-rate ${weight > 0 ? '+' : ''}${weight}` };
    })
    .sort((a, b) => (b.weight - a.weight) || (b.score - a.score) || 0);
}

/**
 * Training labels come from human reviews, never from the scanner's own
 * confidence. A review is joined to the experiment that produced the finding,
 * so the label carries the detector and the context (egress/identity) the
 * attempt ran in. `inconclusive` is dropped: it is the absence of a decision.
 */
function labels({ reviews = [], experiments = [] } = {}) {
  const byFinding = new Map();
  for (const exp of experiments) {
    if (exp.finding_id && !byFinding.has(Number(exp.finding_id))) byFinding.set(Number(exp.finding_id), exp);
  }
  const out = [];
  for (const review of reviews) {
    const assessment = String(review.technical_assessment || '');
    if (assessment !== 'confirmed' && assessment !== 'refuted') continue;
    const exp = byFinding.get(Number(review.finding_id));
    if (!exp) continue;
    out.push({
      class: String(exp.detector || 'unknown'),
      context: String(exp.identity || (exp.egress === 'proxy' ? 'proxy' : 'direct')),
      detector: String(exp.detector || 'unknown'),
      outcome: assessment === 'confirmed' ? 'proven' : 'no-signal',
      finding_id: Number(review.finding_id),
      detector_version: exp.detector_version || null,
    });
  }
  return out;
}

module.exports = { plan, shadow, scoreDetector, eligible, calibrate, rank, labels, wilsonLowerBound, MIN_LABELS };
