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
  /* The action decides the band: a reassessment is an untested-class decision,
     not a "we already cleaned this" one, so it must not inherit the clean band. */
  const base = next.action === 'probe' ? PRIORITY.untested
    : next.action === 'retry' ? PRIORITY.retry
      : summary.lastOutcome === 'proven' ? PRIORITY.proven
        : PRIORITY['no-signal'];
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
function plan(detectors = [], rows = [], { now = Date.now(), reassessDays = 14 } = {}) {
  const summaries = new Map(behaviour.summarise(rows).map((s) => [s.detector, s]));
  return detectors
    .map((entry, index) => {
      const id = typeof entry === 'string' ? entry : String(entry.id || entry.detector || '');
      const summary = summaries.get(id);
      const next = summary ? behaviour.nextAction(summary, now, { reassessDays }) : null;
      const { score, action, reason } = scoreDetector(next ? { ...summary, ...next } : null);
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
const MIN_HOSTS = 2;

/**
 * Gate: a model trained on one class in one context is a lookup table with a
 * confidence problem. Refuse, and say what is missing.
 */
function eligible(labels = []) {
  const classes = new Set(labels.map((l) => String(l.class || l.family || '')));
  const contexts = new Set(labels.map((l) => String(l.context || 'default')));
  const hosts = new Set(labels.map((l) => String(l.host || l.target_id || 'unknown')));
  const months = new Set(labels.map((l) => String(l.created_at || l.at || '').slice(0, 7)).filter(Boolean));
  const missing = [];
  if (labels.length < MIN_LABELS) missing.push(`${MIN_LABELS - labels.length} more label(s)`);
  if (classes.size < MIN_CLASSES) missing.push(`${MIN_CLASSES - classes.size} more class(es)`);
  if (contexts.size < MIN_CONTEXTS) missing.push(`${MIN_CONTEXTS - contexts.size} more context(s)`);
  /* One host with 60 labels is one observation, repeated. */
  if (hosts.size < MIN_HOSTS) missing.push(`${MIN_HOSTS - hosts.size} more host(s)`);
  return {
    ok: missing.length === 0,
    labels: labels.length,
    classes: classes.size,
    contexts: contexts.size,
    hosts: hosts.size,
    timeBuckets: months.size,
    missing,
  };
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
      context: String(exp.identity || (exp.egress === 'proxy' ? 'proxy' : exp.egress === 'browser' ? 'browser' : 'direct')),
      detector: String(exp.detector || 'unknown'),
      outcome: assessment === 'confirmed' ? 'proven' : 'no-signal',
      /* A confirmed informational observation is a real hit and stays `proven`
         for ranking (the detector did answer), but it is NOT a vulnerability
         confirmation. The disposition travels with the label so precision and
         the report can tell the two apart instead of re-deriving it. */
      disposition: String(review.reporting_disposition || 'unstated'),
      assessment,
      finding_id: Number(review.finding_id),
      detector_version: exp.detector_version || null,
      /* The host must survive into the label: `eligible()` refuses a corpus
         that came from one host, and `split({by:'host'})` holds whole hosts
         out. Dropping it here made the 2-host gate impossible to satisfy. */
      host: String(exp.host || exp.target_id || 'unknown'),
      target_id: exp.target_id === undefined ? null : exp.target_id,
      created_at: exp.created_at || review.created_at || null,
    });
  }
  return out;
}

/**
 * Why a judged finding did or did not become a training label.
 *
 * `labels()` is strict by design: a verdict without the attempt it judged is an
 * opinion, not a label. That strictness used to be silent - the corpus gate
 * counted 15 missing labels while a dozen saved reviews sat unused, and the
 * operator could not see that reviewing another finding from the same host
 * would not close the gap.
 *
 * This function reports the split without changing it:
 *   - labelled            verdict + linked experiment (counts toward the gate)
 *   - orphaned            verdict with no link (preserved, excluded)
 *     - recoverable       the scan carries a template-level attempt with the
 *                         same detector: a candidate link, NOT applied here
 *     - unrecoverable     no attempt exists; the review stays, the label cannot
 *
 * Suggested links are never written. A backfill is an explicit operator act.
 */
function provenance({ reviews = [], experiments = [] } = {}) {
  const direct = new Map();
  const byScanDetector = new Map();
  for (const exp of experiments) {
    const fid = exp.finding_id === undefined || exp.finding_id === null ? null : Number(exp.finding_id);
    if (fid && !direct.has(fid)) direct.set(fid, exp);
    if (exp.scan_id && exp.detector) {
      const key = `${exp.scan_id}\u0000${String(exp.detector)}`;
      if (!byScanDetector.has(key)) byScanDetector.set(key, exp);
    }
  }
  const labelled = [];
  const orphaned = [];
  const byAssessment = { confirmed: 0, refuted: 0 };
  const byDisposition = {};
  for (const review of reviews) {
    const assessment = String(review.technical_assessment || '');
    if (assessment !== 'confirmed' && assessment !== 'refuted') continue;
    byAssessment[assessment] += 1;
    const disposition = String(review.reporting_disposition || 'unstated');
    const fid = Number(review.finding_id);
    if (direct.has(fid)) {
      labelled.push({ finding_id: fid, assessment, disposition });
      byDisposition[disposition] = (byDisposition[disposition] || 0) + 1;
      continue;
    }
    const detector = String(review.template_id || '').replace(/^(script|family):/, '');
    const candidate = review.scan_id && detector
      ? byScanDetector.get(`${review.scan_id}\u0000${detector}`) || null
      : null;
    orphaned.push({
      finding_id: fid,
      assessment,
      disposition,
      scan_id: review.scan_id || null,
      template_id: review.template_id || null,
      candidate_experiment_id: candidate ? candidate.id : null,
      recoverable: Boolean(candidate),
    });
  }
  const reviewed = byAssessment.confirmed + byAssessment.refuted;
  return {
    reviewed,
    labelled: labelled.length,
    orphaned: orphaned.length,
    recoverable: orphaned.filter((row) => row.recoverable).length,
    unrecoverable: orphaned.filter((row) => !row.recoverable).length,
    byAssessment,
    byDisposition,
    orphanedRows: orphaned,
  };
}

/**
 * Holdout split. `by: 'host'` leaves whole hosts out (the only split that does
 * not leak: a class that pays on host A says nothing about host B). `by: 'time'`
 * trains on the older part. Returns train/test with no overlap.
 */
function split(labels = [], { by = 'host', ratio = 0.3 } = {}) {
  if (!labels.length) return { train: [], test: [] };
  const keyOf = (label) => (by === 'time'
    ? String(label.created_at || label.at || '')
    : String(label.host || label.target_id || 'unknown'));
  const keys = [...new Set(labels.map(keyOf))].sort();
  const holdout = new Set(keys.slice(-Math.max(1, Math.ceil(keys.length * ratio))));
  const train = [];
  const test = [];
  for (const label of labels) (holdout.has(keyOf(label)) ? test : train).push(label);
  return { train, test };
}

/**
 * Train on the train split, score the holdout. `missedKnown` counts proven
 * findings the ranking would have placed in the bottom half - the failure mode
 * a blind spot hides in. Calibration compares the predicted rate (share of the
 * holdout the model would try first) with the observed rate.
 */
function evaluate(labels = [], { by = 'host', ratio = 0.3 } = {}) {
  const { train, test } = split(labels, { by, ratio });
  const model = calibrate(train);
  if (!model.ok) return { ok: false, reason: 'train split below the gate', gate: model.gate, train: train.length, test: test.length };
  if (!test.length) return { ok: false, reason: 'empty holdout', gate: model.gate, train: train.length, test: 0 };
  const scored = test.map((label) => {
    const key = `${label.class || label.family || 'unknown'}@${label.context || 'default'}`;
    return { ...label, weight: Number(model.weights[key] || 0) };
  });
  const sorted = [...scored].sort((a, b) => b.weight - a.weight);
  const half = Math.max(1, Math.floor(sorted.length / 2));
  const top = sorted.slice(0, half);
  const proven = scored.filter((l) => String(l.outcome) === 'proven');
  const topProven = top.filter((l) => String(l.outcome) === 'proven').length;
  return {
    ok: true,
    by,
    train: train.length,
    test: test.length,
    predictedRate: Number((top.length / scored.length).toFixed(3)),
    observedRate: Number((topProven / Math.max(1, top.length)).toFixed(3)),
    hitRate: Number((proven.length / Math.max(1, scored.length)).toFixed(3)),
    missedKnown: proven.filter((l) => !top.some((t) => t.finding_id && t.finding_id === l.finding_id)).length,
    known: proven.length,
    model: model.weights,
  };
}

module.exports = { plan, shadow, scoreDetector, eligible, calibrate, rank, labels, provenance, split, evaluate, wilsonLowerBound, MIN_LABELS, MIN_HOSTS };
