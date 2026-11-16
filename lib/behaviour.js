'use strict';

/**
 * NEXUS-BOUNTY :: host behaviour and the learning rule
 * ---------------------------------------------------------------------------
 * What a scan is allowed to learn from a response, and what it must forget.
 *
 * The rule (docs/proof-contract.md): evidence that the request never reached
 * the application is not evidence about the class. Concretely:
 *
 *   response class        learn "tested, no signal"?
 *   app                   yes
 *   authz / auth          no  - the identity was refused before the handler
 *   challenge / filter    no  - a WAF answered, not the app
 *   rate-limit            no  - and it must trigger backoff, not a block
 *   throttled-backend     no  - the origin is shedding load
 *   server / transport    no  - no application answer to compare against
 *
 * Behaviour is derived from experiment rows, never stored twice: the P2 record
 * already carries the context (egress, identity, version) this needs.
 */

const { classify } = require('./backoff');

const LEARNABLE = new Set(['app']);

/** May a clean result in this class teach the planner that the class is absent? */
function learnable(responseClass) {
  return LEARNABLE.has(String(responseClass || '').toLowerCase());
}

/**
 * Group experiment rows by detector and reduce them to the latest fact.
 * `throttles` counts rate-limit rows; a detector with a recent throttle is not
 * "clean", it is "paced" and the planner should slow down rather than skip.
 */
function summarise(rows = []) {
  const byDetector = new Map();
  for (const row of rows) {
    const key = String(row.detector || 'unknown');
    let entry = byDetector.get(key);
    if (!entry) {
      entry = {
        detector: key,
        lastOutcome: null,
        lastClass: null,
        lastSeen: null,
        attempts: 0,
        throttles: 0,
        learnable: false,
      };
      byDetector.set(key, entry);
    }
    entry.attempts += 1;
    if (String(row.outcome) === 'throttled' || String(row.response_class) === 'rate-limit') entry.throttles += 1;
    /* Rows arrive oldest-first from the scanner; the last write wins. */
    entry.lastOutcome = row.outcome || entry.lastOutcome;
    entry.lastClass = row.response_class || entry.lastClass;
    entry.lastSeen = row.created_at || entry.lastSeen;
    entry.learnable = entry.lastOutcome === 'no-signal' && learnable(entry.lastClass);
  }
  return [...byDetector.values()];
}

/**
 * Should the planner try this detector again, and how fast?
 *   probe   - go ahead at the normal pace
 *   pace    - go ahead, but wait retryAfterMs first
 *   retry   - the last attempt never reached the app; try again later
 *   skip    - already tested against the app in this context
 */
function nextAction(summary = {}, now = Date.now(), { reassessDays = 14 } = {}) {
  const outcome = String(summary.lastOutcome || '');
  /* A learned "clean" is a fact with a date on it. Without this, a class that
     was clean once stays buried forever - the blind spot the plan warns about. */
  const lastSeen = Date.parse(summary.lastSeen || '') || 0;
  if (outcome === 'no-signal' && lastSeen && (now - lastSeen) > reassessDays * 86_400_000) {
    return { action: 'probe', reason: `reassessment due (last seen ${new Date(lastSeen).toISOString().slice(0, 10)})` };
  }
  if (summary.throttles > 0 && outcome === 'no-signal' && !learnable(summary.lastClass)) {
    return { action: 'retry', waitMs: Number(summary.waitMs) || 2000, reason: 'throttled before the app answered' };
  }
  if (outcome === 'proven') return { action: 'skip', reason: 'already proven in this context' };
  if (outcome === 'untested') return { action: 'probe', reason: 'never ran' };
  if (outcome === 'no-signal' && learnable(summary.lastClass)) {
    return { action: 'skip', reason: 'tested against the app, no signal' };
  }
  if (!learnable(summary.lastClass) && outcome && outcome !== 'untested') {
    return { action: 'retry', waitMs: 1500, reason: `no application answer (${summary.lastClass || 'unknown'})` };
  }
  return { action: 'probe', reason: 'no usable history' };
}

/** Convenience for a producer that only has a finished response in hand. */
function classOfResponse(response = {}) {
  return classify(response.status, response.headers, response.body);
}

module.exports = { learnable, summarise, nextAction, classOfResponse, LEARNABLE };
