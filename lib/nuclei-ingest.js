'use strict';

/**
 * NEXUS-BOUNTY :: nuclei ingest
 * ---------------------------------------------------------------------------
 * The scan pipeline used to build the nuclei experiment row inline, inside the
 * result loop in server.js. Nothing could drive that path without a real nuclei
 * binary, a target and a template run, so the one producer that writes outside
 * the script engine had no unit test. When it broke the symptom was quiet:
 * `GET /api/findings/:id/reconstruct` reported everything missing.
 *
 * This module owns the row shape. server.js supplies the ids and keeps the
 * scope check, dedupe, triage and finding insert where they belong; here the
 * only job is: given one nuclei JSONL record, return the exact
 * `store.addExperiment()` payload.
 *
 * Invariants:
 *   - the detector names the template, never the scanner build;
 *   - `detectorVersion` is the template version (that is what a later reviewer
 *     is re-running), falling back to `unknown` rather than inventing a value;
 *   - `testRef` points at the finding when the finding insert succeeded; if it
 *     did not, the attempt is still recorded and `testRef` is null;
 *   - `controlRef` is always null: a nuclei match has no control request of its
 *     own, so reconstruction must keep saying so instead of looking complete.
 */

/** Template identity, tolerant of the keys nuclei has used over time. */
function templateIdOf(rec = {}) {
  return String(rec['template-id'] || rec.templateID || rec.template || 'unknown-template');
}

/** Endpoint nuclei matched, in the order the record prefers. */
function endpointOf(rec = {}) {
  return String(rec['matched-at'] || rec.host || rec.url || '').slice(0, 2048);
}

/**
 * Build the experiment payload for one nuclei match.
 *
 * @param {object} rec          one parsed nuclei JSONL record
 * @param {object} ctx
 * @param {string} ctx.scanId
 * @param {number} ctx.targetId
 * @param {number|null} [ctx.findingId]  id returned by store.addFinding, if any
 * @param {string} [ctx.templateId]      already-parsed template id (avoids drift)
 * @param {string|null} [ctx.triage]     triage verdict, used as the reason when
 *                                       the record has no matcher name
 */
function experimentFor(rec = {}, {
  scanId = null,
  targetId = null,
  findingId = null,
  templateId = null,
  triage = null,
  egress = null,
  identity = null,
} = {}) {
  const id = templateId || templateIdOf(rec);
  const info = rec.info || {};
  const endpoint = endpointOf(rec);
  const version = rec['template-version'] || info['template-version'] || 'unknown';
  return {
    scanId,
    targetId,
    findingId: findingId || null,
    stage: 'nuclei',
    detector: `nuclei:${id}`,
    detectorVersion: String(version).slice(0, 60),
    endpoint,
    method: 'GET',
    egress,
    identity,
    responseClass: 'app',
    outcome: 'proven',
    reason: String(rec['matcher-name'] || triage || 'matched').slice(0, 200),
    testRef: findingId ? `finding:${findingId}` : null,
    baselineRef: `baseline:${String(endpoint || '').slice(0, 200)}`,
    budget: { requests: 1 },
  };
}

module.exports = { experimentFor, templateIdOf, endpointOf };
