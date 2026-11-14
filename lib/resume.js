'use strict';

/**
 * NEXUS-BOUNTY :: scan resume
 * ---------------------------------------------------------------------------
 * A recon scan is expensive: subdomain enumeration, DNS, HTTP probing and a
 * crawl can take twenty minutes, and nuclei can take another forty. When one
 * dies at the nuclei stage - a killed process, a timeout, a closed laptop - the
 * operator currently starts over from an empty directory and pays for every
 * stage again. The artifacts from the finished stages are still on disk and
 * still valid.
 *
 * This module turns that into a resume: given a dead scan, work out which
 * stages finished, and tell the pipeline to skip them and read their artifacts.
 *
 * The rule that keeps it honest:
 *
 *   **An artifact is only reusable if it is complete.**
 *
 * A stage that was killed mid-write leaves a truncated file. A truncated
 * `subs.txt` is not "some subdomains" - it is a list that silently omits hosts
 * the scan never got to, and every later stage inherits the omission. So
 * reusability is decided by the scan's recorded stage state, not by the file
 * existing. A file is trusted only when the stage that writes it is recorded as
 * completed.
 *
 * The second rule: a resume never changes what a stage WOULD have done. It
 * replays the same artifacts through the same downstream code, so a resumed scan
 * and a fresh one converge on the same result set.
 */

const fs = require('node:fs');
const path = require('node:path');

/**
 * Stage order and the artifacts each one leaves behind.
 *
 * `produces` is the file a later stage reads. A stage is resumable when its
 * recorded status is `completed` AND its produced file exists with content.
 */
const STAGES = [
  { id: 'subfinder', produces: 'subs.txt', needs: [] },
  { id: 'dnsx', produces: 'hosts.txt', needs: ['subs.txt'] },
  { id: 'httpx', produces: 'live.txt', needs: ['hosts.txt'] },
  { id: 'katana', produces: 'endpoints.txt', needs: ['live.txt'] },
  { id: 'nuclei', produces: null, needs: ['endpoints.txt', 'live.txt'] },
];

/** Artifact filename for a scan and a stage. */
function artifactFor(scanId, stageId, logDir) {
  const stage = STAGES.find((s) => s.id === stageId);
  if (!stage || !stage.produces) return null;
  return path.join(logDir, `${scanId}.${stage.produces}`);
}

/**
 * Decide what can be reused for a dead scan.
 *
 * @param {object} input
 * @param {string} input.scanId
 * @param {string} input.logDir
 * @param {Array}  input.events   the scan's stage-state rows: [{ stage, status }]
 * @param {string} [input.from]   force a restart point; everything before it is skipped
 * @returns {object} { stages, skip, startAt, artifacts, reason }
 */
function plan({ scanId, logDir, events = [], from = '' } = {}) {
  /* Latest status per stage. A stage can appear many times (pending, running,
     done); the last row wins. */
  const status = new Map();
  for (const row of events) {
    const id = String(row.stage || row.stage_id || '');
    if (!id) continue;
    status.set(id, String(row.status || '').toLowerCase());
  }

  const skipped = [];
  const artifacts = {};
  let startAt = STAGES[0].id;
  let broke = false;

  for (const stage of STAGES) {
    const state = status.get(stage.id) || 'absent';
    const file = stage.produces ? path.join(logDir, `${scanId}.${stage.produces}`) : null;

    /* `--from <stage>` forces a restart point: everything before it is skipped
       even if the stage would otherwise look incomplete. */
    const forcedRestart = from && stage.id === from;

    if (!broke && !forcedRestart && isReusable(state, file)) {
      skipped.push(stage.id);
      if (file) artifacts[stage.id] = file;
      continue;
    }
    if (!broke) {
      /* The first stage that cannot be reused is where the resume starts. Every
         later stage has to run again regardless, because its input changed. */
      startAt = stage.id;
      broke = true;
    }
  }

  /* `complete` means every stage that produces an artifact was reused. nuclei
     is the terminal stage and produces no file, so including it in the count
     made a fully-reusable scan look incomplete and the pipeline re-ran nuclei
     for no reason. */
  const artifactStages = STAGES.filter((s) => s.produces).length;

  return {
    scanId,
    startAt,
    complete: skipped.filter((id) => STAGES.find((s) => s.id === id)?.produces).length === artifactStages,
    skip: skipped,
    artifacts,
    reason: skipped.length
      ? `resuming at ${startAt} · ${skipped.length} completed stage(s) reused`
      : from
        ? `forced restart at ${from}`
        : 'nothing to reuse, full scan',
  };
}

/**
 * Is a stage's artifact safe to reuse?
 *
 * Two conditions, and the second is the one that matters: the recorded status
 * must be `completed`. A file left by a stage that was killed is a truncated
 * artifact, and a truncated host list is worse than none - it produces a scan
 * that looks complete and silently omits everything after the cut.
 */
function isReusable(recordedStatus, file) {
  if (recordedStatus !== 'completed') return false;
  if (!file) return true; // a stage with no artifact (nuclei) has nothing to check
  try {
    const stat = fs.statSync(file);
    return stat.isFile() && stat.size > 0;
  } catch (_) {
    return false;
  }
}

/**
 * Read a reused artifact so the caller can restore the in-memory state a stage
 * would have produced. Returns [] rather than throwing: a resume that cannot
 * read its own artifact must fall back to running the stage, not crash.
 */
function readEvidence(file) {
  try {
    return fs.readFileSync(file, 'utf8').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  } catch (_) {
    return [];
  }
}

/** Can this scan be resumed at all? */
function resumable(scan) {
  if (!scan) return false;
  const state = String(scan.status || '').toLowerCase();
  /* A completed scan is not "resumable" - it is done. A queued one has not
     started. Only a run that ended early leaves usable artifacts. */
  return state === 'failed' || state === 'killed';
}

module.exports = { STAGES, plan, isReusable, readEvidence, resumable, artifactFor };