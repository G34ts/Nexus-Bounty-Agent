'use strict';

/**
 * NEXUS-BOUNTY :: proof provenance
 * ---------------------------------------------------------------------------
 * A claim is only as trustworthy as the code that produced it. Experiments
 * already carry `detector_version`; the bug was that scans stamped the *app*
 * version there, so an experiment from a superseded (buggy) proof logic was
 * indistinguishable from one made by the fixed logic.
 *
 * This module gives each template a stable proof identity — `<id>:proof<N>` —
 * where N is the template's `proofVersion`, bumped only when its proof logic
 * materially changes. An experiment is "stale" when it backs a template whose
 * proof logic has since changed (proofVersion >= 2) but was recorded under a
 * different identity. Stale does not mean false; it means "re-verify before you
 * trust it as a label." Nothing here invents a verdict.
 */

const registry = require('./scripts/registry');

function proofVersionOf(template) {
  const v = Number(template && template.proofVersion);
  return Number.isInteger(v) && v > 0 ? v : 1;
}

function proofIdentity(template) {
  if (!template || !template.id) return null;
  return `${template.id}:proof${proofVersionOf(template)}`;
}

/* Experiments name the detector either `cmd-injection` (library stage) or
   `script:cmd-injection` (proof lab). Normalize to the template id. */
function templateIdOf(detector) {
  return String(detector || '').replace(/^script:/, '');
}

function currentIdentity(detector) {
  const template = registry.get(templateIdOf(detector));
  return template ? proofIdentity(template) : null;
}

/**
 * True when this experiment backs a template whose proof logic changed, but the
 * experiment was recorded under a different (older/legacy) identity. Family,
 * CVE and nuclei detectors are not template-provenance tracked and return false.
 */
function isStale(experiment) {
  if (!experiment) return false;
  const template = registry.get(templateIdOf(experiment.detector));
  if (!template) return false;
  if (proofVersionOf(template) < 2) return false; // logic never changed
  return String(experiment.detector_version || '') !== proofIdentity(template);
}

module.exports = { proofIdentity, proofVersionOf, currentIdentity, templateIdOf, isStale };