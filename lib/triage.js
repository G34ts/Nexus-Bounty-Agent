'use strict';

/**
 * NEXUS-BOUNTY :: triage gate
 * ---------------------------------------------------------------------------
 * The writeups KB has carried 24 false-positive classes for a while, and
 * lib/writeups.fpCheck() could print one on demand — but nothing in the scan
 * path ever consulted it. Every finding was persisted, so "the log has a false
 * positive" was true by construction: the tool had the knowledge to reject a
 * class and never asked.
 *
 * This module is that missing call. It runs between a template's finding() and
 * store.addFinding(), and it can end in one of four verdicts:
 *
 *   keep       a proven, payable class - stored with its confidence
 *   downgrade  real but low value (informative hardening) - stored, severity
 *              capped, and labelled so the report never leads with it
 *   close      a known non-payable class (self-XSS, TLS config, headers with
 *              no exploit) - STORED but marked triage='closed:<class>', because
 *              a dropped row loses the evidence that the check ran
 *   drop       structurally impossible (no endpoint, scanner agnostic noise)
 *
 * The rule it will not break: a `confirmed` finding with a control is never
 * closed for being "hardening" unless the class itself is hardening-only. The
 * gate reads the CWE and the proof, not just the template name, because the
 * same template (security-headers) can produce a real finding when a missing
 * CSP lets a demonstrated XSS through and a non-finding when it does not.
 */

const writeups = require('./writeups');
const wafDetect = require('./waf-detect');

/* Classes whose whole existence is informative. A hit here is real and is not
   a payable bug; the program will close it, so the tool should say so before
   the operator spends an hour on a report. Keyed by the FP id in
   lib/writeups.js FALSE_POSITIVES. */
const HARDENING_ONLY = new Set([
  'missing-headers',
  'csp-opinion',
  'tls-config',
  'email-auth',
  'autocomplete-password',
  'version-disclosure',
  'outdated-browser',
]);

/* Templates whose output is only meaningful alongside a second primitive. The
   finding stands when the proof carries a chain, and is closed when it does
   not - that distinction is the whole point of the class. */
const NEEDS_CHAIN = {
  'security-headers': 'missing-headers',
  'csp-weakness-audit': 'csp-opinion',
  'tls-certificate-audit': 'tls-config',
  'sri-missing': 'missing-headers',
  'cookie-attribute-audit': 'missing-headers',
  'http-verbs-allowed': 'version-disclosure',
  'api-version-drift': 'version-disclosure',
  'graphql-introspection': 'graphql-introspection-alone',
  'graphql-field-suggestions': 'graphql-introspection-alone',
  'open-redirect': 'open-redirect-alone',
  'open-redirect-param-scan': 'open-redirect-alone',
  'cors-misconfig': 'cors-permissive',
  'idor-numeric': 'idor-public-object',
  '403-bypass': '403-vs-401',
  'rate-limit-login': 'rate-limit',
  'clickjacking': 'clickjacking-nosensitive',
  'csrf-token-absent': 'csrf-nosensitive',
};

/* A proof string is the finding's own evidence blob. Looking for a control
   marker is a heuristic, but it is the same heuristic the templates already
   use: they record `controlDiffers`, `persistedOnReplay`, `differsFromControl`
   when they ran one. If none of those is present the finding was not
   differentially proven, whatever its confidence claims. */
const CONTROL_MARKERS = [
  'controlDiffers',
  'differsFromControl',
  'persistedOnReplay',
  'controlStatus',
  'control:',
  'baselineDiffers',
  'negativeControl',
];

function hasControl(proof) {
  const text = typeof proof === 'string' ? proof : JSON.stringify(proof || '');
  if (!text) return false;
  return CONTROL_MARKERS.some((marker) => text.includes(marker));
}

function severityRank(value) {
  return { Critical: 0, High: 1, Med: 2, Low: 3 }[value] ?? 4;
}

function capSeverity(severity, cap) {
  /* Lower rank = more severe. Capping means "never rate worse than `cap`", so
     return whichever of the two is LESS severe. The first version returned the
     more severe one, which silently promoted a heuristic guess to Critical. */
  return severityRank(severity) > severityRank(cap) ? severity : cap;
}

/**
 * Decide what to do with one finding before it is stored.
 *
 * @param {object} finding   the object template.run() passed to ctx.finding()
 * @param {object} context   { templateId, targetId }
 * @returns {{verdict, confidence, severity, triage, reason}}
 */
function triage(finding = {}, context = {}) {
  const templateId = String(context.templateId || '').replace(/^script:/, '');
  const severity = finding.severity || 'Med';
  const confidence = String(finding.confidence || '').toLowerCase();
  const proof = finding.evidence || finding.rawProof || '';
  const control = hasControl(proof);

  /* 1. Structural noise: nothing to test, nothing to store. */
  if (!finding.endpoint || !String(finding.endpoint).trim()) {
    return { verdict: 'drop', reason: 'no endpoint - not a request-derived finding' };
  }
  if (finding.error && !finding.payload) {
    return { verdict: 'drop', reason: `transport error, not a finding: ${finding.error}` };
  }

  /* 1b. Did the response actually come from the application?
   *
   * This is the gate that was missing, and on a real two-scan run it accounted
   * for 6 of 11 findings: they were derived from a Cloudflare "Just a moment…"
   * interstitial or a bare 403/404 the check never validated.
   *
   * It only closes on POSITIVE evidence of an edge response. A finding that
   * carries no status at all is not "blocked", it is "unstated" - closing those
   * would turn the gate into a second source of false negatives, which is the
   * same sin in the other direction. Those fall through to the confidence rules
   * below, where a missing control already caps them. */
  const knownStatus = finding.status ?? finding.evidence?.status;
  if (knownStatus !== undefined && knownStatus !== null && knownStatus !== '') {
    const reach = wafDetect.classify(
      { status: knownStatus, body: finding.body ?? finding.evidence?.sample, headers: finding.headers, error: finding.error },
      { expectStatus: finding.expectStatus ?? null },
    );
    if (!reach.reached) {
      return {
        verdict: 'close',
        confidence: 'unproven',
        severity: capSeverity(severity, 'Low'),
        triage: `closed:no-app-response:${reach.kind}`,
        reason: `${reach.detail}; the matcher ran over an edge response, not the application`,
      };
    }
  } else if (finding.body || finding.evidence?.sample) {
    /* No status, but there is a body: a challenge page in it is still proof the
       request was intercepted. */
    const reach = wafDetect.classify({ status: 200, body: finding.body ?? finding.evidence?.sample, headers: finding.headers });
    if (!reach.reached && reach.kind === 'challenge') {
      return {
        verdict: 'close',
        confidence: 'unproven',
        severity: capSeverity(severity, 'Low'),
        triage: `closed:no-app-response:${reach.kind}`,
        reason: `${reach.detail}; the matcher ran over an edge response, not the application`,
      };
    }
  }

  /* 2. A heuristic with no control is a guess. Keep it, but it must be
        labelled so the report cannot cite it as proof. */
  if (confidence === 'heuristic' && !control) {
    return {
      verdict: 'keep',
      confidence: 'heuristic',
      severity: capSeverity(severity, 'Low'),
      triage: 'unproven',
      reason: 'heuristic match with no control; capped at Low until a differential exists',
    };
  }

  /* 3. The class is hardening-only by definition. Real, informative, and the
        program will close it - say so now. */
  const fpClass = NEEDS_CHAIN[templateId] || (finding.fpClass ? String(finding.fpClass) : null);
  if (fpClass && HARDENING_ONLY.has(fpClass)) {
    return {
      verdict: 'close',
      confidence: confidence || 'confirmed',
      severity: capSeverity(severity, 'Low'),
      triage: `closed:${fpClass}`,
      reason: `${fpClass} is informative - ${firstLine(writeups.fpCheck(fpClass))}`,
    };
  }

  /* 4. The class needs a second primitive to be payable. With a control or an
        explicit chain it stands; without one it is a note. */
  if (fpClass && !control) {
    const check = writeups.fpCheck(fpClass) || '';
    /* The class's own "Flip" line is the test it sets itself. If the proof
       does not satisfy it, close rather than report. */
    if (/closes as/i.test(check)) {
      return {
        verdict: 'close',
        confidence: confidence || 'likely',
        severity: capSeverity(severity, 'Low'),
        triage: `closed:${fpClass}`,
        reason: `${fpClass} needs a chain to be payable: ${firstLine(check)}`,
      };
    }
  }

  /* 5. Confirmed with a control, or not one of the known-loose classes. */
  return {
    verdict: 'keep',
    confidence: confidence || (control ? 'confirmed' : 'likely'),
    severity,
    triage: null,
    reason: control ? 'differential control present' : 'no known false-positive class applies',
  };
}

function firstLine(text) {
  return String(text || '').split('\n')[0].slice(0, 160);
}

/**
 * Triage a whole batch, returning the survivors plus a summary an operator can
 * read without opening the table. Closed rows are returned separately, never
 * silently discarded - "the check ran and this is why it does not count" is
 * information, and losing it is how the same false positive returns next week.
 */
function triageAll(findings = [], context = {}) {
  const kept = [];
  const closed = [];
  const dropped = [];
  for (const finding of findings) {
    const decision = triage(finding, context);
    const row = {
      ...finding,
      severity: decision.severity || finding.severity,
      confidence: decision.confidence,
      triage: decision.triage,
      triageReason: decision.reason,
    };
    if (decision.verdict === 'drop') dropped.push(row);
    else if (decision.verdict === 'close') closed.push(row);
    else kept.push(row);
  }
  return {
    kept,
    closed,
    dropped,
    summary: {
      in: findings.length,
      kept: kept.length,
      closed: closed.length,
      dropped: dropped.length,
      closedClasses: [...new Set(closed.map((row) => row.triage))],
    },
  };
}

module.exports = {
  triage,
  triageAll,
  hasControl,
  HARDENING_ONLY,
  NEEDS_CHAIN,
  CONTROL_MARKERS,
};