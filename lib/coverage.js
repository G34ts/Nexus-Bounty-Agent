'use strict';

/**
 * NEXUS-BOUNTY :: coverage ledger
 * ---------------------------------------------------------------------------
 * The scanner already answers "what did I find". This module answers the
 * question that has to come first: what did this run actually reach, what did
 * it try, what did each attempt conclude, and what is still unknown?
 *
 * The ledger is deliberately not a "security score". Every number is a count of
 * rows that already exist in `experiments`, `findings` and `assets`, so a
 * reviewer can open the attempt behind it. The distinctions that matter:
 *
 *   not-run          no experiment row in this scan (selection unknown)
 *   untested         a row exists, but a precondition failed and no request was sent
 *   filtered         a request was answered by a block page, not by the app
 *   throttled        a rate limit stopped the attempt; not evidence about the class
 *   tested-no-signal the app answered and the detector saw nothing
 *   inconclusive     the detector saw something it could not prove
 *   proven/refuted   a class-specific proof contract was met
 *
 * A finding is a candidate, not a confirmation. Confirmation is a human review
 * (`technical_assessment`); reportability is a separate disposition.
 */

const OUTCOMES = ['proven', 'refuted', 'inconclusive', 'no-signal', 'filtered', 'throttled', 'untested'];

/* Reportability is not a second opinion. The ledger and the export must answer
   with the same predicate, or a run can show "1 reportable" in coverage and an
   empty PDF. */
const proofGate = require('./proof-gate');
const toolTelemetry = require('./tool-telemetry');
const discoveryTelemetry = require('./discovery-telemetry');

function num(value) {
  const n = Number(value);
  return Number.isFinite(n) ? n : 0;
}

function nameOf(detector) {
  try {
    return require('./attack-names').nameOf(detector);
  } catch (_) {
    return String(detector || 'unknown');
  }
}

function proofMechanisms() {
  try {
    return require('./proof-mechanisms');
  } catch (_) {
    return null;
  }
}

function pct(part, whole) {
  if (!whole) return null;
  return Number(((part / whole) * 100).toFixed(1));
}

/* One state per detector, and the order encodes what a reviewer must see first:
   a proven row outranks a refuted one, and a throttled run is never allowed to
   read as "tested clean". */
function stateOf(counts, attempts) {
  if (!attempts) return 'not-run';
  if (counts.proven > 0) return 'proven';
  if (counts.refuted > 0) return 'refuted';
  if (counts.throttled > 0) return 'throttled';
  if (counts.filtered > 0) return 'filtered';
  if (counts.untested === attempts) return 'untested';
  if (counts.inconclusive > 0) return 'inconclusive';
  return 'tested-no-signal';
}

function zeroCounts() {
  const out = {};
  for (const key of OUTCOMES) out[key] = 0;
  return out;
}

/* Detector rows, one per detector, with the evidence gaps a reviewer needs.
   `findings` counts distinct finding ids linked from experiments (not a title
   match), so a detector cannot inherit another detector's claim. */
function detectorsFrom(experiments = [], findings = []) {
  const findingById = new Map(findings.map((row) => [Number(row.id), row]));
  const byDetector = new Map();

  for (const row of experiments) {
    const id = String(row.detector || 'unknown');
    let entry = byDetector.get(id);
    if (!entry) {
      entry = {
        id,
        name: nameOf(id),
        stages: new Set(),
        attempts: 0,
        outcomes: zeroCounts(),
        endpoints: new Set(),
        identities: new Set(),
        egress: new Set(),
        reasons: new Map(),
        findingIds: new Set(),
        missing: { baseline: 0, test: 0, control: 0, contentType: 0 },
        complete: 0,
        redacted: 0,
      };
      byDetector.set(id, entry);
    }
    entry.attempts += 1;
    if (row.stage) entry.stages.add(String(row.stage));
    const outcome = OUTCOMES.includes(row.outcome) ? row.outcome : 'untested';
    entry.outcomes[outcome] += 1;
    if (row.endpoint) entry.endpoints.add(String(row.endpoint));
    if (row.identity) entry.identities.add(String(row.identity));
    if (row.egress) entry.egress.add(String(row.egress));
    if (row.reason) {
      const reason = String(row.reason).slice(0, 160);
      entry.reasons.set(reason, (entry.reasons.get(reason) || 0) + 1);
    }
    if (row.finding_id) entry.findingIds.add(Number(row.finding_id));
    if (row.finding_ids) {
      const ids = Array.isArray(row.finding_ids) ? row.finding_ids : String(row.finding_ids).split(',');
      for (const idStr of ids) {
        const fid = Number(idStr);
        if (Number.isInteger(fid) && fid > 0) entry.findingIds.add(fid);
      }
    }

    const hasBaseline = Boolean(row.baseline_ref);
    const hasTest = Boolean(row.test_ref);
    const hasControl = Boolean(row.control_ref);
    const hasContentType = Boolean(row.content_type);
    if (!hasBaseline) entry.missing.baseline += 1;
    if (!hasTest) entry.missing.test += 1;
    if (!hasControl) entry.missing.control += 1;
    if (!hasContentType) entry.missing.contentType += 1;
    if (hasBaseline && hasTest && hasControl && hasContentType) entry.complete += 1;
    if (num(row.redacted) > 0) entry.redacted += 1;
  }

  const rows = [];
  for (const entry of byDetector.values()) {
    const linked = [...entry.findingIds].map((id) => findingById.get(id)).filter(Boolean);
    const confirmed = linked.filter((f) => f.technical_assessment === 'confirmed').length;
    const refuted = linked.filter((f) => f.technical_assessment === 'refuted').length;
    const unreviewed = linked.filter((f) => !f.technical_assessment || f.technical_assessment === 'unreviewed').length;
    const state = stateOf(entry.outcomes, entry.attempts);
    const topReasons = [...entry.reasons.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 3)
      .map(([reason, n]) => ({ reason, n }));
    const mechanism = proofMechanisms();
    rows.push({
      id: entry.id,
      name: entry.name,
      mechanism: mechanism ? mechanism.mechanismOf(entry.id) : 'unknown',
      stages: [...entry.stages],
      state,
      attempts: entry.attempts,
      outcomes: entry.outcomes,
      endpoints: entry.endpoints.size,
      identities: [...entry.identities],
      egress: [...entry.egress],
      findings: linked.length,
      confirmed,
      refuted,
      unreviewed,
      /* A throttled or filtered row is an unknown, not a negative. Surface it as
         text so an export cannot round it into "clean". */
      note: state === 'tested-no-signal' ? 'app answered · detector saw no signal'
        : state === 'filtered' ? 'block page / interception · class not tested'
          : state === 'throttled' ? 'rate limited · class not tested'
            : state === 'untested' ? 'precondition failed · no request sent'
              : state === 'inconclusive' ? 'signal seen · proof incomplete'
                : state === 'refuted' ? 'proof attempted · not reproduced'
                  : state === 'proven' ? 'proof contract met · awaiting review'
                    : 'no attempt recorded',
      evidence: {
        attemptsWithControl: entry.attempts - entry.missing.control,
        missing: entry.missing,
        complete: entry.complete,
        redacted: entry.redacted,
      },
      topReasons,
    });
  }

  return rows.sort((a, b) => {
    const rank = { proven: 0, refuted: 1, inconclusive: 2, filtered: 3, throttled: 4, untested: 5, 'tested-no-signal': 6, 'not-run': 7 };
    return (rank[a.state] ?? 9) - (rank[b.state] ?? 9) || b.attempts - a.attempts || a.id.localeCompare(b.id);
  });
}

function build({
  scan = {},
  target = {},
  experiments = [],
  findings = [],
  assets = [],
  crawlArtifact = null,
  endpointArtifact = null,
  registryIds = null,
  applicability = null,
  graph = null,
  telemetry = null,
  discovery = null,
  scope = 'scan',
} = {}) {
  const detectorRows = detectorsFrom(experiments, findings);
  const attempts = experiments.length;

  const byOutcome = zeroCounts();
  for (const row of experiments) {
    const outcome = OUTCOMES.includes(row.outcome) ? row.outcome : 'untested';
    byOutcome[outcome] += 1;
  }

  const reasons = new Map();
  for (const row of experiments) {
    if (!row.reason) continue;
    const reason = String(row.reason).slice(0, 160);
    reasons.set(reason, (reasons.get(reason) || 0) + 1);
  }
  const topReasons = [...reasons.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10)
    .map(([reason, n]) => ({ reason, n }));

  const assetCounts = {};
  let assetTotal = 0;
  for (const row of assets) {
    assetCounts[row.kind] = num(row.n);
    assetTotal += num(row.n);
  }

  const attemptedEndpoints = new Set();
  const identities = new Set();
  const egressSet = new Set();
  for (const row of experiments) {
    if (row.endpoint && row.outcome !== 'untested') attemptedEndpoints.add(String(row.endpoint));
    if (row.identity) identities.add(String(row.identity));
    if (row.egress) egressSet.add(String(row.egress));
  }

  const uniqueDetectors = new Set(detectorRows.map((row) => row.id));
  const stateCounts = {};
  for (const row of detectorRows) stateCounts[row.state] = (stateCounts[row.state] || 0) + 1;

  const confirmed = findings.filter((f) => f.technical_assessment === 'confirmed').length;
  const refuted = findings.filter((f) => f.technical_assessment === 'refuted').length;
  const reviewedInconclusive = findings.filter((f) => f.technical_assessment === 'inconclusive').length;
  const unreviewed = findings.filter((f) => !f.technical_assessment || f.technical_assessment === 'unreviewed').length;
  const eligible = findings.filter((f) => proofGate.isReportable(f)).length;
  const excluded = findings.filter((f) => f.reporting_disposition === 'excluded').length;
  const duplicates = findings.filter((f) => f.reporting_disposition === 'duplicate').length;
  const informational = findings.filter((f) => f.reporting_disposition === 'informational').length;

  const severity = { Critical: 0, High: 0, Med: 0, Low: 0 };
  for (const row of findings) {
    if (severity[row.severity] !== undefined) severity[row.severity] += 1;
  }
  const closedByTriage = findings.filter((f) => String(f.triage || '').startsWith('closed:')).length;
  const keptInconclusive = findings.filter((f) => String(f.triage || '').startsWith('review:')).length;

  /* A label exists only when a human reviewed a finding that has an experiment.
     Count that here so the distance to the learning gate is visible next to the
     coverage it would train on, not in a separate screen. */
  const detectorsWithFinding = new Set();
  const findingHasExperiment = new Set();
  for (const row of experiments) {
    const ids = [];
    if (row.finding_id) ids.push(Number(row.finding_id));
    if (row.finding_ids) {
      const extra = Array.isArray(row.finding_ids) ? row.finding_ids : String(row.finding_ids).split(',');
      for (const idStr of extra) {
        const fid = Number(idStr);
        if (Number.isInteger(fid) && fid > 0) ids.push(fid);
      }
    }
    if (!ids.length) continue;
    for (const fid of ids) findingHasExperiment.add(fid);
    detectorsWithFinding.add(String(row.detector || 'unknown'));
  }
  const labelEligible = findings.filter((f) => findingHasExperiment.has(Number(f.id)));
  const labels = labelEligible.filter((f) => f.technical_assessment === 'confirmed' || f.technical_assessment === 'refuted').length;

  /* Tool telemetry is evidence about the run, not about the target. Keep it in
     its own field so a zero-match summary can be read next to the error count
     that produced it, without being mistaken for application coverage. */
  const nucleiTool = toolTelemetry.describe(telemetry);
  const tooling = nucleiTool ? { nuclei: nucleiTool } : null;

  /* Extracted vs tested is a coverage statement, not a discovery count: a
     mined path with no attempt row is a gap, and the tail of the list is not
     stored for pre-column runs, so `tested` stays null there instead of zero. */
  const discoveryView = discoveryTelemetry.describe(discovery, experiments);

  const known = Array.isArray(registryIds) ? new Set(registryIds.map(String)) : null;
  /* A bare family id is the same detector as its `family-` form. Compare on the
     canonical form or every historical family row looks like an un-run detector
     while the registry entry looks unattempted. */
  const canonical = new Set([...uniqueDetectors].map((id) => (
    id.startsWith('family-') || !known || !known.has(`family-${id}`) ? id : `family-${id}`
  )));
  const notAttemptedFromRegistry = known
    ? [...known].filter((id) => !canonical.has(id)).sort()
    : null;
  const outsideRegistry = known
    ? [...uniqueDetectors].filter((id) => !known.has(id) && !known.has(`family-${id}`)).sort()
    : null;

  /* Evidence completeness is measured twice on purpose:
       - `rows` over every attempt (a clean miss still names what it sent), and
       - `claims` over proven/refuted/inconclusive only, because that is the set a
         reviewer has to reconstruct. Counting a clean miss as "missing a control"
         inflates the gap and teaches the operator to ignore the number.
     A filtered/throttled/untested row makes no claim, so it is not a claim. */
  const CLAIM_OUTCOMES = new Set(['proven', 'refuted', 'inconclusive']);
  const evidenceTotals = { missingBaseline: 0, missingTest: 0, missingControl: 0, missingContentType: 0, complete: 0, redacted: 0 };
  const claims = { total: 0, withBaseline: 0, withTest: 0, withControl: 0, withContentType: 0, complete: 0 };
  for (const row of experiments) {
    const isClaim = CLAIM_OUTCOMES.has(row.outcome);
    if (!row.baseline_ref) evidenceTotals.missingBaseline += 1;
    if (!row.test_ref) evidenceTotals.missingTest += 1;
    if (!row.control_ref) evidenceTotals.missingControl += 1;
    if (!row.content_type) evidenceTotals.missingContentType += 1;
    if (row.baseline_ref && row.test_ref && row.control_ref && row.content_type) evidenceTotals.complete += 1;
    if (num(row.redacted) > 0) evidenceTotals.redacted += 1;
    if (isClaim) {
      claims.total += 1;
      if (row.baseline_ref) claims.withBaseline += 1;
      if (row.test_ref) claims.withTest += 1;
      if (row.control_ref) claims.withControl += 1;
      if (row.content_type) claims.withContentType += 1;
      if (row.baseline_ref && row.test_ref && row.control_ref && row.content_type) claims.complete += 1;
    }
  }

  const funnel = [
    { key: 'assets', label: 'Assets discovered', value: assetTotal, note: Object.keys(assetCounts).length ? Object.entries(assetCounts).map(([k, v]) => `${k} ${v}`).join(' · ') : 'no asset rows for this scan' },
    /* Crawled vs ranked is the distinction that separates a crawl limitation
       from a ranking defect: 2M URLs ranked down to 1 is a bug, 2 URLs ranked to
       1 is the crawler telling the truth about the surface. */
    { key: 'crawled', label: 'Crawled URLs', value: crawlArtifact ? num(crawlArtifact.total) : null, note: crawlArtifact ? `${num(crawlArtifact.parameterised)} with a parameter · ${crawlArtifact.file}` : 'no crawl artifact' },
    { key: 'endpoints', label: 'Endpoints ranked', value: endpointArtifact ? num(endpointArtifact.total) : null, note: endpointArtifact ? `${endpointArtifact.file || 'endpoints.txt'}` : 'no endpoint artifact' },
    { key: 'parameterised', label: 'With a parameter', value: endpointArtifact ? num(endpointArtifact.parameterised) : null, note: 'a URL without one cannot take an injection payload' },
    { key: 'attempted', label: 'Detectors attempted', value: uniqueDetectors.size, note: `${attempts} attempt row(s)` },
    { key: 'candidates', label: 'Candidate findings', value: findings.length, note: `${closedByTriage} closed by triage · ${keptInconclusive} kept as inconclusive` },
    { key: 'confirmed', label: 'Technically confirmed', value: confirmed, note: `${unreviewed} still unreviewed` },
    { key: 'reportable', label: 'Reportable', value: eligible, note: `${excluded} excluded · ${duplicates} duplicate · ${informational} informational` },
  ];

  /* Build the one-line summary from the numbers above. It never says "clean":
     the run is described by what it attempted and what it could not conclude. */
  const parts = [
    `${uniqueDetectors.size} detector(s)`,
    `${attempts} attempt(s)`,
    `${byOutcome.proven} proven`,
    `${byOutcome['no-signal']} no-signal`,
    `${byOutcome.inconclusive} inconclusive`,
    `${byOutcome.filtered} filtered`,
    `${byOutcome.throttled} throttled`,
    `${byOutcome.untested} untested`,
    `${findings.length} candidate(s)`,
    `${confirmed} confirmed`,
  ];
  if (byOutcome.filtered || byOutcome.throttled) {
    parts.push('classes behind an edge/rate limit are unknown, not clean');
  }

  return {
    scope,
    scan: {
      id: scan.id || null,
      status: scan.status || null,
      stage: scan.stage || null,
      started_at: scan.started_at || null,
      finished_at: scan.finished_at || null,
      target: target ? target.apex_domain || null : null,
      options: scan.options || null,
    },
    headline: parts.join(' · '),
    funnel,
    crawl: crawlArtifact,
    attempts: {
      total: attempts,
      detectors: uniqueDetectors.size,
      endpoints: attemptedEndpoints.size,
      identities: [...identities],
      egress: [...egressSet],
    },
    outcomes: { byOutcome, topReasons },
    states: stateCounts,
    findings: {
      total: findings.length,
      severity,
      confirmed,
      refuted,
      inconclusive: reviewedInconclusive,
      unreviewed,
      closedByTriage,
      keptInconclusive,
      reportable: eligible,
      excluded,
      duplicates,
      informational,
    },
    learning: {
      labelEligible: labelEligible.length,
      labels,
      note: labels ? `${labels} reviewed label(s) in this scan` : 'no reviewed label in this scan (a review must be linked to an experiment)',
    },
    evidence: {
      ...evidenceTotals,
      attemptsWithControl: attempts - evidenceTotals.missingControl,
      controlShare: pct(attempts - evidenceTotals.missingControl, attempts),
      claims,
      claimControlShare: pct(claims.withControl, claims.total),
    },
    detectors: detectorRows,
    tooling,
    discovery: discoveryView,
    /* Graph nodes and edges are reported SEPARATELY, as the plan requires: one
       number cannot describe both, and "12" against a label that says "assets"
       would hide whether anything was related. Its own field, not a funnel step,
       so the funnel stays the eight-stage pipeline. */
    graph: graph
      ? {
        nodes: num(graph.nodes),
        edges: num(graph.edges),
        byRelation: Array.isArray(graph.byRelation) ? graph.byRelation : [],
        note: graph.note || 'nodes are the assets the edges touch; edges are graph rows',
      }
      : null,
    mechanisms: (() => {
      const mod = proofMechanisms();
      return mod ? mod.summarise(detectorRows) : null;
    })(),
    applicability,
    gaps: {
      untested: detectorRows.filter((r) => r.state === 'untested').map((r) => ({ id: r.id, name: r.name, topReasons: r.topReasons })),
      filtered: detectorRows.filter((r) => r.state === 'filtered').map((r) => ({ id: r.id, name: r.name, topReasons: r.topReasons })),
      throttled: detectorRows.filter((r) => r.state === 'throttled').map((r) => ({ id: r.id, name: r.name, topReasons: r.topReasons })),
      proven: detectorRows.filter((r) => r.state === 'proven').map((r) => ({ id: r.id, name: r.name, findings: r.findings })),
      notAttemptedFromRegistry,
      outsideRegistry,
      note: 'notAttemptedFromRegistry means no attempt row exists; it does not claim the detector was selected',
    },
    generated_at: new Date().toISOString(),
  };
}

module.exports = { build, stateOf, detectorsFrom, OUTCOMES };