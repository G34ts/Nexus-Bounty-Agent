'use strict';

/**
 * NEXUS-BOUNTY :: reproduction export
 * ---------------------------------------------------------------------------
 * Turns a finding + its latest experiment into a reproduction recipe a bounty
 * triager can replay: the request, the baseline/test/control comparison, and the
 * ordered steps. It is deliberately honest about provenance — library-stage
 * experiments retain only the request URL and counts, so the recipe says so
 * instead of inventing headers or a body it never stored. Proof-lab experiments
 * retain responses, so those carry real statuses.
 *
 * This is packaging of evidence already gathered. It sends nothing.
 */

function safeParse(text) {
  try { return JSON.parse(text); } catch (_) { return null; }
}

/* Single-quote for a POSIX shell so a URL with & ? $ is replayed verbatim. */
function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function buildRepro(finding, experiment) {
  const limitations = [];
  const ev = experiment ? safeParse(experiment.evidence_json) : null;
  const url = String(finding.endpoint || '');
  const method = String((experiment && experiment.method) || 'GET').toUpperCase();
  const detector = (experiment && experiment.detector) || finding.template_id || 'unknown';

  const curls = [];
  if (url) {
    curls.push(method === 'GET' ? `curl -i ${shellQuote(url)}` : `curl -i -X ${method} ${shellQuote(url)}`);
    if (method !== 'GET') {
      limitations.push('Non-GET request: the body and headers are not retained in evidence; reconstruct them from the detector before replaying.');
    }
  } else {
    limitations.push('No endpoint URL is stored for this finding.');
  }

  const evidence = {
    baseline: (experiment && experiment.baseline_ref) || null,
    test: (experiment && experiment.test_ref) || null,
    control: (experiment && experiment.control_ref) || null,
  };

  const responses = ev && Array.isArray(ev.responses) ? ev.responses : [];
  const observed = responses.slice(-6).map((r) => ({
    status: r && r.status !== undefined ? r.status : null,
    url: r && r.url ? String(r.url) : null,
    blocked: Boolean(r && r.blocked),
  }));
  if (!responses.length) {
    limitations.push('Only the request URL and counts are retained for this experiment; full request/response bodies were not stored. Re-run it in Proof Lab to capture them.');
  }

  const steps = [
    'Send the baseline request and record the response.',
    'Send the test request (the payload is in the URL or body) and record the response.',
    'Compare baseline vs test: the claim holds only if the test response differs in the specific way the detector checks, not merely because it is different.',
    evidence.control
      ? 'Send the control request; it must NOT show the effect. A claim without a passing control is not verified.'
      : 'No control was recorded. Run a benign control before trusting this claim.',
  ];

  return {
    findingId: finding.id,
    title: finding.title,
    severity: finding.severity,
    detector,
    endpoint: url,
    method,
    curls,
    steps,
    evidence,
    observed,
    limitations,
  };
}

function toMarkdown(repro) {
  const lines = [];
  lines.push(`# Reproduction — ${repro.title}`);
  lines.push('');
  lines.push(`- **Severity:** ${repro.severity}`);
  lines.push(`- **Detector:** ${repro.detector}`);
  lines.push(`- **Endpoint:** \`${repro.endpoint}\``);
  lines.push(`- **Method:** ${repro.method}`);
  lines.push('');
  lines.push('## Request');
  lines.push('```bash');
  for (const curl of repro.curls) lines.push(curl);
  lines.push('```');
  lines.push('');
  lines.push('## Steps');
  repro.steps.forEach((step, i) => lines.push(`${i + 1}. ${step}`));
  lines.push('');
  lines.push('## Evidence references');
  lines.push(`- Baseline: ${repro.evidence.baseline || '—'}`);
  lines.push(`- Test: ${repro.evidence.test || '—'}`);
  lines.push(`- Control: ${repro.evidence.control || '— (none recorded)'}`);
  if (repro.observed.length) {
    lines.push('');
    lines.push('## Retained responses');
    for (const r of repro.observed) lines.push(`- ${r.status ?? '?'} ${r.url || ''}${r.blocked ? ' (blocked)' : ''}`);
  }
  if (repro.limitations.length) {
    lines.push('');
    lines.push('## Limitations');
    for (const lim of repro.limitations) lines.push(`- ${lim}`);
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = { buildRepro, toMarkdown, shellQuote };