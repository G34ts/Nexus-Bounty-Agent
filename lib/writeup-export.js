'use strict';

/**
 * NEXUS-BOUNTY :: bug-bounty writeup export
 * ---------------------------------------------------------------------------
 * A scanner produces evidence. A bounty program accepts a report only when the
 * evidence answers the questions *its* template asks: affected asset,
 * description, impact, steps, proof, and whether the issue is public. Every
 * platform adds its own extras (video, CVSS, remediation), and a report that
 * skips a required line is closed without triage.
 *
 * The export reads the same buildScanReport() model the console renders, so a
 * downloaded writeup can never disagree with the finding list it came from.
 * Program profiles add their section list and their exclusions; without one,
 * the generic HackerOne six-section format is used.
 *
 * Honesty rules baked in:
 *   - a tool finding is `verified = 0`, and the report says so;
 *   - a probe proves the primitive, never a specific CVE (the cveCandidates
 *     list is provenance, not a claim of exploitation);
 *   - no impact sentence is written for a class the evidence does not support.
 */

const { recommendationFor } = require('./report-export');
const reportPresets = require('./report-presets');

const DEFAULT_SECTIONS = [
  'Affected target, feature, or URL',
  'Description of problem',
  'Impact of the issue',
  'Steps to reproduce',
  'Proof of Concept',
  'Is knowledge of this issue currently public?',
];

const SEVERITY_ORDER = ['Critical', 'High', 'Med', 'Low'];

const SEV_CVSS = {
  Critical: '9.0 – 10.0',
  High: '7.0 – 8.9',
  Med: '4.0 – 6.9',
  Low: '0.1 – 3.9',
};

const CLASS_BY_TAG = [
  [/clickjacking/i, 'clickjacking'],
  [/csrf/i, 'csrf'],
  [/cors/i, 'cors'],
  [/open[_-]?redirect|redirect/i, 'open_redirect'],
  [/version|banner|tech/i, 'version_disclosure'],
  [/security[_-]?headers|tls|cookie|csp/i, 'version_disclosure'],
  [/rate[_-]?limit/i, 'rate_limit'],
  [/csv/i, 'csv_injection'],
  [/dos|smuggling|race/i, 'dos'],
];

const IMPACT = {
  xss: 'Script execution in the context of the affected origin. An attacker who convinces a victim to open the crafted URL can act with that user’s session; the exact impact depends on what the session can reach.',
  sqli: 'The endpoint appears to pass input into a SQL query. A working injection can read or modify database content; this report proves the injection primitive, not the full data set.',
  ssrf: 'The server can be made to fetch a destination the attacker chooses, which can expose internal services or cloud metadata. The evidence is the returned internal content, not a blind timing difference.',
  lfi: 'The endpoint can be made to include a file outside its intended directory. A working include can disclose source or configuration; the proof is the file marker returned by the server.',
  cmdi: 'The endpoint appears to execute attacker-supplied shell input. Command execution on the application host is a confidentiality and integrity impact; the proof is the command output in the response.',
  ssti: 'The template engine evaluates attacker-supplied expressions server-side. Depending on the engine this escalates from data disclosure to remote code execution; this report proves the evaluation.',
  open_redirect: 'The application redirects to an attacker-controlled destination. On its own this is low impact; it matters when it feeds an OAuth or password-reset flow.',
  cors: 'A malicious origin can read authenticated responses from this endpoint. The impact is limited to what the session can read without additional user interaction.',
  jwt: 'A forged or unsigned token is accepted, which can bypass authentication. The evidence is a privileged response returned for a token the attacker minted.',
  default_login: 'Default or weak credentials grant access to the affected interface. The impact is the access level of that account, not the login page itself.',
  graphql: 'The schema or a cross-account node read is exposed without the expected authorisation. Introspection alone is informational; an object read is the impact.',
  idor: 'An object belonging to another account is returned to the attacker. The impact is the sensitivity of that object; the proof is a value that exists only in the victim’s object.',
  deser: 'Untrusted serialized input reaches a parser. Depending on the gadget chain this can become code execution; this report proves the parser reachability.',
  proto: 'Prototype pollution changes object behaviour for later requests. The proof is the polluted value reflected by a follow-up request.',
  crlf: 'Attacker input reaches a response header, which can split the response or set cookies. The proof is the injected header name in the raw response.',
  xxe: 'An external entity is resolved by the XML parser, which can disclose files or reach internal services. The proof is the resolved content.',
  nosqli: 'An operator payload changes an authentication or query result. The proof is the successful login or the changed result set.',
  host_header: 'The Host header is trusted for a generated link or redirect. The impact is cache poisoning or a password-reset link pointing at the attacker.',
  generic: 'The affected component returns behaviour an unauthenticated or lower-privileged user should not be able to trigger. Confirm the security boundary before accepting the match.',
};

const TITLEISH = (value) => String(value || '').trim();

function proofOf(finding) {
  try {
    return JSON.parse(finding.raw_proof || '{}') || {};
  } catch (_) {
    return {};
  }
}

function classOf(finding, proof) {
  const hay = `${finding.template_id || ''} ${finding.tags || ''} ${proof.family || ''} ${proof.scriptId || ''} ${finding.title || ''}`;
  for (const [re, id] of CLASS_BY_TAG) {
    if (re.test(hay)) return id;
  }
  if (/family:xss|xss/i.test(hay)) return 'xss';
  if (/sqli/i.test(hay)) return 'sqli';
  if (/ssrf|cloud/i.test(hay)) return 'ssrf';
  if (/lfi|traversal/i.test(hay)) return 'lfi';
  if (/cmdi|command/i.test(hay)) return 'cmdi';
  if (/ssti/i.test(hay)) return 'ssti';
  if (/jwt/i.test(hay)) return 'jwt';
  if (/graphql/i.test(hay)) return 'graphql';
  if (/idor|access[_-]?control/i.test(hay)) return 'idor';
  if (/deser/i.test(hay)) return 'deser';
  if (/proto/i.test(hay)) return 'proto';
  if (/crlf/i.test(hay)) return 'crlf';
  if (/xxe/i.test(hay)) return 'xxe';
  if (/nosql/i.test(hay)) return 'nosqli';
  if (/host[_-]?header/i.test(hay)) return 'host_header';
  if (/default|credential|login/i.test(hay)) return 'default_login';
  return 'generic';
}

function impactOf(finding, proof) {
  const id = classOf(finding, proof);
  const text = IMPACT[id] || IMPACT.generic;
  if (finding.verified) return text;
  return `${text} This is an automated match and is not yet triaged: replay the request below before treating the class as confirmed.`;
}

function hostOf(endpoint) {
  try {
    return new URL(endpoint).host;
  } catch (_) {
    return String(endpoint || '').replace(/^https?:\/\//, '').split('/')[0];
  }
}

function requestFor(finding, proof) {
  if (proof.curl) return String(proof.curl);
  const endpoint = String(finding.endpoint || '');
  if (!endpoint) return '';
  const param = proof.param || '';
  const payload = proof.payload || (Array.isArray(proof.extracted) ? proof.extracted[0] : '');
  try {
    const url = new URL(endpoint);
    if (param && payload && !url.searchParams.has(param)) {
      url.searchParams.set(param, String(payload));
    }
    const method = String(proof.method || 'GET').toUpperCase();
    if (method === 'POST') {
      return `curl -i -sS -X POST '${url.toString()}' \\\n  -H 'Content-Type: ${proof.contentType || 'application/json'}' \\\n  --data '${String(proof.body || proof.payload || '').replace(/'/g, "'\\''")}'`;
    }
    return `curl -i -sS '${url.toString().replace(/'/g, "'\\''")}'`;
  } catch (_) {
    return `curl -i -sS '${endpoint.replace(/'/g, "'\\''")}'`;
  }
}

function evidenceBlock(finding, proof) {
  const lines = [];
  const request = requestFor(finding, proof);
  if (request) lines.push(request);
  if (proof.payload) lines.push(`payload: ${String(proof.payload).slice(0, 400)}`);
  if (proof.param) lines.push(`parameter: ${proof.param}`);
  if (proof.matcher) lines.push(`matcher: ${proof.matcher}`);
  if (Array.isArray(proof.extracted) && proof.extracted.length) {
    for (const value of proof.extracted.slice(0, 6)) lines.push(`matched: ${String(value).slice(0, 300)}`);
  }
  if (proof.evidence && typeof proof.evidence === 'object') {
    for (const [key, value] of Object.entries(proof.evidence).slice(0, 8)) {
      if (value === null || value === undefined || typeof value === 'object') continue;
      lines.push(`evidence.${key}: ${String(value).slice(0, 300)}`);
    }
  }
  if (proof.classification?.['cve-id']) {
    const ids = [].concat(proof.classification['cve-id']).join(', ');
    lines.push(`CVE provenance: ${ids} (the probe proves the primitive; the CVE ids are the matching records)`);
  }
  if (proof.cveCandidates?.length) lines.push(`CVE candidates: ${proof.cveCandidates.join(', ')}`);
  if (!lines.length) lines.push(`endpoint: ${finding.endpoint}`);
  return lines;
}

function severityLine(finding) {
  return `${finding.severity} (CVSS band ${SEV_CVSS[finding.severity] || 'n/a'})`;
}

function publicKnowledge(finding, proof) {
  const cve = proof.classification?.['cve-id'];
  if (cve) {
    const ids = [].concat(cve).join(', ');
    return `The underlying CVE is public (${ids}). This specific instance and deployment are not publicly documented at the time of writing.`;
  }
  if (proof.cveCandidates?.length) {
    return `Matching CVE records are public (${proof.cveCandidates.join(', ')}); this vulnerable instance is not known to be publicly documented.`;
  }
  return 'No. This specific issue is not publicly known at the time of writing; the evidence below has not been published outside this report.';
}

function stepsFor(finding, proof, program) {
  const steps = [];
  const endpoint = finding.endpoint;
  if (program?.auth?.twoFactor) {
    steps.push('Sign in with the program-provided test account and complete the second factor so the session is in the expected state.');
  }
  steps.push(`Send the request below to ${endpoint} from an account you control.`);
  const evidence = evidenceBlock(finding, proof).filter((line) => !line.startsWith('curl '));
  if (evidence.length) {
    steps.push('Keep the response unmodified; the evidence to look for is:');
    for (const line of evidence.slice(0, 4)) steps.push(`   - ${line}`);
  }
  steps.push('Repeat once with a benign value in the same parameter and compare. If the benign value produces the same marker, the observation is reflection or a generic page, not this finding.');
  steps.push('Record the timestamp, the account and the full response, then attach the video walkthrough if the program requires one.');
  return steps;
}

function programFit(finding, proof, program) {
  if (!program) return '';
  const cls = classOf(finding, proof);
  const excluded = new Set(program.config?.reportGate?.excludedClasses || program.reportGate?.excludedClasses || []);
  if (excluded.has(cls)) {
    return `WARNING: this program lists "${cls}" as out of scope. Submit only if the chain demonstrates the impact the policy accepts, otherwise keep it out of the report.`;
  }
  return 'Not in the program’s excluded-class list on the class this finding maps to; the impact threshold still applies.';
}

function orderedFindings(data) {
  return [...(data.findings || [])].sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
      || String(a.title).localeCompare(String(b.title))
  );
}

function sectionValue(name, finding, proof, program, index) {
  switch (name) {
    case 'Affected target, feature, or URL':
      return `\`${finding.endpoint}\``;
    case 'Summary':
    case 'Description of problem':
      return TITLEISH(proof.description)
        || `${finding.title} at ${finding.endpoint}. The request below reaches the application and the recorded evidence shows the class of behaviour described.`;
    case 'Impact of the issue':
      return impactOf(finding, proof);
    case 'Steps to reproduce': {
      /* Nested evidence lines are indented bullets, not steps. Numbering them
         produced a report where "payload: …" was step 4 and the actual
         verification step was step 7. */
      let number = 0;
      return stepsFor(finding, proof, program)
        .map((step) => (/^\s+[-·]/.test(step) ? step : `${(number += 1)}. ${step}`))
        .join('\n');
    }
    case 'Proof of Concept':
      return `\`\`\`http\n${evidenceBlock(finding, proof).join('\n')}\n\`\`\``;
    case 'Is knowledge of this issue currently public?':
      return publicKnowledge(finding, proof);
    case 'Remediation':
      return finding.remediation
        || recommendationFor(finding, proof)
        || 'Apply the fix for the affected component and re-test this exact request; do not close on a version bump alone.';
    default:
      return '';
  }
}

/* The coverage block exists so a writeup can say what was not tested. A report
   that lists zero findings without the funnel reads as "the target is clean",
   which is a claim the scan never made. */
function coverageLines(data) {
  const cov = data && data.coverage;
  if (!cov) return [];
  const lines = [];
  lines.push('## Coverage');
  lines.push('');
  lines.push(`> ${cov.headline}`);
  lines.push('');
  lines.push('| Stage | Count | Note |');
  lines.push('| --- | --- | --- |');
  for (const step of cov.funnel || []) {
    const value = step.value === null || step.value === undefined ? 'no artifact' : String(step.value);
    lines.push(`| ${step.label} | ${value} | ${String(step.note || '').replace(/\|/g, '\\|')} |`);
  }
  lines.push('');
  /* The tool's own counters, next to the funnel rather than inside it: a
     "0 matched" line means something different at 3% of the request estimate
     than at 100%. Numeric unknowns stay "unknown", never zero. */
  const tool = cov.tooling && cov.tooling.nuclei ? cov.tooling.nuclei : null;
  if (tool) {
    const unknown = (value) => (value === null || value === undefined ? 'unknown' : String(value));
    const percent = tool.percent === null || tool.percent === undefined ? '' : ` · ${tool.percent}% of its own request estimate`;
    lines.push(`**Nuclei:** ${unknown(tool.requests)} request(s) · ${unknown(tool.matches)} matched · ${unknown(tool.errors)} error(s)${percent}.`);
    if (tool.source === 'legacy-log') lines.push('_Read from the final summary event of a run recorded before telemetry was stored._');
    lines.push('');
  }
  const disc = cov.discovery;
  if (disc) {
    const unknown = (value) => (value === null || value === undefined ? 'unknown' : String(value));
    const tested = disc.tested === null
      ? 'tested unknown (no stored path list)'
      : `${disc.tested} tested by an attempt · ${disc.untested} without one`;
    lines.push(`**Discovery:** ${unknown(disc.extracted)} extracted · ${tested}${disc.source === 'legacy-log' ? ' · read from the mining log line' : ''}.`);
    lines.push('');
  }
  const classes = cov.applicability && Array.isArray(cov.applicability.classes) ? cov.applicability.classes : [];
  const omitted = classes.filter((row) => row.state === 'omitted').slice(0, 15);
  const partial = classes.filter((row) => row.state === 'partial').slice(0, 15);
  if (omitted.length) {
    lines.push(`**Classes with no attempt in this run:** ${omitted.map((row) => row.label).join(', ')}.`);
    lines.push('');
  }
  if (partial.length) {
    lines.push(`**Classes only partly attempted:** ${partial.map((row) => row.label).join(', ')}.`);
    lines.push('');
  }
  const evidence = cov.evidence || {};
  const claims = evidence.claims || {};
  if (claims.total) {
    lines.push(`**Claims:** ${claims.total} · with a control reference ${claims.withControl} · fully reconstructable ${claims.complete}.`);
    lines.push('');
  }
  return lines;
}

function renderMarkdown(data, options = {}) {
  const scan = data.scan || {};
  const target = data.target || {};
  const program = options.program || null;
  const platformPreset = reportPresets.getPlatformPreset(options.platform);
  const findings = orderedFindings(data);
  const host = target.apex_domain || (findings[0] ? hostOf(findings[0].endpoint) : 'unknown target');
  const rawSections = platformPreset
    ? platformPreset.sections
    : (program?.report?.sections?.length ? program.report.sections : DEFAULT_SECTIONS);
  const sections = rawSections
    .filter((name) => name !== 'Is knowledge of this issue currently public?');
  const publicSection = rawSections
    .includes('Is knowledge of this issue currently public?')
    ? 'Is knowledge of this issue currently public?'
    : '';
  const exclusionCheck = reportPresets.checkProgramExclusions(findings, program);
  const title = findings.length === 1
    ? `${findings[0].title} on ${hostOf(findings[0].endpoint)}`
    : `${findings.length} findings on ${host}`;
  const counts = data.counts || {};
  const lines = [];

  lines.push(`# ${title}`);
  lines.push('');
  if (program) lines.push(`**Program:** ${program.name}`);
  if (platformPreset) lines.push(`**Platform Preset:** ${platformPreset.label}`);
  lines.push(`**Asset:** ${host}`);
  lines.push(`**Reported:** ${new Date().toISOString().slice(0, 10)}`);
  lines.push(`**Scan:** \`${scan.id || 'manual'}\` · ${String(scan.status || '').toUpperCase()} · ${findings.length} reportable finding(s)`);
  if (Number(data.candidateTotal) > 0) {
    lines.push(`**Withheld:** ${Number(data.candidateTotal)} candidate(s) did not pass the proof gate (verified + eligible required)`);
  }
  if (program?.report?.safeHarbor) lines.push('**Safe harbour:** activities were performed in accordance with the published program policy.');
  if (!exclusionCheck.ok) {
    lines.push('');
    lines.push(`> **PRE-EXPORT EXCLUSION WARNING:** ${exclusionCheck.violations.length} finding(s) may match excluded program classes (${exclusionCheck.violations.map((v) => `#${v.findingId || '?'} ${v.matchedExclusion}`).join(', ')}). Verify program eligibility before submitting.`);
  }
  lines.push('');
  lines.push('| Severity | Count |');
  lines.push('| --- | --- |');
  for (const severity of SEVERITY_ORDER) lines.push(`| ${severity} | ${counts[severity] || 0} |`);
  lines.push('');

  lines.push(...coverageLines(data));

  if (!findings.length) {
    lines.push('## No reportable finding');
    lines.push('');
    lines.push('No finding passed the proof gate. That is a negative for the verified surface, not proof that the target is secure.');
    if (Number(data.candidateTotal) > 0) {
      lines.push('');
      lines.push(`${Number(data.candidateTotal)} candidate(s) were persisted but withheld: review them in the Proof queue before reporting.`);
    }
    lines.push('');
    if (data.diagnoses?.length) {
      lines.push('### Diagnostics');
      for (const diagnosis of data.diagnoses) lines.push(`- **${diagnosis.stage}:** ${diagnosis.text}`);
      lines.push('');
    }
    return lines.join('\n');
  }

  findings.forEach((finding, index) => {
    const proof = proofOf(finding);
    const tagged = reportPresets.tagFinding(finding);
    lines.push(`## ${index + 1}. ${finding.title}`);
    lines.push('');
    lines.push(`**Severity:** ${severityLine(finding)}`);
    if (platformPreset) {
      lines.push(`**CWE:** ${tagged.cweId} — ${tagged.cweName}`);
      lines.push(`**CVSS 3.1:** ${tagged.cvssScore.toFixed(1)} (${tagged.cvssRating}) · \`${tagged.cvssVector}\``);
    }
    lines.push('');
    for (const name of sections) {
      const value = sectionValue(name, finding, proof, program, index);
      if (!value) continue;
      lines.push(`### ${name}`);
      lines.push('');
      lines.push(value);
      lines.push('');
    }
    if (publicSection) {
      lines.push(`### ${publicSection}`);
      lines.push('');
      lines.push(publicKnowledge(finding, proof));
      lines.push('');
    }
    /* Remediation is not in every platform template, but a report without a
       fix is a triage question, not a submission. Emit it unless the program's
       own section list already asked for it. */
    if (!sections.includes('Remediation')) {
      lines.push('### Remediation');
      lines.push('');
      lines.push(sectionValue('Remediation', finding, proof, program, index));
      lines.push('');
    }
    const assessment = String(finding.technical_assessment || '').toLowerCase();
    if (!assessment || assessment === 'unreviewed') {
      lines.push('> Status: automated match, **not triaged**. The reproduction above is the verification step; do not claim exploitation beyond the recorded evidence.');
      lines.push('');
    } else if (assessment === 'confirmed') {
      lines.push('> Status: **confirmed** in human review. The recorded reproduction and control are the evidence; do not claim impact beyond them.');
      lines.push('');
    }
    const fit = programFit(finding, proof, program);
    if (fit) {
      lines.push(`> Program fit: ${fit}`);
      lines.push('');
    }
    lines.push('### Supporting evidence');
    lines.push('');
    lines.push('```http');
    lines.push(evidenceBlock(finding, proof).join('\n'));
    lines.push('```');
    lines.push('');
    if (proof.reference) {
      lines.push(`Reference: ${[].concat(proof.reference).join(', ')}`);
      lines.push('');
    }
  });

  if (program?.config?.reportGate?.excludedClasses?.length) {
    lines.push(`**Program gate:** report classes ${program.config.reportGate.excludedClasses.join(', ')} are flagged as out of scope by this program; findings in those classes are marked below the evidence.`);
    lines.push('');
  }
  lines.push('## Methodology and scope');
  lines.push('');
  lines.push(`Testing used the program’s published scope and rate limits${program ? ` (${program.assets?.primaryAsset || host})` : ''}. Requests were limited to ${program ? 'the profile’s configured rate and budget' : 'the scan’s configured rate and budget'}; no denial-of-service, social engineering, physical access or third-party testing was performed.`);
  lines.push('');
  if (program?.report?.videoRequired) {
    lines.push('**Video:** required by this program. Attach the recorded walkthrough of the reproduction; this document is the written half of the submission.');
    lines.push('');
  }
  if (data.challenge || (data.blockedHosts || []).length) {
    const blocked = data.challenge?.blocked || (data.blockedHosts || []).length;
    lines.push(`**Coverage note:** ${blocked} live URL(s) answered with a bot challenge and were excluded from the crawler and template stages. Findings above are from the URLs that answered the application.`);
    lines.push('');
  }
  lines.push('---');
  lines.push(`Generated from NEXUS scan \`${scan.id || 'manual'}\`${program ? ` · program profile \`${program.slug}\`` : ''}.`);

  return lines.join('\n');
}

/* ------------------------------------------------------------------- HTML */

function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function inlineMarkup(text) {
  return esc(text)
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/`([^`]+)`/g, '<code>$1</code>');
}

function markdownToHtmlBlocks(markdown) {
  /* A deliberately small renderer: the writeup is generated by this module, so
     headings, paragraphs, tables, lists and fenced blocks are enough. Using a
     full Markdown dependency for one export is weight without benefit. */
  const lines = String(markdown).split('\n');
  const out = [];
  let inCode = false;
  let list = false;
  let table = false;

  const closeList = () => { if (list) { out.push('</ul>'); list = false; } };
  const closeTable = () => { if (table) { out.push('</tbody></table>'); table = false; } };

  for (const raw of lines) {
    const line = raw.replace(/\r$/, '');
    if (/^```/.test(line)) {
      closeList(); closeTable();
      out.push(inCode ? '</pre>' : '<pre>');
      inCode = !inCode;
      continue;
    }
    if (inCode) { out.push(esc(line)); continue; }
    if (!line.trim()) { closeList(); closeTable(); out.push(''); continue; }
    if (/^\|/.test(line)) {
      if (/^\|\s*---/.test(line)) continue;
      const cells = line.split('|').slice(1, -1).map((cell) => cell.trim());
      if (!table) { out.push('<table><thead><tr>'); out.push(cells.map((c) => `<th>${inlineMarkup(c)}</th>`).join('')); out.push('</tr></thead><tbody>'); table = true; }
      else out.push(`<tr>${cells.map((c) => `<td>${inlineMarkup(c)}</td>`).join('')}</tr>`);
      continue;
    }
    closeTable();
    const heading = /^(#{1,4})\s+(.*)$/.exec(line);
    if (heading) { closeList(); out.push(`<h${heading[1].length}>${inlineMarkup(heading[2])}</h${heading[1].length}>`); continue; }
    if (/^>\s?/.test(line)) { closeList(); out.push(`<blockquote>${esc(line.replace(/^>\s?/, ''))}</blockquote>`); continue; }
    if (/^[-*]\s+/.test(line)) {
      if (!list) { out.push('<ul>'); list = true; }
      out.push(`<li>${inlineMarkup(line.replace(/^[-*]\s+/, ''))}</li>`);
      continue;
    }
    closeList();
    out.push(`<p>${inlineMarkup(line)}</p>`);
  }
  closeList(); closeTable();
  if (inCode) out.push('</pre>');
  return out.join('\n');
}

function renderHtml(data, options = {}) {
  const markdown = renderMarkdown(data, options);
  const host = data.target?.apex_domain || 'report';
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Bug bounty writeup · ${esc(host)}</title>
<style>
  @page { size: A4; margin: 16mm 14mm; }
  body { font: 15px/1.6 -apple-system, "Segoe UI", Roboto, sans-serif; color: #12203a; max-width: 820px; margin: 32px auto; padding: 0 24px; }
  h1 { font-size: 28px; line-height: 1.2; margin: 0 0 18px; }
  h2 { font-size: 21px; margin-top: 32px; border-bottom: 1px solid #d8e0ee; padding-bottom: 4px; }
  h3 { font-size: 15px; margin: 20px 0 4px; color: #33456b; }
  code, pre { font-family: "Cascadia Code", Consolas, monospace; font-size: 12.5px; }
  pre { background: #0b1220; color: #e6edf7; padding: 14px 16px; border-radius: 6px; overflow-x: auto; white-space: pre-wrap; }
  table { border-collapse: collapse; margin: 12px 0; }
  th, td { border: 1px solid #d8e0ee; padding: 6px 12px; text-align: left; }
  blockquote { margin: 12px 0; padding: 10px 14px; background: #fff7e6; border-left: 3px solid #d99000; color: #5c4200; }
  ul { padding-left: 22px; }
  @media print { pre { white-space: pre-wrap; } }
</style></head>
<body>
${markdownToHtmlBlocks(markdown)}
</body></html>`;
}

module.exports = {
  renderMarkdown,
  renderHtml,
  DEFAULT_SECTIONS,
  classOf,
  impactOf,
  proofOf,
};