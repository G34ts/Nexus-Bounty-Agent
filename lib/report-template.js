'use strict';

/**
 * NEXUS-BOUNTY :: critical-finding report template
 * ---------------------------------------------------------------------------
 * A scanner produces evidence; a bounty triager accepts a *report*. This module
 * renders one finding into the nine-section shape a program expects, filled
 * from the evidence the scanner actually persisted, with every sentence that
 * needs human judgement marked `TODO` instead of invented.
 *
 * The shape follows what HackerOne's quality guidance, GitHub's rules and the
 * large-program policies all ask for:
 *
 *   1. Affected target, feature or URL   - asset, endpoint, parameter, auth
 *   2. Description of problem            - what the endpoint did, which trust
 *                                          boundary was crossed, what is *not*
 *                                          proven
 *   3. Impact of the issue               - technical + business (data class,
 *                                          users, money, regulation, reputation)
 *   4. Steps to reproduce                - numbered, from prerequisites to the
 *                                          observed result
 *   5. Proof of Concept                  - request/response, marker
 *   6. Is knowledge public?              - CVE/KEV status, class references
 *   7. Remediation                       - immediate, code, config, D3FEND,
 *                                          detection, verification
 *   8. Supporting evidence               - distinct from the PoC: provenance,
 *                                          timestamps, hashes, negative controls
 *   9. Methodology and scope             - tools, dates, rate, authorisation
 *
 * Honesty rules:
 *   - a tool finding is unverified until a human reproduces it, and section 1
 *     says which of the two this report is;
 *   - a family probe proves the primitive, never a specific CVE — CVE ids are
 *     cited as provenance, with that sentence attached;
 *   - nothing about business loss is invented: those lines are TODOs with the
 *     question the operator must answer.
 */

const { proofOf, classOf } = require('./writeup-export');
const { recommendationFor } = require('./report-export');
const threatMap = require('./threat-map');

const SECTIONS = [
  'Affected target, feature, or URL',
  'Description of problem',
  'Impact of the issue',
  'Steps to reproduce',
  'Proof of Concept',
  'Is knowledge of this issue currently public?',
  'Remediation',
  'Supporting evidence',
  'Methodology and scope',
];

const CVSS = {
  Critical: '9.0 – 10.0',
  High: '7.0 – 8.9',
  Med: '4.0 – 6.9',
  Low: '0.1 – 3.9',
};

const CLASS_LABEL = {
  xss: 'Cross-site scripting',
  sqli: 'SQL injection',
  ssrf: 'Server-side request forgery',
  lfi: 'Path traversal / local file inclusion',
  cmdi: 'OS command injection',
  ssti: 'Server-side template injection',
  deser: 'Unsafe deserialization',
  jwt: 'JWT weakness',
  graphql: 'GraphQL authorization flaw',
  idor: 'Broken object-level authorization (IDOR)',
  bola: 'Broken object-level authorization (BOLA)',
  cors: 'CORS misconfiguration',
  open_redirect: 'Open redirect',
  clickjacking: 'Clickjacking',
  csrf: 'Cross-site request forgery',
  rate_limit: 'Missing rate limit',
  dos: 'Denial of service',
  version_disclosure: 'Information disclosure',
  jndi: 'JNDI injection',
};

/* Strong class signals, checked before the generic tag table: a template that
   carries the `tech` tag used to be filed as "information disclosure" even when
   the title said SQL injection, which is the one line a triager reads first. */
const CLASS_SIGNALS = [
  [/sqli|sql injection|cwe-?89/i, 'sqli'],
  [/command injection|os command|cmdi|shell injection|cwe-?78/i, 'cmdi'],
  [/jndi|log4shell|log4j/i, 'jndi'],
  [/path traversal|directory traversal|lfi|local file inclusion|cwe-?22/i, 'lfi'],
  [/ssti|template injection|cwe-?1336|cwe-?94/i, 'ssti'],
  [/deserial|cwe-?502/i, 'deser'],
  [/ssrf|server-side request|cwe-?918/i, 'ssrf'],
  [/xss|cross-site script|cwe-?79/i, 'xss'],
  [/idor|bola|object-level|object read/i, 'idor'],
  [/jwt/i, 'jwt'],
  [/graphql/i, 'graphql'],
  [/cors/i, 'cors'],
  [/open redirect/i, 'open_redirect'],
  [/clickjack/i, 'clickjacking'],
  [/csrf/i, 'csrf'],
];

function detectClass(finding, proof) {
  const hay = [
    finding.title, finding.template_id, finding.tags,
    proof.family, proof.scriptId, proof.template, proof.cwe, proof.cwes,
  ].filter(Boolean).join(' ');
  for (const [re, id] of CLASS_SIGNALS) {
    if (re.test(hay)) return id;
  }
  return classOf(finding, proof);
}

/* ------------------------------------------------------------------ helpers */

function hostOf(endpoint) {
  try {
    const raw = String(endpoint || '');
    return new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`).hostname;
  } catch (_) {
    return String(endpoint || 'unknown host').replace(/^.*?:\/\//, '').split('/')[0];
  }
}

function pathOf(endpoint) {
  try {
    const raw = String(endpoint || '');
    return new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`).pathname || '/';
  } catch (_) {
    return '/';
  }
}

function list(value) {
  if (Array.isArray(value)) return value.filter(Boolean).map(String);
  if (value === null || value === undefined || value === '') return [];
  return String(value).split(',').map((part) => part.trim()).filter(Boolean);
}

function todo(question) {
  return `<!-- TODO: ${question} -->`;
}

function field(label, value, fallback = null) {
  if (value === null || value === undefined || value === '' || (Array.isArray(value) && !value.length)) {
    return `- **${label}:** ${fallback || todo(`fill in ${label.toLowerCase()}`)}`;
  }
  return `- **${label}:** ${value}`;
}

function code(value) {
  const text = String(value);
  return text.includes('`') ? text : `\`${text}\``;
}

function pretty(value) {
  try {
    return JSON.stringify(value, null, 2);
  } catch (_) {
    return String(value);
  }
}

/** What the evidence actually contains, one line per signal. */
function evidenceLines(proof) {
  const out = [];
  const push = (label, value) => {
    if (value === null || value === undefined || value === '' || (Array.isArray(value) && !value.length)) return;
    out.push(`- **${label}:** ${Array.isArray(value) ? value.map((v) => code(v)).join(', ') : code(value)}`);
  };
  push('Parameter', proof.param);
  push('Payload', proof.payload);
  push('Matcher', proof.matcher);
  push('Marker', proof.marker || proof.evidence?.marker);
  push('HTTP status', proof.evidence?.status);
  push('Response time', proof.evidence?.elapsedMs ? `${proof.evidence.elapsedMs} ms` : null);
  push('Extracted', proof.extracted);
  if (proof.evidence && typeof proof.evidence === 'object') {
    for (const [key, value] of Object.entries(proof.evidence)) {
      if (['marker', 'status', 'elapsedMs'].includes(key)) continue;
      if (value === null || value === undefined || value === '') continue;
      push(key, typeof value === 'object' ? pretty(value) : value);
    }
  }
  return out;
}

/* ------------------------------------------------------------------ renderer */

/**
 * @param {object} input
 * @param {object} input.finding   persisted finding row (raw_proof included)
 * @param {object} [input.target]  targets row (apex_domain, wildcard_scope)
 * @param {object} [input.scan]    scans row
 * @param {object} [input.scope]   matched scope entry ({ type, host, path }) or null
 * @param {object} [input.program] program profile ({ name, url, policy })
 * @param {string[]} [input.artifacts] scan artifact paths that exist
 */
function renderFinding({ finding, target = null, scan = null, scope = null, program = null, artifacts = [], cve = null } = {}) {
  if (!finding) throw new Error('finding is required');
  const proof = proofOf(finding);
  /* A CVE-named template carries no CWE in the proof; the catalog row does, and
     it also names the primitive family the probe stood in for. */
  const klass = (cve && cve.family ? String(cve.family).replace(/^family-/, '') : null) || detectClass(finding, proof);
  const severity = String(finding.severity || 'Unknown');
  const host = hostOf(finding.endpoint);
  const path = pathOf(finding.endpoint);
  const template = String(finding.template_id || proof.template || proof.scriptId || proof.script || 'manual');
  const family = proof.family || (template.startsWith('family:') ? template.slice('family:'.length) : null);
  const cwes = list(proof.cwe || proof.cwes || proof.classification?.cwe || (cve && (cve.cwe || cve.cwes)));
  const cves = list(proof.cveCandidates || proof.cve || proof.classification?.['cve-id']);
  /* Map from the class and CWE we resolved, not only from the finding's tags: a
     CVE-named template carries neither, and that is exactly the case where a
     defender needs the D3FEND control. */
  const threat = threatMap.map({
    family: family ? `family-${String(family).replace(/^family[:-]/, '')}` : null,
    cwe: cwes,
    cve: cves[0] || (cve && cve.id) || null,
    primitive: proof.primitive || null,
  });
  const d3fend = (threat && Array.isArray(threat.d3fend)) ? threat.d3fend : [];
  const remediation = recommendationFor(finding, proof);
  const title = String(finding.title || `${klass || 'Finding'} on ${host}`).replace(/\s+/g, ' ').trim();
  const verifyState = Number(finding.verified) === 1 ? 'manually reproduced by the operator' : 'scanner-reported, not yet manually replayed';
  const evidence = evidenceLines(proof);

  const lines = [];
  const add = (line = '') => lines.push(line);

  add(`# ${title}`);
  add('');
  add(`> Generated from finding **#${finding.id}** · scan ${code(scan?.id || finding.scan_id || 'manual')} · template ${code(template)} · ${verifyState}.`);
  add('> Sections marked `TODO` need operator wording before submission; nothing in this draft invents an impact the evidence does not support.');
  add('');

  add('| Field | Value |');
  add('| --- | --- |');
  add(`| Severity | **${severity}**${CVSS[severity] ? ` (CVSS ${CVSS[severity]})` : ''} |`);
  add(`| Class | ${klass ? `${CLASS_LABEL[klass] || klass} (\`${klass}\`)` : 'unclassified'} |`);
  add(`| CWE | ${cwes.length ? cwes.join(', ') : '—'} |`);
  add(`| Asset | ${code(host)} |`);
  add(`| Endpoint | ${code(finding.endpoint || `/`)} |`);
  add(`| Template / probe | ${code(template)}${family ? ` · family ${code(family)}` : ''} |`);
  add(`| Scan | ${code(scan?.id || finding.scan_id || 'manual')} · ${String(scan?.status || 'n/a').toUpperCase()} |`);
  add(`| First seen / last seen | ${finding.created_at || '—'} / ${finding.created_at || '—'} (seen ${finding.seen_count || 1}×) |`);
  add(`| Verification | ${verifyState} |`);
  add('');

  /* 1 ---------------------------------------------------------------- */
  add(`## 1. Affected target, feature, or URL`);
  add('');
  add(field('Program', program?.name || program?.url));
  add(field('In-scope asset', scope ? `${scope.type} ${scope.host}${scope.path ? scope.path : ''}` : null,
    `${code(host)} — ${todo('cite the scope row or policy URL that authorises this host')}`));
  add(field('Host', code(host)));
  add(field('Endpoint', `${code(String(proof.method || 'GET').toUpperCase())} ${code(finding.endpoint || path)}`));
  add(field('Parameter / input', proof.param ? `${code(proof.param)} — ${todo('query, body field, path segment or header?')}` : null,
    `— ${todo('name the parameter, body field or header the payload reached')}`));
  add(field('Authentication required', null, todo('anonymous, a normal user session, an admin, or a second tenant?')));
  add(field('Environment', null, todo('production, staging, or a per-program test environment — name the base URL')));
  add(field('Feature', null, todo('what the feature does for a legitimate user, in one sentence')));
  add(field('Scanner reference', `finding #${finding.id} · scan ${code(finding.scan_id || 'manual')}${finding.fingerprint ? ` · fingerprint ${code(String(finding.fingerprint).slice(0, 16))}` : ''}`));
  add('');

  /* 2 ---------------------------------------------------------------- */
  add(`## 2. Description of problem`);
  add('');
  add(`${klass ? CLASS_LABEL[klass] || klass : 'The finding'} on ${code(finding.endpoint)}. ${todo('Write 3–6 sentences: what the endpoint normally does, what input you supplied, what the server did with it, and which trust boundary that crosses. A triager must be able to restate the bug after reading this paragraph alone.')}`);
  add('');
  add(field('Class', klass ? `${CLASS_LABEL[klass] || klass} (\`${klass}\`)` : null));
  add(field('CWE', cwes.length ? cwes.map((cwe) => code(cwe)).join(', ') : null,
    `${todo('assign the CWE that matches the primitive')}`));
  add(field('What the evidence proves', proof.evidence?.proof || proof.note || `${todo('one sentence: the marker/response that proves the primitive')}`));
  add(field('What it does not prove', null,
    todo('say plainly what was not established (data volume, privilege level, other tenants). Overstating here is what gets a report closed.')));
  add(field('Variant analysis', null,
    todo('same pattern on other endpoints/params? list the ones you tested and the ones you did not')));
  add('');

  /* 3 ---------------------------------------------------------------- */
  add(`## 3. Impact of the issue`);
  add('');
  add('### Technical impact');
  add('');
  add(`- ${proof.impact || (klass ? CLASS_LABEL[klass] : '') || todo('what an attacker gains technically')}`);
  add(`- **Preconditions:** ${todo('authentication, user interaction, network position, a specific configuration')}`);
  add(`- **Blast radius:** ${todo('one object, one user, one tenant, or every user of the platform?')}`);
  add('');
  add('### Business impact');
  add('');
  add(`- **Data at risk:** ${todo('name the data class the endpoint can reach: PII, KYC documents, card data, API keys, balances')}`);
  add(`- **Users affected:** ${todo('how many accounts/tenants could be reached, and how you estimate it')}`);
  add(`- **Financial exposure:** ${todo('what a successful abuse costs: fraud, refunds, credits, regulatory fines. Give the unit cost × plausible volume, or say the number is unknown')}`);
  add(`- **Regulatory / contractual:** ${todo('GDPR/PII notification, PCI DSS scope, SOC 2, program-specific obligations')}`);
  add(`- **Reputation / trust:** ${todo('what customers or partners would have to be told if this were exploited')}`);
  add(`- **Business disruption:** ${todo('does exploitation stop a flow (payments, login, KYC) or only read data?')}`);
  add('');
  add(`> ${todo('Delete the bullets that do not apply. An impact section that lists every risk is read as no impact at all.')}`);
  add('');

  /* 4 ---------------------------------------------------------------- */
  add(`## 4. Steps to reproduce`);
  add('');
  add('**Prerequisites**');
  add('');
  add(`1. ${todo('an account of the stated role, and how to create it')}`);
  add(`2. ${todo('the tooling used (curl, Burp, browser), and any extension or setting that matters')}`);
  add(`3. ${todo('the base URL / environment and any data the account must already own')}`);
  add('');
  add('**Steps**');
  add('');
  add(`1. Open ${code(finding.endpoint || `https://${host}${path}`)} ${todo('as which user, in which flow')}.`);
  add(`2. ${todo('the exact action that reaches the vulnerable parameter')}`);
  add('3. Send the request below:');
  add('');
  add('```bash');
  add(`curl -sS -X ${String(proof.method || 'GET').toUpperCase()} '${finding.endpoint || `https://${host}${path}`}' \\`);
  if (proof.param) add(`  --data-urlencode '${proof.param}=${proof.payload || '<payload>'}' \\`);
  add(`  -H 'Cookie: <redacted session cookie>'`);
  add('```');
  add('');
  add(`4. Observe ${todo('the exact response signal: marker reflected, file content returned, callback received')}.`);
  add(`5. ${todo('repeat as a second user / without the session to show it is not expected behaviour')}`);
  add('');
  add('**Expected behaviour**');
  add('');
  add(`${todo('what the application should do with that input')}`);
  add('');
  add('**Actual behaviour**');
  add('');
  add(`${proof.evidence?.proof || todo('what actually happened, matching the PoC below')}`);
  add('');

  /* 5 ---------------------------------------------------------------- */
  add(`## 5. Proof of Concept`);
  add('');
  add('**Request**');
  add('');
  add('```http');
  add(`${String(proof.method || 'GET').toUpperCase()} ${path} HTTP/1.1`);
  add(`Host: ${host}`);
  if (proof.param && String(proof.method || 'GET').toUpperCase() === 'GET') {
    add(`  ?${proof.param}=${encodeURIComponent(String(proof.payload || '<payload>'))}`);
  }
  add('Cookie: <redacted>');
  add('');
  add('```');
  add('');
  add('**Response (excerpt)**');
  add('');
  add('```http');
  add('HTTP/1.1 200 OK');
  if (proof.evidence?.status) add(`Status: ${proof.evidence.status}`);
  add('');
  add(`${proof.marker || proof.extracted?.[0] || '<the marker or internal content that proves the primitive>'} ${todo('paste the redacted response excerpt that contains the proof')}`);
  add('```');
  add('');
  if (evidence.length) {
    add('**Evidence**');
    add('');
    add(...evidence);
    add('');
  }
  add(todo('attach a screenshot or short screen recording; blur tokens, PII and anything outside the finding'));
  add('');
  add(`> ${todo('If the payload calls back (JNDI/XXE/SSRF), include the collaborator log line with the timestamp.')}`);
  add('');

  /* 6 ---------------------------------------------------------------- */
  add(`## 6. Is knowledge of this issue currently public?`);
  add('');
  if (cves.length) {
    add(`- **CVE(s) cited by the probe:** ${cves.map((cve) => code(cve)).join(', ')}`);
    add('- **Note:** a family probe proves the primitive; the CVE ids are the band members that map to it, not a claim that the CVE itself was exploited. Say so before a triager assumes otherwise.');
  } else {
    add('- **CVE:** none referenced by this finding.');
  }
  add(`- **Class references:** ${cwes.length ? cwes.map((cwe) => `CWE-${cwe}`).join(', ') : todo('link the CWE/OWASP entry for the class')}`);
  add(`- **Vendor advisory:** ${todo('check the vendor changelog / NVD / GitHub advisories before claiming this is private')}`);
  add(`- **Public report:** ${todo('search for an existing public writeup or disclosed report for this exact endpoint')}`);
  add('');

  /* 7 ---------------------------------------------------------------- */
  add(`## 7. Remediation`);
  add('');
  add(`**Immediate (hours)** — ${todo('the control that stops exploitation without a deploy: disable the feature, add a WAF rule, rotate a secret')}`);
  add('');
  add(`**Short term (days)** — ${remediation || todo('the code-level fix')}`);
  add('');
  add(`**Verification** — ${todo('the request to replay after the fix, and the result that proves it is fixed (403/400, marker absent, callback not received)')}`);
  add('');
  if (d3fend.length) {
    add('**Defensive controls (MITRE D3FEND)**');
    add('');
    for (const control of d3fend.slice(0, 6)) add(`- ${code(control.id)} — ${control.name}`);
    add('');
  } else {
    add(`**Defensive controls (MITRE D3FEND)** — ${todo('no D3FEND edge for this class; name the control that would detect or remove it')}`);
    add('');
  }
  add(`**Detection** — ${todo('what to log and alert on: the parameter in the access log, the callback domain, the error signature')}`);
  add('');

  /* 8 ---------------------------------------------------------------- */
  add(`## 8. Supporting evidence`);
  add('');
  add('This section is provenance, not a second PoC: it lets a triager verify the report came from a real run and reproduce the same conditions.');
  add('');
  add(field('Scan', scan?.id ? `${code(scan.id)} · ${String(scan.status || '').toUpperCase()} · started ${scan.started_at || 'n/a'}` : null));
  add(field('Finding row', `#${finding.id} · first seen ${finding.created_at || 'n/a'} · seen ${finding.seen_count || 1}× · lifecycle ${finding.lifecycle || 'new'}`));
  add(field('Fingerprint', finding.fingerprint ? code(finding.fingerprint) : null));
  add(field('Artifacts', artifacts.length ? artifacts.map((p) => code(p)).join(', ') : null,
    todo('list the scan artifacts (subs/hosts/live/endpoints, tool logs) that back this finding')));
  add(field('Request count', proof.requests || proof.evidence?.requests || null,
    todo('how many requests this probe sent, so the target owner can find them in their logs')));
  add(field('Negative controls', null,
    todo('what you tested that did NOT fire (the same payload against a parameter that is escaped), which is what separates a bug from a coincidence')));
  add(field('Data handling', null,
    todo('state that PII/tokens were redacted and deleted after the report; name the retention period')));
  add('');
  add('**Raw evidence record**');
  add('');
  add('```json');
  add(pretty(proof).slice(0, 4000));
  add('```');
  add('');

  /* 9 ---------------------------------------------------------------- */
  add(`## 9. Methodology and scope`);
  add('');
  add(field('Dates', null, todo('testing window, in the program timezone')));
  add(field('Tools', null, todo('subfinder/httpx/katana/nuclei versions, this console, manual replay in a browser')));
  add(field('Technique', `${template}${family ? ` (family ${family})` : ''}`));
  add(field('Rate limits', null, todo('requests/second used, and that it stayed inside the program limit')));
  add(field('In-scope assets tested', code(host)));
  add(field('Out of scope', null, todo('what you deliberately did not touch (other tenants, destructive actions, DoS)')));
  add(field('Authorisation', program?.name ? `Reported under ${program.name}` : null,
    todo('cite the program policy / safe-harbour statement under which the test was run')));
  add(field('Data handling', null, todo('what was collected, how it was stored, when it was deleted')));
  add('');
  add(`> ${todo('Remove any line that would let a reader identify a third party, and keep one vulnerability per report.')}`);
  add('');

  return {
    markdown: lines.join('\n'),
    sections: SECTIONS,
    meta: {
      findingId: finding.id,
      severity,
      klass,
      template,
      host,
      todos: (lines.join('\n').match(/<!-- TODO:/g) || []).length,
      d3fend: d3fend.map((control) => control.id),
    },
  };
}

module.exports = { renderFinding, SECTIONS, CVSS, CLASS_LABEL, hostOf, pathOf, detectClass };