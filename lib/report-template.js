'use strict';

/**
 * NEXUS-BOUNTY :: finding report — canonical and long-form
 * ---------------------------------------------------------------------------
 * A scanner produces evidence; a bounty triager accepts a *report*. This module
 * renders one finding into the shape a program expects, filled from the
 * evidence the scanner actually persisted, with every sentence that needs human
 * judgement marked `TODO` instead of invented.
 *
 * Two profiles, one evidence model:
 *
 *   `canonical`  the nine sections a program's submission form maps onto.
 *                Everything below in section order. This is what you paste.
 *   `longform`   the narrative a blog writeup needs — context and reconnaissance
 *                before the bug, the chain hop by hop, what did not work, the
 *                timeline. Markdown with an image manifest, because a writeup
 *                without screenshots does not teach anyone.
 *
 * The nine sections (unchanged since v1 — a program maps its form onto them):
 *
 *   1. Affected target, feature or URL
 *   2. Description of problem
 *   3. Impact of the issue
 *   4. Steps to reproduce
 *   5. Proof of Concept
 *   6. Is knowledge public?
 *   7. Remediation
 *   8. Supporting evidence
 *   9. Methodology and scope
 *
 * What the paid writeups added, and where it lives now:
 *
 *   - the CHAIN, hop by hop, each with its own request and screenshot. A
 *     critical whose impact needs three hops must show three hops; that is
 *     section 3.4 and the `## 10. Attack chain` in long form.
 *   - the NEGATIVE CONTROL as a first-class artefact, not a footnote. It is what
 *     turns "a string came back" into "an injection" (section 5, section 8).
 *   - the OVERCLAIM GUARD: every class has a `notProven` list, and the draft asks
 *     the question rather than asserting the impact (section 2, section 3).
 *   - the TRIAGE CHECK: the reason this class gets closed as informational, as
 *     a checkbox the operator clears before submitting (section 10 / preflight).
 *   - CVSS from a real vector, computed, never a band (section 0 table).
 *
 * Honesty rules (unchanged, and why this file is trusted):
 *   - a tool finding is unverified until a human reproduces it, and section 1
 *     says which of the two this report is;
 *   - a family probe proves the primitive, never a specific CVE — CVE ids are
 *     cited as provenance, with that sentence attached;
 *   - nothing about business loss is invented: those lines are TODOs with the
 *     question the operator must answer;
 *   - a screenshot that does not exist is a manifest row marked missing, never a
 *     broken image in the output.
 */

const fs = require('node:fs');
const path = require('node:path');

const { proofOf, classOf } = require('./writeup-export');
const { recommendationFor } = require('./report-export');
const threatMap = require('./threat-map');
const cvss = require('./cvss');
const playbook = require('./report-playbook');

const ROOT = path.join(__dirname, '..');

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

const SECTIONS_LONG = [
  'Summary',
  'Context: what the application does',
  'Reconnaissance and how this surface was reached',
  'The vulnerability',
  'Proof of Concept',
  'The attack chain',
  'Impact',
  'What did not work, and what is not proven',
  'Remediation',
  'Timeline',
  'Appendix: evidence and reproduction environment',
];

const CVSS_BAND = {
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
  authz: 'Broken authorization',
  auth_bypass: 'Authentication bypass',
  account_takeover: 'Account takeover',
  logic: 'Business logic flaw',
  info_disclosure: 'Information disclosure',
  ssrf_cloud: 'Cloud metadata / credential exposure',
  takeovers: 'Subdomain takeover',
  race: 'Race condition',
  file_upload: 'Unrestricted file upload',
  oauth: 'OAuth / SSO flaw',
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
  [/race condition|cwe-?362/i, 'race'],
  [/subdomain takeover|cwe-?350/i, 'takeovers'],
  [/ssrf|server-side request|cwe-?918/i, 'ssrf'],
  [/xss|cross-site script|cwe-?79/i, 'xss'],
  [/idor|bola|object-level|object read|cwe-?639/i, 'idor'],
  [/jwt/i, 'jwt'],
  [/graphql/i, 'graphql'],
  [/cors/i, 'cors'],
  [/open redirect/i, 'open_redirect'],
  [/clickjack/i, 'clickjacking'],
  [/csrf|cwe-?352/i, 'csrf'],
  [/file upload|cwe-?434/i, 'file_upload'],
  [/oauth|sso/i, 'oauth'],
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
    const url = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`);
    return `${url.pathname || '/'}${url.search || ''}`;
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

/** One-line title in the shape programs index on: class + feature + actor + outcome. */
function titleFor(finding, klass, host) {
  const raw = String(finding.title || '').replace(/\s+/g, ' ').trim();
  if (raw && !/^finding on|^unclassified/i.test(raw)) return raw;
  const label = CLASS_LABEL[klass] || 'Vulnerability';
  return `${label} on ${host}`;
}

/**
 * Resolve the screenshot manifest. A row may be:
 *   'path.md'                      -> exists / missing, inferred kind
 *   { path, caption, step, kind }  -> explicit
 * and every row gets `exists` from the filesystem. A missing file is a TODO row,
 * never a broken `![]()` in the rendered output.
 */
function resolveImages(images, baseDir = ROOT) {
  const rows = [];
  for (const entry of Array.isArray(images) ? images : []) {
    if (!entry) continue;
    const row = typeof entry === 'string' ? { path: entry } : { ...entry };
    if (!row.path) continue;
    /* A manifest path is relative to where the Markdown will live (the CLI emits
       it that way), so `baseDir` is the output directory, not the repo root. */
    const absolute = path.isAbsolute(row.path) ? row.path : path.join(baseDir, row.path);
    row.exists = fs.existsSync(absolute);
    row.absolute = absolute;
    row.kind = row.kind || (/\.(mp4|webm|mov|gif)$/i.test(row.path) ? 'video' : 'image');
    row.caption = row.caption || path.basename(row.path);
    rows.push(row);
  }
  return rows;
}

/** The evidence block, one line per signal the proof actually carries. */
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

/**
 * Score resolution, in priority order:
 *   1. an explicit vector on the finding/proof,
 *   2. the class playbook's default vector (minimal defensible claim),
 *   3. null — and the caller renders a TODO rather than a made-up number.
 * The band in the header is reconciled against the vector: if the operator says
 * "Critical" but the vector computes 7.5, the report shows both and says so.
 */
function resolveScore(finding, proof, klass) {
  const explicit = finding.cvss || proof.cvss || proof.vector || null;
  const vector = explicit || playbook.defaultVector(klass);
  if (!vector) return null;
  try {
    const computed = cvss.score(vector);
    return {
      ...computed,
      explicit: Boolean(explicit),
      declared: String(finding.severity || 'Unknown'),
      mismatch: String(finding.severity || '') !== computed.severity,
    };
  } catch (_) {
    return null;
  }
}

/* ------------------------------------------------------------------ renderer */

/**
 * Render one finding.
 *
 * @param {object} input
 * @param {object} input.finding     persisted finding row (raw_proof included)
 * @param {object} [input.target]    targets row (apex_domain, wildcard_scope)
 * @param {object} [input.scan]      scans row
 * @param {object} [input.scope]     matched scope entry ({ type, host, path }) or null
 * @param {object} [input.program]   program profile ({ name, url, policy })
 * @param {string[]} [input.artifacts] scan artifact paths that exist
 * @param {object} [input.cve]       catalog row for a CVE-named template
 * @param {string} [input.profile]   'canonical' (default) or 'longform'
 * @param {Array}  [input.images]    screenshot manifest (paths or {path,caption,step,kind})
 * @param {Array}  [input.chain]     [{ step, title, request, response, evidence, image }]
 * @param {Array}  [input.attempts]  [{ tried, result }] — what did not work
 * @param {object} [input.timeline]  { reported, triaged, fixed, disclosed }
 * @param {string} [input.author]    researcher handle for the long form
 * @param {string} [input.title]     override the generated title
 */
function renderFinding(input = {}) {
  const {
    finding, target = null, scan = null, scope = null, program = null,
    artifacts = [], cve = null, images = [], chain = [], attempts = [],
    timeline = {}, author = null,
  } = input;
  if (!finding) throw new Error('finding is required');

  const profile = input.profile === 'longform' ? 'longform' : 'canonical';
  const proof = proofOf(finding);
  /* A CVE-named template carries no CWE in the proof; the catalog row does, and
     it also names the primitive family the probe stood in for. */
  const klass = (cve && cve.family ? String(cve.family).replace(/^family-/, '') : null) || detectClass(finding, proof);
  const book = playbook.forClass(klass);
  const computed = resolveScore(finding, proof, klass);
  const severity = String(finding.severity || 'Unknown');
  const host = hostOf(finding.endpoint);
  const pathname = pathOf(finding.endpoint);
  const template = String(finding.template_id || proof.template || proof.scriptId || proof.script || 'manual');
  const family = proof.family || (template.startsWith('family:') ? template.slice('family:'.length) : null);
  const cwes = list(proof.cwe || proof.cwes || proof.classification?.cwe || (cve && (cve.cwe || cve.cwes)) || (book && book.cwe));
  const cves = list(proof.cveCandidates || proof.cve || proof.classification?.['cve-id']);
  const threat = threatMap.map({
    family: family ? `family-${String(family).replace(/^family[:-]/, '')}` : null,
    cwe: cwes,
    cve: cves[0] || (cve && cve.id) || null,
    primitive: proof.primitive || null,
  });
  const d3fend = (threat && Array.isArray(threat.d3fend)) ? threat.d3fend : [];
  const remediation = recommendationFor(finding, proof);
  const title = input.title || titleFor(finding, klass, host);
  const verifyState = Number(finding.verified) === 1
    ? 'manually reproduced by the operator'
    : 'scanner-reported, not yet manually replayed';
  const evidence = evidenceLines(proof);
  const manifest = resolveImages(images, input.baseDir || ROOT);
  const missingImages = manifest.filter((row) => !row.exists);
  const klassLabel = CLASS_LABEL[klass] || (book && book.label) || klass || 'unclassified';

  const meta = {
    findingId: finding.id,
    profile,
    severity,
    klass,
    template,
    host,
    todos: 0,
    d3fend: d3fend.map((control) => control.id),
    cvss: computed ? { vector: computed.vector, score: computed.base, severity: computed.severity, explicit: computed.explicit } : null,
    images: { total: manifest.length, missing: missingImages.length, rows: manifest.map((row) => ({ path: row.path, exists: row.exists })) },
    chain: chain.length,
    attempts: attempts.length,
  };

  const lines = [];
  const add = (line = '') => lines.push(line);

  if (profile === 'longform') {
    renderLongform({ add, finding, target, scan, scope, program, proof, klass, klassLabel, book, computed,
      severity, host, pathname, template, family, cwes, cves, d3fend, remediation, title, verifyState,
      evidence, manifest, chain, attempts, timeline, author, artifacts });
  } else {
    renderCanonical({ add, finding, target, scan, scope, program, proof, klass, klassLabel, book, computed,
      severity, host, pathname, template, family, cwes, cves, d3fend, remediation, title, verifyState,
      evidence, manifest, chain, attempts, timeline, author, artifacts });
  }

  const markdown = lines.join('\n');
  meta.todos = (markdown.match(/<!-- TODO:/g) || []).length;
  return { markdown, sections: profile === 'longform' ? SECTIONS_LONG : SECTIONS, meta, profile };
}

/* --------------------------------------------------------------- canonical */

function renderCanonical(ctx) {
  const { add, finding, target, scan, scope, program, proof, klass, klassLabel, book, computed,
    severity, host, pathname, template, family, cwes, cves, d3fend, remediation, title, verifyState,
    evidence, manifest, chain, attempts, timeline, artifacts } = ctx;

  add(`# ${title}`);
  add('');
  add(`> Generated from finding **#${finding.id}** · scan ${code(scan?.id || finding.scan_id || 'manual')} · template ${code(template)} · ${verifyState}.`);
  add('> Sections marked `TODO` need operator wording before submission; nothing in this draft invents an impact the evidence does not support.');
  add('');

  add('| Field | Value |');
  add('| --- | --- |');
  add(`| Severity | **${severity}**${CVSS_BAND[severity] ? ` (CVSS ${CVSS_BAND[severity]})` : ''} |`);
  if (computed) {
    add(`| CVSS v3.1 | **${computed.base}** ${computed.severity} · \`${computed.vector}\`${computed.explicit ? '' : ' *(class default — replace with the measured vector)*'} |`);
  } else {
    add(`| CVSS v3.1 | ${todo('compute the vector: AV/AC/PR/UI/S/C/I/A — `node -e "require(\'./lib/cvss\').score(\'…\')"`')} |`);
  }
  add(`| Class | ${klass ? `${klassLabel} (${code(klass)})` : 'unclassified'} |`);
  add(`| CWE | ${cwes.length ? cwes.map((c) => (String(c).startsWith('CWE-') ? c : `CWE-${c}`)).join(', ') : '—'} |`);
  add(`| Asset | ${code(host)}${target?.apex_domain && target.apex_domain !== host ? ` (apex ${code(target.apex_domain)})` : ''} |`);
  add(`| Endpoint | ${code(finding.endpoint || `/`)} |`);
  add(`| Template / probe | ${code(template)}${family ? ` · family ${code(family)}` : ''} |`);
  add(`| Scan | ${code(scan?.id || finding.scan_id || 'manual')} · ${String(scan?.status || 'n/a').toUpperCase()} |`);
  add(`| First seen / last seen | ${finding.created_at || '—'} / ${finding.updated_at || finding.created_at || '—'} (seen ${finding.seen_count || 1}×) |`);
  add(`| Verification | ${verifyState} |`);
  if (manifest.length) add(`| Screenshots | ${manifest.length - manifest.filter((r) => !r.exists).length}/${manifest.length} present |`);
  add('');

  if (computed && computed.mismatch) {
    add(`> **Severity mismatch.** The finding is marked *${severity}*; the vector \`${computed.vector}\` computes **${computed.base} (${computed.severity})**.`);
    add(`> Either the vector is wrong for the proof, or the severity is. A triager will notice which one you changed. ${todo('reconcile severity and vector before submitting, and say which evidence supports the higher metric')}`);
    add('');
  }

  /* 1 ---------------------------------------------------------------- */
  add(`## 1. ${SECTIONS[0]}`);
  add('');
  add(field('Program', program?.name || program?.url));
  add(field('In-scope asset', scope ? `${scope.type} ${scope.host}${scope.path ? scope.path : ''}` : null,
    `${code(host)} — ${todo('cite the scope row or policy URL that authorises this host')}`));
  add(field('Host', code(host)));
  add(field('Endpoint', `${code(String(proof.method || 'GET').toUpperCase())} ${code(finding.endpoint || pathname)}`));
  add(field('Parameter / input', proof.param ? `${code(proof.param)} — ${todo('query, body field, path segment or header?')}` : null,
    `— ${todo('name the parameter, body field or header the payload reached')}`));
  add(field('Authentication required', proof.auth || null,
    todo('anonymous, a normal user session, an admin, or a second tenant? Name the role, not "logged in"')));
  add(field('Environment', null, todo('production, staging, or a per-program test environment — name the base URL')));
  add(field('Feature', null, todo('what the feature does for a legitimate user, in one sentence')));
  add(field('Scanner reference', `finding #${finding.id} · scan ${code(finding.scan_id || 'manual')}${finding.fingerprint ? ` · fingerprint ${code(String(finding.fingerprint).slice(0, 16))}` : ''}`));
  add('');

  /* 2 ---------------------------------------------------------------- */
  add(`## 2. ${SECTIONS[1]}`);
  add('');
  add(`${klass ? klassLabel : 'The finding'} on ${code(finding.endpoint)}. ${todo('Write 3–6 sentences: what the endpoint normally does, what input you supplied, what the server did with it, and which trust boundary that crosses. A triager must be able to restate the bug after reading this paragraph alone.')}`);
  add('');
  add(field('Class', klass ? `${klassLabel} (${code(klass)})` : null));
  add(field('CWE', cwes.length ? cwes.map((c) => code(c)).join(', ') : null,
    `${todo('assign the CWE that matches the primitive')}`));
  add(field('What the evidence proves', proof.evidence?.proof || proof.note || `${todo('one sentence: the marker/response that proves the primitive')}`));
  add(field('Trust boundary crossed', null,
    todo('user → other user, anonymous → data, tenant → tenant, internet → internal network. Name both sides.')));
  add('');
  if (book && book.notProven) {
    add('**What this report does not claim** — the overclaims this class invites. Each line is a check, not a disclaimer:');
    add('');
    for (const item of book.notProven) add(`- [ ] ${todo(item)}`);
    add('');
  }

  /* 3 ---------------------------------------------------------------- */
  add(`## 3. ${SECTIONS[2]}`);
  add('');
  add('### 3.1 Technical impact');
  add('');
  add(`- ${proof.impact || (klass ? klassLabel : '') || todo('what an attacker gains technically')}`);
  add(`- **Preconditions:** ${todo('authentication, user interaction, network position, a specific configuration')}`);
  add(`- **Blast radius:** ${todo('one object, one user, one tenant, or every user of the platform?')}`);
  add('');
  add('### 3.2 Business impact');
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

  add('### 3.3 Why this severity');
  add('');
  if (computed) {
    add(`Vector \`${computed.vector}\` → **${computed.base}**. Impact sub-score ${computed.impact}, exploitability sub-score ${computed.exploitability}.`);
    add('');
    add('| Metric | Value | Why, for this finding |');
    add('| --- | --- | --- |');
    for (const row of cvss.explain(computed)) {
      add(`| ${row.key} | ${row.value} — ${row.name} | ${todo(`justify ${row.label.toLowerCase()} in one clause`) } |`);
    }
    add('');
    add(`> ${computed.explicit ? 'Vector supplied by the operator.' : 'Vector is the class default for the primitive as found — raise the metrics you can prove, not the ones you hope.'}`);
  } else {
    add(`${todo('No vector yet. Score it: AV, AC, PR, UI, S, C, I, A — then paste the vector here and recompute.')}`);
  }
  add('');

  if (book && book.escalate) {
    add('### 3.4 Escalation path — what raises this score');
    add('');
    add('Check each before submitting; a report that settles for the primitive when the chain is reachable is under-paid.');
    add('');
    for (const item of book.escalate) add(`- [ ] ${todo(item)}`);
    add('');
  }

  if (chain.length) {
    add('### 3.5 Attack chain');
    add('');
    add('| # | Hop | Request | Result |');
    add('| --- | --- | --- | --- |');
    chain.forEach((hop, index) => {
      add(`| ${index + 1} | ${hop.title || todo('name the hop')} | ${hop.request ? code(String(hop.request).split('\n')[0].slice(0, 60)) : todo('the request')} | ${hop.result || hop.response || hop.evidence || todo('what it returned')} |`);
    });
    add('');
    add(`> ${todo('Each hop needs its own request+response screenshot in section 5. A chain with one screenshot reads as one bug.')}`);
    add('');
  }

  /* 4 ---------------------------------------------------------------- */
  add(`## 4. ${SECTIONS[3]}`);
  add('');
  add('**Prerequisites**');
  add('');
  add(`1. ${todo('an account of the stated role, and how to create it')}`);
  add(`2. ${todo('the tooling used (curl, Burp, browser), and any extension or setting that matters')}`);
  add(`3. ${todo('the base URL / environment and any data the account must already own')}`);
  add('');
  add('**Steps**');
  add('');
  add(`1. Open ${code(finding.endpoint || `https://${host}${pathname}`)} ${todo('as which user, in which flow')}.`);
  add(`2. ${todo('the exact action that reaches the vulnerable parameter')}`);
  add('3. Send the request below:');
  add('');
  add('```bash');
  add(`curl -sS -X ${String(proof.method || 'GET').toUpperCase()} '${finding.endpoint || `https://${host}${pathname}`}' \\`);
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
  add(`## 5. ${SECTIONS[4]}`);
  add('');
  add('**Request**');
  add('');
  add('```http');
  add(`${String(proof.method || 'GET').toUpperCase()} ${pathname} HTTP/1.1`);
  add(`Host: ${host}`);
  add('Cookie: <redacted>');
  add('');
  add('```');
  add('');
  add('**Response (excerpt)**');
  add('');
  add('```http');
  add(`HTTP/1.1 ${proof.evidence?.status || 200}`);
  add('');
  add(`${proof.marker || proof.extracted?.[0] || '<the marker or internal content that proves the primitive>'} ${todo('paste the redacted response excerpt that contains the proof')}`);
  add('```');
  add('');
  if (evidence.length) {
    add('**Evidence**');
    add('');
    /* `add` takes one line: spreading an array into it silently kept only
       the first signal, so a proof with four fields rendered one. */
    for (const line of evidence) add(line);
    add('');
  }

  if (book) {
    add(`**What a ${klassLabel} PoC must contain** — the standard triagers accept:`);
    add('');
    for (const item of book.proof) add(`- [ ] ${item}`);
    add('');
    if (book.screenshot) {
      add('**Screenshots to capture**');
      add('');
      for (const item of book.screenshot) add(`- ${todo(item)}`);
      add('');
    }
  }

  add('**Negative control** — the single line that separates a bug from a coincidence:');
  add('');
  add(`${proof.negativeControl || todo('the same request with the payload defanged, or as a different user, and the different result it produced. Give the response code and the one-line difference.')}`);
  add('');

  if (manifest.length) {
    add('**Screenshots**');
    add('');
    for (const row of manifest) {
      if (row.exists) {
        add(`- ${row.kind === 'video' ? '🎥' : '🖼'} ${code(row.path)}${row.step ? ` — step ${row.step}` : ''}${row.caption ? `: ${row.caption}` : ''}`);
      } else {
        add(`- [ ] ${todo(`screenshot missing on disk: ${row.path}${row.caption ? ` (${row.caption})` : ''} — capture it before submitting`)}`);
      }
    }
    add('');
  } else {
    add(todo('attach a screenshot or short screen recording; blur tokens, PII and anything outside the finding'));
    add('');
  }

  add(`> ${todo('If the payload calls back (JNDI/XXE/SSRF), include the collaborator log line with the timestamp.')}`);
  add('');

  /* 6 ---------------------------------------------------------------- */
  add(`## 6. ${SECTIONS[5]}`);
  add('');
  if (cves.length) {
    add(`- **CVE(s) cited by the probe:** ${cves.map((id) => code(id)).join(', ')}`);
    add('- **Note:** a family probe proves the primitive; the CVE ids are the band members that map to it, not a claim that the CVE itself was exploited. Say so before a triager assumes otherwise.');
  } else {
    add('- **CVE:** none referenced by this finding.');
  }
  add(`- **Class references:** ${cwes.length ? cwes.map((c) => (String(c).startsWith('CWE-') ? c : `CWE-${c}`)).join(', ') : todo('link the CWE/OWASP entry for the class')}`);
  add(`- **Vendor advisory:** ${todo('check the vendor changelog / NVD / GitHub advisories before claiming this is private')}`);
  add(`- **Public report:** ${todo('search for an existing public writeup or disclosed report for this exact endpoint')}`);
  add('');

  /* 7 ---------------------------------------------------------------- */
  add(`## 7. ${SECTIONS[6]}`);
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
  add(`## 8. ${SECTIONS[7]}`);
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
  add(field('Negative controls', proof.negativeControl || null,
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
  add(`## 9. ${SECTIONS[8]}`);
  add('');
  add(field('Dates', timeline.reported || null, todo('testing window, in the program timezone')));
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

  /* 10 — the preflight the paid writeups all pass ---------------------- */
  add('## 10. Preflight — clear every box before submitting');
  add('');
  add('- [ ] Reproduced once more from section 4, on a clean session.');
  add('- [ ] Severity and CVSS vector agree, and every metric has a justifying line in 3.3.');
  add('- [ ] The impact section has been re-read as the program\'s engineer: would they pay for this?');
  add('- [ ] The asset is in scope **today** (scope lists change).');
  add('- [ ] Searched for a duplicate.');
  add('- [ ] Tokens, cookies, PII and out-of-scope data redacted in every screenshot.');
  add('- [ ] One vulnerability, one report.');
  if (book && book.triage) {
    add('');
    add('**Class-specific reasons this gets closed — none of these apply:**');
    add('');
    for (const item of book.triage) add(`- [ ] ${item}`);
  }
  if (attempts.length) {
    add('');
    add('**Attempted and ruled out** (include this; it shows the finding survived scrutiny):');
    add('');
    for (const attempt of attempts) {
      add(`- ${attempt.tried || 'attempt'} → ${attempt.result || todo('what it showed')}`);
    }
  }
  add('');
}

/* ---------------------------------------------------------------- longform */

function renderLongform(ctx) {
  const { add, finding, target, scan, scope, program, proof, klass, klassLabel, book, computed,
    severity, host, pathname, template, family, cwes, cves, d3fend, remediation, title, verifyState,
    evidence, manifest, chain, attempts, timeline, author, artifacts } = ctx;

  add(`# ${title}`);
  add('');
  if (author) add(`*By ${author}*  `);
  add(`*${timeline.reported || todo('publication date')}*`);
  add('');

  /* 1 Summary — the abstract, written last, read first */
  add(`## 1. ${SECTIONS_LONG[0]}`);
  add('');
  add(`> ${todo('Four sentences, in this order: (1) what service and feature, (2) what the bug is, (3) what an attacker gets, (4) the one-line impact. This is the only paragraph most readers finish.')}`);
  add('');
  add(`- **Target:** ${code(host)}${program?.name ? ` (${program.name})` : ''}`);
  add(`- **Class:** ${klassLabel}${cwes.length ? ` · ${cwes.map((c) => (String(c).startsWith('CWE-') ? c : `CWE-${c}`)).join(', ')}` : ''}`);
  add(`- **Severity:** ${severity}${computed ? ` · CVSS ${computed.base} \`${computed.vector}\`` : ''}`);
  add(`- **Status:** ${todo('reported / triaged / fixed / disclosed — with dates')}`);
  add('');

  /* 2 Context */
  add(`## 2. ${SECTIONS_LONG[1]}`);
  add('');
  add(`${todo('What the product does, for someone who has never used it. Two short paragraphs: the feature, the users, the data it touches. The Apple writeup spends this space explaining that the ADE forum was a Jive instance behind a custom Apple SSO middleware — without it, the bug is unreadable.')}`);
  add('');
  add(`**Why this surface:** ${todo('the one sentence that made you look here (a new feature, a migration, an error message, a JS bundle)')}`);
  add('');

  /* 3 Recon */
  add(`## 3. ${SECTIONS_LONG[2]}`);
  add('');
  add(`${todo('How you got from the program scope to this endpoint. Name the tool and the output: subfinder → httpx → what you filtered on → katana → this path. Keep it short; one paragraph and one command is enough.')}`);
  add('');
  add('```bash');
  add(`# ${todo('the recon command that produced this endpoint, trimmed to what matters')}`);
  add('```');
  add('');
  if (manifest.some((row) => /recon|scan|asset|dashboard/i.test(`${row.path} ${row.caption} ${row.step || ''}`))) {
    for (const row of manifest.filter((r) => /recon|scan|asset|dashboard/i.test(`${r.path} ${r.caption} ${r.step || ''}`))) {
      add(row.exists ? `![${row.caption}](${row.path})` : todo(`recon screenshot missing: ${row.path}`));
      add('');
    }
  }
  add('');

  /* 4 The vulnerability — narrative */
  add(`## 4. ${SECTIONS_LONG[3]}`);
  add('');
  add(`### 4.1 The observation`);
  add('');
  add(`${todo('The moment you noticed. A request that looked wrong, a hidden field, an error. Quote the artefact — a response header, a hidden input, a JS function — as a code block. This is what makes a writeup reproducible by a reader, not just believable.')}`);
  add('');
  add('```http');
  add(`${proof.marker || '<the artefact that caught your attention>'}`);
  add('```');
  add('');
  add(`### 4.2 The hypothesis`);
  add('');
  add(`${todo('What you thought was happening, stated as a testable claim: "if the server trusts the client-supplied X, then sending Y should return Z".')}`);
  add('');
  add(`### 4.3 The confirmation`);
  add('');
  add(`${proof.evidence?.proof || todo('The test that confirmed it, and the exact result. One request, one signal.')}`);
  add('');
  add(field('Parameter', proof.param ? code(proof.param) : null));
  add(field('Payload', proof.payload ? code(proof.payload) : null));
  add(field('Signal', proof.marker ? code(proof.marker) : null));
  add('');

  /* 5 PoC */
  add(`## 5. ${SECTIONS_LONG[4]}`);
  add('');
  add('**Request**');
  add('');
  add('```http');
  add(`${String(proof.method || 'GET').toUpperCase()} ${pathname} HTTP/1.1`);
  add(`Host: ${host}`);
  add('Cookie: <redacted>');
  add('');
  add('```');
  add('');
  add('**Response**');
  add('');
  add('```http');
  add(`HTTP/1.1 ${proof.evidence?.status || 200}`);
  add('');
  add(`${proof.marker || '<marker>'} ${todo('the excerpt that proves it')}`);
  add('```');
  add('');
  if (evidence.length) {
    for (const line of evidence) add(line);
    add('');
  }
  add('**Steps, from a clean state**');
  add('');
  add(`1. ${todo('prerequisite: account role, data owned')}`);
  add(`2. ${todo('action that reaches the parameter')}`);
  add(`3. ${todo('the request, or "see the request above"')}`);
  add(`4. ${todo('the observed result')}`);
  add(`5. ${todo('the negative control and what it returned instead')}`);
  add('');
  if (manifest.length) {
    add('### Screenshots');
    add('');
    manifest.forEach((row) => {
      if (row.exists) {
        add(`**${row.step ? `Step ${row.step} — ` : ''}${row.caption}**`);
        add('');
        add(`![${row.caption}](${row.path})`);
        add('');
      } else {
        add(`- [ ] ${todo(`missing screenshot: ${row.path}${row.caption ? ` — ${row.caption}` : ''}`)}`);
      }
    });
    add('');
  } else {
    add(todo('the long form is unreadable without screenshots: capture the request, the response, and the resulting state'));
    add('');
  }

  /* 6 Chain */
  add(`## 6. ${SECTIONS_LONG[5]}`);
  add('');
  if (chain.length) {
    chain.forEach((hop, index) => {
      add(`### 6.${index + 1} ${hop.title || todo('name this hop')}`);
      add('');
      if (hop.request) {
        add('```http');
        add(String(hop.request));
        add('```');
        add('');
      }
      /* A hop may call its outcome `result`, `response` or `evidence`: the
         sidecar is written by hand, so accept all three rather than rendering a
         TODO over data the operator did supply. */
      add(`${hop.result || hop.response || hop.evidence || todo('what this hop returned, and why it enabled the next one')}`);
      add('');
      /* Match the hop screenshot to the manifest by file name: the manifest path
         is resolved against the repo root, while a hand-written chain.json
         usually names the shot the way the operator saved it. */
      const hopBase = hop.image ? path.basename(String(hop.image)) : null;
      const hopRow = hopBase ? manifest.find((row) => row.exists && path.basename(row.path) === hopBase) : null;
      if (hopRow) {
        add(`![${hop.title || `hop ${index + 1}`}](${hopRow.path})`);
        add('');
      } else if (hop.image) {
        add(`- [ ] ${todo(`missing screenshot for hop ${index + 1}: ${hop.image}`)}`);
        add('');
      }
      add(`*Why this hop matters:* ${hop.unlocked || todo('one line: what it unlocked that the previous hop did not')}`);
      add('');
    });
    add('| # | Hop | What it unlocked |');
    add('| --- | --- | --- |');
    chain.forEach((hop, index) => add(`| ${index + 1} | ${hop.title || '—'} | ${hop.unlocked || todo('what it unlocked')} |`));
    add('');
  } else {
    add(`${todo('If the impact needs more than one request, this is the section that earns the severity. Each hop: request, response, screenshot, and what it unlocked. If it is a single request, say so in one line and delete the rest.')}`);
    add('');
  }

  /* 7 Impact */
  add(`## 7. ${SECTIONS_LONG[6]}`);
  add('');
  add(`**As an attacker:** ${todo('what you can do, step by step, in the imperative')}`);
  add('');
  add(`**As the business:** ${todo('the data class, the users, the money, the regulation — same content as the canonical section 3, written for a reader who does not read HTTP')}`);
  add('');
  add(`**What makes it worse:** ${todo('scale, persistence, no user interaction, cross-tenant')}`);
  add('');
  add(`**What makes it better (from the defender\'s view):** ${todo('the mitigating control that exists — rate limit, WAF, short TTL. Naming it is what makes the report credible.')}`);
  add('');

  /* 8 What did not work */
  add(`## 8. ${SECTIONS_LONG[7]}`);
  add('');
  add('The most useful section in a technical writeup, and the one most writers skip.');
  add('');
  if (book && book.notProven) {
    add('**Not proven by this research:**');
    add('');
    for (const item of book.notProven) add(`- ${item}`);
    add('');
  }
  add('**Attempted and ruled out:**');
  add('');
  if (attempts.length) {
    for (const attempt of attempts) add(`- ${attempt.tried || '—'} → ${attempt.result || todo('result')}`);
  } else {
    add(`${todo('List what you tried that did not work: the encoding that was filtered, the endpoint that was patched, the variant that was not vulnerable. This is what saves the next researcher an hour.')}`);
  }
  add('');

  /* 9 Remediation */
  add(`## 9. ${SECTIONS_LONG[8]}`);
  add('');
  add(`**The fix that addresses the root cause:** ${remediation || todo('the code-level fix')}`);
  add('');
  add(`**The fix that ships today:** ${todo('the stop-gap: WAF rule, feature flag, config')}`);
  add('');
  add(`**How to verify it:** ${todo('the request to replay and the failing result that proves it is fixed')}`);
  add('');
  if (d3fend.length) {
    add('**Detection (D3FEND)**');
    add('');
    for (const control of d3fend.slice(0, 6)) add(`- ${code(control.id)} — ${control.name}`);
    add('');
  }
  add(`**What the vendor actually did:** ${todo('their fix, from the advisory or the diff — this is the payoff of the writeup')}`);
  add('');

  /* 10 Timeline */
  add(`## 10. ${SECTIONS_LONG[9]}`);
  add('');
  add('| Date | Event |');
  add('| --- | --- |');
  add(`| ${timeline.found || todo('date')} | Vulnerability found |`);
  add(`| ${timeline.reported || todo('date')} | Reported to the program |`);
  add(`| ${timeline.triaged || todo('date')} | Triaged |`);
  add(`| ${timeline.fixed || todo('date')} | Fix deployed |`);
  add(`| ${timeline.disclosed || todo('date')} | Public disclosure |`);
  add('');
  add(`**Reward:** ${finding.bounty ? code(finding.bounty) : todo('bounty and programme, or "no bounty programme"')}`);
  add('');

  /* 11 Appendix */
  add(`## 11. ${SECTIONS_LONG[10]}`);
  add('');
  add(field('Scan', scan?.id ? `${code(scan.id)} · ${String(scan.status || '').toUpperCase()}` : null));
  add(field('Finding row', `#${finding.id} · lifecycle ${finding.lifecycle || 'new'} · seen ${finding.seen_count || 1}×`));
  add(field('Fingerprint', finding.fingerprint ? code(finding.fingerprint) : null));
  add(field('Artifacts', artifacts.length ? artifacts.map((p) => code(p)).join(', ') : null, todo('scan artifacts backing this finding')));
  add(field('Environment', `${verifyState} · ${template}`));
  add(field('Negative control', proof.negativeControl || null, todo('the control request and its different result')));
  add('');
  add('```json');
  add(pretty(proof).slice(0, 4000));
  add('```');
  add('');
  add(`> ${todo('Redact tokens, PII and third-party data in every artefact above. Nothing here should identify a real user.')}`);
  add('');
}

module.exports = {
  renderFinding, SECTIONS, SECTIONS_LONG, CVSS_BAND, CLASS_LABEL,
  hostOf, pathOf, detectClass, resolveImages, titleFor, resolveScore,
};