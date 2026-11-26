'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.7 Platform Export Presets + CVSS 3.1 / CWE Auto-Tagger
 * ---------------------------------------------------------------------------
 * Deterministic CWE tagging, exact FIRST.org CVSS 3.1 Base Score calculation,
 * pre-export program exclusion sanity check, and platform-native section
 * templates for YesWeHack, HackerOne, Bugcrowd, and Intigriti.
 */

const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.20 };
const AC = { L: 0.77, H: 0.44 };
const PR_UNCHANGED = { N: 0.85, L: 0.62, H: 0.27 };
const PR_CHANGED = { N: 0.85, L: 0.68, H: 0.50 };
const UI = { N: 0.85, R: 0.62 };
const CIA = { N: 0.00, L: 0.22, H: 0.56 };

/**
 * Official FIRST.org CVSS v3.1 Roundup function using integer-scaled math
 * to avoid IEEE-754 floating-point boundary drift.
 */
function cvssRoundup(input) {
  const intInput = Math.round(input * 100000);
  if ((intInput % 10000) === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

function cvssRating(score) {
  if (score <= 0) return 'None';
  if (score < 4.0) return 'Low';
  if (score < 7.0) return 'Medium';
  if (score < 9.0) return 'High';
  return 'Critical';
}

function parseCvss31Vector(vector) {
  const raw = String(vector || '').trim();
  const m = raw.match(/^CVSS:3\.[01]\/(.+)$/);
  if (!m) return { ok: false, error: 'INVALID_VECTOR', detail: 'Vector must start with CVSS:3.1/' };
  const metrics = {};
  for (const part of m[1].split('/')) {
    const [k, v] = part.split(':');
    if (k && v) metrics[k.toUpperCase()] = v.toUpperCase();
  }
  const req = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
  for (const key of req) {
    if (!metrics[key]) return { ok: false, error: 'MISSING_METRIC', detail: `Missing required CVSS 3.1 metric ${key}` };
  }
  if (!(metrics.AV in AV)) return { ok: false, error: 'BAD_METRIC', detail: `Invalid AV:${metrics.AV}` };
  if (!(metrics.AC in AC)) return { ok: false, error: 'BAD_METRIC', detail: `Invalid AC:${metrics.AC}` };
  if (!['U', 'C'].includes(metrics.S)) return { ok: false, error: 'BAD_METRIC', detail: `Invalid S:${metrics.S}` };
  const prTable = metrics.S === 'C' ? PR_CHANGED : PR_UNCHANGED;
  if (!(metrics.PR in prTable)) return { ok: false, error: 'BAD_METRIC', detail: `Invalid PR:${metrics.PR}` };
  if (!(metrics.UI in UI)) return { ok: false, error: 'BAD_METRIC', detail: `Invalid UI:${metrics.UI}` };
  if (!(metrics.C in CIA) || !(metrics.I in CIA) || !(metrics.A in CIA)) {
    return { ok: false, error: 'BAD_METRIC', detail: 'Invalid C/I/A metric' };
  }
  return { ok: true, vector: `CVSS:3.1/${req.map((k) => `${k}:${metrics[k]}`).join('/')}`, metrics };
}

function scoreCvss31(vector) {
  const parsed = parseCvss31Vector(vector);
  if (!parsed.ok) return parsed;
  const m = parsed.metrics;
  const scopeChanged = m.S === 'C';
  const prVal = scopeChanged ? PR_CHANGED[m.PR] : PR_UNCHANGED[m.PR];

  const iss = 1 - ((1 - CIA[m.C]) * (1 - CIA[m.I]) * (1 - CIA[m.A]));
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  const exploitability = 8.22 * AV[m.AV] * AC[m.AC] * prVal * UI[m.UI];

  let score = 0;
  if (impact <= 0) {
    score = 0;
  } else if (scopeChanged) {
    score = cvssRoundup(Math.min(1.08 * (impact + exploitability), 10));
  } else {
    score = cvssRoundup(Math.min(impact + exploitability, 10));
  }

  return {
    ok: true,
    vector: parsed.vector,
    score: Number(score.toFixed(1)),
    rating: cvssRating(score),
    metrics: m,
  };
}

const CWE_RULES = [
  { key: 'bola', re: /\bbola\b|\bidor\b|broken[\s_-]*object|insecure[\s_-]*direct[\s_-]*object/i, cweId: 'CWE-639', cweName: 'Authorization Bypass Through User-Controlled Key', vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N' },
  { key: 'bfla', re: /\bbfla\b|broken[\s_-]*function[\s_-]*level|privilege[\s_-]*escalat|admin[\s_-]*bypass/i, cweId: 'CWE-285', cweName: 'Improper Authorization', vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N' },
  { key: 'sqli', re: /\bsqli\b|sql[\s_-]*injection/i, cweId: 'CWE-89', cweName: 'SQL Injection', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  { key: 'nosqli', re: /\bnosqli\b|nosql[\s_-]*injection/i, cweId: 'CWE-943', cweName: 'Improper Neutralization of Special Elements in Data Query Logic', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N' },
  { key: 'ssrf', re: /\bssrf\b|server[\s_-]*side[\s_-]*request/i, cweId: 'CWE-918', cweName: 'Server-Side Request Forgery (SSRF)', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N' },
  { key: 'xss', re: /\bxss\b|cross[\s_-]*site[\s_-]*scripting/i, cweId: 'CWE-79', cweName: 'Cross-site Scripting (XSS)', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' },
  { key: 'ssti', re: /\bssti\b|template[\s_-]*injection/i, cweId: 'CWE-1336', cweName: 'Improper Neutralization of Special Elements Used in a Template Engine', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  { key: 'cmdi', re: /\bcmdi\b|\brce\b|command[\s_-]*injection|code[\s_-]*execution/i, cweId: 'CWE-78', cweName: 'OS Command Injection', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
  { key: 'lfi', re: /\blfi\b|path[\s_-]*traversal|directory[\s_-]*traversal|local[\s_-]*file/i, cweId: 'CWE-22', cweName: 'Improper Limitation of a Pathname to a Restricted Directory', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' },
  { key: 'xxe', re: /\bxxe\b|xml[\s_-]*external/i, cweId: 'CWE-611', cweName: 'Improper Restriction of XML External Entity Reference', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L' },
  { key: 'csrf', re: /\bcsrf\b|cross[\s_-]*site[\s_-]*request[\s_-]*forgery/i, cweId: 'CWE-352', cweName: 'Cross-Site Request Forgery (CSRF)', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N' },
  { key: 'redirect', re: /open[\s_-]*redirect/i, cweId: 'CWE-601', cweName: 'URL Redirection to Untrusted Site', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' },
  { key: 'jwt', re: /\bjwt\b|json[\s_-]*web[\s_-]*token/i, cweId: 'CWE-347', cweName: 'Improper Verification of Cryptographic Signature', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N' },
  { key: 'oauth', re: /\boauth\b|oidc/i, cweId: 'CWE-287', cweName: 'Improper Authentication', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N' },
  { key: 'cors', re: /\bcors\b/i, cweId: 'CWE-942', cweName: 'Permissive Cross-domain Policy with Untrusted Domains', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N' },
  { key: 'race', re: /\brace\b|toctou/i, cweId: 'CWE-362', cweName: 'Concurrent Execution using Shared Resource with Improper Synchronization', vector: 'CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N' },
  { key: 'smuggling', re: /smuggling|desync/i, cweId: 'CWE-444', cweName: 'Inconsistent Interpretation of HTTP Requests', vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N' },
  { key: 'mass_assign', re: /mass[\s_-]*assign/i, cweId: 'CWE-915', cweName: 'Improperly Controlled Modification of Dynamically-Determined Object Attributes', vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N' },
  { key: 'graphql', re: /graphql/i, cweId: 'CWE-200', cweName: 'Exposure of Sensitive Information to an Unauthorized Actor', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N' },
  { key: 'crlf', re: /\bcrlf\b|header[\s_-]*injection/i, cweId: 'CWE-113', cweName: 'Improper Neutralization of CRLF Sequences in HTTP Headers', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' },
  { key: 'auth', re: /auth[\s_-]*bypass|unauthenticated|missing[\s_-]*auth|403[\s_-]*bypass/i, cweId: 'CWE-287', cweName: 'Improper Authentication', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N' },
];

function tagFinding(finding = {}) {
  const haystack = [
    finding.template_id,
    finding.vulnclass,
    finding.tags,
    finding.title,
  ].filter(Boolean).join(' ');

  const hit = CWE_RULES.find((r) => r.re.test(haystack)) || null;
  if (hit) {
    const scored = scoreCvss31(hit.vector);
    return {
      vulnKey: hit.key,
      cweId: hit.cweId,
      cweName: hit.cweName,
      cvssVector: scored.vector,
      cvssScore: scored.score,
      cvssRating: scored.rating,
    };
  }

  /* Fallback vector scaled by recorded severity */
  const sev = String(finding.severity || 'Low').toLowerCase();
  const fallbackVector = sev === 'critical'
    ? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
    : (sev === 'high'
      ? 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N'
      : (sev === 'med' || sev === 'medium'
        ? 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N'
        : 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N'));
  const scored = scoreCvss31(fallbackVector);
  return {
    vulnKey: 'general',
    cweId: 'CWE-200',
    cweName: 'Exposure of Sensitive Information to an Unauthorized Actor',
    cvssVector: scored.vector,
    cvssScore: scored.score,
    cvssRating: scored.rating,
  };
}

const PLATFORMS = {
  yeswehack: {
    id: 'yeswehack',
    label: 'YesWeHack',
    sections: [
      'Affected target, feature, or URL',
      'Description of problem',
      'Steps to reproduce',
      'Proof of Concept',
      'Impact of the issue',
      'Remediation',
    ],
  },
  hackerone: {
    id: 'hackerone',
    label: 'HackerOne',
    sections: [
      'Summary',
      'Affected target, feature, or URL',
      'Steps to reproduce',
      'Proof of Concept',
      'Impact of the issue',
      'Remediation',
    ],
  },
  bugcrowd: {
    id: 'bugcrowd',
    label: 'Bugcrowd',
    sections: [
      'Affected target, feature, or URL',
      'Description of problem',
      'Steps to reproduce',
      'Proof of Concept',
      'Impact of the issue',
    ],
  },
  intigriti: {
    id: 'intigriti',
    label: 'Intigriti',
    sections: [
      'Affected target, feature, or URL',
      'Description of problem',
      'Steps to reproduce',
      'Proof of Concept',
      'Impact of the issue',
      'Remediation',
    ],
  },
};

function getPlatformPreset(raw) {
  const key = String(raw || '').trim().toLowerCase();
  return PLATFORMS[key] || null;
}

/**
 * Pre-export exclusion gate: warns if any finding in the report matches an
 * explicitly excluded vulnerability class in the selected program profile.
 */
function checkProgramExclusions(findings = [], program = null) {
  if (!program || !Array.isArray(findings) || !findings.length) {
    return { ok: true, violations: [] };
  }
  const excludedIds = new Set();
  for (const e of (program.exclusions || [])) {
    const id = typeof e === 'string' ? e : (e && (e.id || e.name || e.class));
    if (id) excludedIds.add(String(id).trim().toLowerCase());
  }
  for (const c of (program.outOfScope && program.outOfScope.classes) || []) {
    if (c) excludedIds.add(String(c).trim().toLowerCase());
  }
  if (!excludedIds.size) return { ok: true, violations: [] };

  const violations = [];
  for (const f of findings) {
    const tag = tagFinding(f);
    const haystack = [tag.vulnKey, f.template_id, f.tags, f.title].filter(Boolean).join(' ').toLowerCase();
    for (const excl of excludedIds) {
      const normalizedExcl = excl.replace(/[_-]+/g, ' ');
      if (
        tag.vulnKey === excl
        || haystack.includes(excl)
        || (normalizedExcl.length >= 4 && haystack.includes(normalizedExcl))
      ) {
        violations.push({
          findingId: f.id ?? null,
          title: f.title || 'Untitled finding',
          matchedExclusion: excl,
        });
        break;
      }
    }
  }
  return { ok: violations.length === 0, violations };
}

module.exports = {
  PLATFORMS,
  cvssRoundup,
  cvssRating,
  parseCvss31Vector,
  scoreCvss31,
  tagFinding,
  getPlatformPreset,
  checkProgramExclusions,
};
