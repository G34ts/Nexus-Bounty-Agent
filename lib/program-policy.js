'use strict';

/**
 * NEXUS-BOUNTY :: program policy intake
 * ---------------------------------------------------------------------------
 * A bug-bounty policy is not marketing copy: it is the engagement's rules of
 * engagement. The same document says which hosts are in scope, which classes
 * will be closed as Informative, which actions disqualify the tester, and what
 * the report must contain. Handing that to an operator as a wall of text means
 * the scanner runs with generic defaults and the report ships in the wrong
 * shape.
 *
 * This module turns the pasted policy into three things the product can use:
 *
 *   rules      what is prohibited (DoS, brute force, social engineering, …)
 *   config     a scan-option patch that stays inside those rules
 *   report     the section list, video requirement and public-knowledge line
 *
 * It is deliberately conservative. Where the scope text invites an action the
 * Program Rules forbid ("try brute force the code" vs "do not brute force
 * credentials"), the conflict is recorded and the safer reading wins. A parser
 * that guesses permissively is how a tester gets disqualified by their own
 * tooling.
 *
 * Nothing here fetches, and nothing here executes a test: it is a mapper from
 * prose to limits, not an attack engine.
 */

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const PROGRAMS_DIR = process.env.NEXUS_PROGRAMS_DIR
  ? path.resolve(process.env.NEXUS_PROGRAMS_DIR)
  : path.join(ROOT, 'config', 'programs');

const DEFAULT_SECTIONS = [
  'Affected target, feature, or URL',
  'Description of problem',
  'Impact of the issue',
  'Steps to reproduce',
  'Proof of Concept',
  'Is knowledge of this issue currently public?',
];

const REFERENCE_HOSTS = new Set([
  'apps.apple.com',
  'play.google.com',
  'itunes.apple.com',
  'hackerone.com',
  'bugcrowd.com',
  'intigriti.com',
  'yeswehack.com',
]);

const SECTION_MATCHERS = [
  { id: 'affected', label: 'Affected target, feature, or URL', re: /affected\s+(?:target|asset)[^\n:]*/i },
  { id: 'description', label: 'Description of problem', re: /description\s+of\s+(?:the\s+)?problem/i },
  { id: 'impact', label: 'Impact of the issue', re: /impact\s+of\s+the\s+issue|^\s*impact\s*:/im },
  { id: 'steps', label: 'Steps to reproduce', re: /steps\s+to\s+reproduce/i },
  { id: 'poc', label: 'Proof of Concept', re: /proof\s+of\s+concept|^\s*poc\s*:/im },
  { id: 'public', label: 'Is knowledge of this issue currently public?', re: /is\s+knowledge\s+of\s+this\s+issue\s+currently\s+public/i },
  { id: 'remediation', label: 'Remediation', re: /\bremediation\b|\brecommendation\b/i },
];

/* Classes a program explicitly refuses to pay for. Matched anywhere in the
   document: an exclusion list, a "Core Ineligible Findings" block or a
   "Out of Scope" section all mean the same thing to a report gate. */
const EXCLUSION_RULES = [
  { id: 'clickjacking', label: 'Clickjacking without a sensitive action', re: /clickjacking/i },
  { id: 'csrf', label: 'CSRF on unauthenticated or low-impact forms', re: /cross[-\s]?site\s+request\s+forgery|\bcsrf\b/i },
  { id: 'cors', label: 'Permissive CORS without demonstrated impact', re: /permissive\s+cors|cors\s+configurations?\s+without/i },
  { id: 'version_disclosure', label: 'Version disclosure, banners or descriptive errors', re: /software\s+version\s+disclosure|banner\s+identification|descriptive\s+error\s+messages|stack\s+traces/i },
  { id: 'open_redirect', label: 'Open redirect without additional impact', re: /open\s+redirects?/i },
  { id: 'csv_injection', label: 'CSV injection', re: /csv\s+injection|comma\s+separated\s+values/i },
  { id: 'rate_limit', label: 'Rate-limiting reports', re: /rate[-\s]?limit/i },
  { id: 'tls', label: 'SSL/TLS configuration', re: /ssl\/tls|tls\s+configuration/i },
  { id: 'cookie_flags', label: 'Cookie flags (HttpOnly/Secure)', re: /httponly|secure\s+flag|cookie\s+handling/i },
  { id: 'csp', label: 'Content-Security-Policy opinions', re: /content[-\s]security[-\s]policy|\bcsp\b/i },
  { id: 'email_auth', label: 'SPF / DKIM / DMARC', re: /\bspf\b|\bdkim\b|\bdmarc\b|email\s+security/i },
  { id: 'tabnabbing', label: 'Tabnabbing', re: /tabnabbing/i },
  { id: 'content_spoofing', label: 'Content spoofing / text injection', re: /content\s+spoofing|text\s+injection/i },
  { id: 'self_xss', label: 'Self-XSS', re: /self[-\s]?xss/i },
  { id: 'dos', label: 'Denial of service', re: /denial\s+of\s+service|\bdos\b|\bddos\b/i },
  { id: 'social', label: 'Social engineering', re: /social\s+engineering/i },
  { id: 'physical', label: 'Physical attacks', re: /physical\s+attacks?|physical\s+access/i },
  { id: 'subdomain_takeover', label: 'Subdomain takeover', re: /subdomain\s+takeover/i },
  { id: 'broken_links', label: 'Broken links / link hijacking', re: /broken\s+links?|link\s+hijacking/i },
  { id: 'theoretical', label: 'Theoretical or unlikely user interaction', re: /theoretical\s+vulnerabilities|unlikely\s+user\s+interaction/i },
  { id: 'scanner_only', label: 'Automated scanner output without a PoC', re: /automated\s+scanners?\s+without|output\s+from\s+automated\s+scanners/i },
];

const PROHIBITION_MATCHERS = [
  { id: 'bruteforce', re: /do\s+not\s+brute[-\s]?force|don't\s+brute[-\s]?force|no\s+brute[-\s]?force|brute\s+force\s+credentials/i,
    label: 'No credential brute force' },
  { id: 'dos', re: /do\s+not\s+(?:participate\s+in\s+)?(?:denial\s+of\s+service|dos|ddos)|denial\s+of\s+service\s+attacks?/i,
    label: 'No denial of service' },
  { id: 'shells', re: /do\s+not\s+upload\s+shells?|upload\s+shells?\s+or\s+create\s+a\s+backdoor|create\s+a\s+backdoor/i,
    label: 'No shells or backdoors' },
  { id: 'social', re: /do\s+not\s+engage\s+in\s+(?:any\s+form\s+of\s+)?social\s+engineering|social\s+engineering\s+of/i,
    label: 'No social engineering' },
  { id: 'physical', re: /physical\s+attacks?\s+against/i, label: 'No physical attacks' },
  { id: 'exfil', re: /do\s+not\s+attempt\s+to\s+extract|exfiltrate\s+data|download\s+.+\s+pii/i,
    label: 'No data exfiltration' },
  { id: 'third_party', re: /3rd\s+party\s+vendor|third[-\s]party\s+vendor|compromise\s+of\s+a\s+.+customer/i,
    label: 'No third-party or customer compromise' },
  { id: 'privacy', re: /privacy\s+violation|destruction\s+of\s+data|interrupt\s+or\s+degrade/i,
    label: 'No privacy impact or service degradation' },
];

const norm = (value) => String(value ?? '').replace(/\r\n?/g, '\n');

const unique = (list) => [...new Set(list.filter(Boolean))];

const clampInt = (value, fallback, min, max) => {
  const n = Math.trunc(Number(value));
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
};

function slugify(value) {
  return String(value || 'program')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60) || 'program';
}

/* --------------------------------------------------------------- parsing */

function extractName(text, fallback) {
  if (fallback) return String(fallback).trim().slice(0, 80);
  const head = text.split('\n').map((line) => line.trim()).filter(Boolean).slice(0, 12);
  const named = head.find((line) => /^[A-Z0-9][A-Za-z0-9 .&'’()-]{2,70}(?:Promise|Program|Bug\s+Bounty|Security)?$/.test(line)
    && /(promise|program|bounty|security)/i.test(line));
  if (named) return named.replace(/\s+/g, ' ').slice(0, 80);
  return (head[0] || 'Program').replace(/\s+/g, ' ').slice(0, 80);
}

function extractAssets(text) {
  const domainRe = /\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|app|dev|co|ai|cloud|site|xyz|id|sg|us|uk|de|jp|info|biz|me|sh|so|to))\b/gi;
  const found = new Map();
  for (const match of text.matchAll(domainRe)) {
    const host = match[1].toLowerCase();
    if (!found.has(host)) found.set(host, { host, reference: REFERENCE_HOSTS.has(host), index: match.index });
  }
  const rows = [...found.values()];
  /* The primary asset is the first host named before "Instructions" (or in the
     first third of the document) that is not a store/platform link. */
  const instructionsAt = text.search(/\n\s*Instructions?\b/i);
  const scopeEnd = instructionsAt > 0 ? instructionsAt : Math.max(500, Math.floor(text.length / 3));
  const primary = rows
    .filter((row) => !row.reference && row.index < scopeEnd)
    .sort((a, b) => a.index - b.index)[0];
  const testSite = rows.find((row) => /checksw\.com$/i.test(row.host)) || null;
  return {
    /* A platform host (hackerone.com, apps.apple.com, play.google.com) is where
       the program is hosted or where the app is downloaded - it is never a
       target you may test. Keeping it in `assets` put hackerone.com in the
       SCOPE box as if it were in scope. They are reported separately so the
       operator can still see the matcher recognised them. */
    assets: rows.filter((row) => !row.reference).map(({ host }) => ({ host })),
    references: rows.filter((row) => row.reference).map(({ host }) => host),
    primaryAsset: primary ? primary.host : (rows.filter((row) => !row.reference)[0]?.host || ''),
    testSite: testSite ? testSite.host : null,
  };
}

function extractUploads(text) {
  const listMatch = /\(([^)]*\b(?:jpg|jpeg|png|gif|pdf)\b[^)]*)\)/i.exec(text);
  const extensions = listMatch
    ? unique(String(listMatch[1]).split(/[,\s]+/).map((ext) => ext.replace(/[^a-z0-9]/gi, '').toLowerCase()).filter(Boolean))
    : [];
  const uploadSystem = /upload\s+prevention|file\s+extension\s+out\s+of\s+the\s+list|upload\s+detector|upload\s+prevention\s+system/i.test(text);
  const markerMatch = /\[([a-z0-9_]{3,40})\]/i.exec(text);
  const contentDetection = /file\s+content|not\s+in\s+file\s+name|detector\s+system/i.test(text);
  const shouldRender = /function\s+in\s+a\s+browser|visit(?:ing)?\s+the\s+file|file\s+uploaded\s+should\s+function/i.test(text);
  const impactRequired = /full\s+hack\s+scenario|edit\s+the\s+index\s+page|download\s+the\s+database|change\s+(?:an\s+)?index\s+page/i.test(text);
  return {
    inScope: uploadSystem || extensions.length > 0,
    allowedExtensions: extensions,
    bypassSystem: uploadSystem,
    contentMarker: markerMatch ? markerMatch[1] : '',
    contentDetection,
    shouldRender,
    impactRequired,
  };
}

function extractAuth(text) {
  const twoFactor = /two\s+authentications|two[-\s]?factor|\b2fa\b|one[-\s]?time\s+(?:a\s+)?code|verification\s+code/i.test(text);
  const codeGuessingRequested = /brute[-\s]?force\s+the\s+code|guess\s+the\s+code|pass\s+the\s+rate\s+limit/i.test(text);
  const lockoutRisk = /lock(?:ed|out)|too\s+many\s+attempts|\b429\b/i.test(text);
  return { twoFactor, codeGuessingRequested, lockoutRisk };
}

function extractSections(text) {
  const sections = [];
  for (const matcher of SECTION_MATCHERS) {
    if (matcher.re.test(text)) sections.push(matcher.label);
  }
  return sections.length ? unique(sections) : DEFAULT_SECTIONS.slice();
}

function extractExclusions(text) {
  const rows = [];
  for (const rule of EXCLUSION_RULES) {
    if (rule.re.test(text)) rows.push({ id: rule.id, label: rule.label });
  }
  return rows;
}

function extractProhibitions(text) {
  const rows = [];
  for (const rule of PROHIBITION_MATCHERS) {
    if (rule.re.test(text)) rows.push({ id: rule.id, label: rule.label });
  }
  return rows;
}

/**
 * Phrases that change the meaning of a match are kept as conflicts instead of
 * silently resolved. The ALSCO text is the reference case: its per-asset scope
 * says "try brute force the code", while Program Rules say "Do not Brute force
 * credentials". Both are true; the tooling must cap attempts, not automate a
 * credential attack.
 */
function extractConflicts(text, prohibitions, auth) {
  const conflicts = [];
  const has = (id) => prohibitions.some((row) => row.id === id);
  if (has('bruteforce') && auth.codeGuessingRequested) {
    conflicts.push({
      id: 'bruteforce-vs-code-test',
      text: 'The scope invites guessing the 2FA code; the Program Rules forbid brute-forcing credentials.',
      resolution: 'Cap at 5 code attempts on your own test account, 2 s apart, and stop on any lockout/429. Do not automate or rotate accounts/IPs.',
    });
  }
  if (has('dos') && /rate\s+limit/i.test(text)) {
    conflicts.push({
      id: 'dos-vs-rate-limit',
      text: 'Rate-limit bypass is mentioned, but DoS/availability testing is excluded.',
      resolution: 'Do not flood; test logic with a handful of requests and document the behaviour instead of proving it at scale.',
    });
  }
  if (/business\s+logic\s+errors?\s+and\s+misconfigurations\s+are\s+out\s+of\s+scope/i.test(text)) {
    conflicts.push({
      id: 'logic-out-of-scope',
      text: 'Business-logic errors and misconfigurations are out of scope.',
      resolution: 'Keep them out of the report unless they chain to a confidentiality/integrity impact the policy accepts.',
    });
  }
  if (/only\s+full\s+hack\s+scenario|full\s+hack\s+scenario\s+will\s+be\s+accepted/i.test(text)) {
    conflicts.push({
      id: 'impact-threshold',
      text: 'Only a complete hacking scenario is accepted.',
      resolution: 'Do not submit a reflection, missing header or version banner as the finding; the PoC must change content or read data the tester should not reach.',
    });
  }
  return conflicts;
}

/* ------------------------------------------------------------- matching */

const CLASS_TEMPLATES = {
  clickjacking: ['clickjacking'],
  csrf: ['csrf-token-absent'],
  cors: ['cors-misconfig'],
  open_redirect: ['open-redirect'],
  version_disclosure: ['security-headers', 'directory-listing'],
  tls: ['security-headers'],
  cookie_flags: ['security-headers'],
  csp: ['security-headers'],
  rate_limit: [],
  email_auth: [],
  scanner_only: [],
  dos: ['race-condition', 'request-smuggling', 'cache-poisoning'],
  social: [],
  physical: [],
  self_xss: [],
  content_spoofing: [],
  tabnabbing: [],
  csv_injection: [],
  subdomain_takeover: [],
  broken_links: [],
  theoretical: [],
};

/* Which scan tag an excluded class removes from the proposal. Kept separate
   from CLASS_TEMPLATES because they answer different questions: CLASS_TEMPLATES
   is "which template does this class block", CLASS_TAGS is "which tag does it
   stop the scan from being interested in". */
const CLASS_TAGS = {
  clickjacking: ['clickjacking'],
  csrf: ['csrf'],
  cors: ['cors'],
  open_redirect: ['redirect'],
  csp: ['csp'],
  cookie_flags: ['cookies'],
  version_disclosure: ['recon'],
  tls: [],
  rate_limit: [],
  dos: ['race'],
  upload: ['upload'],
};

function buildConfig(profile) {
  const prohibitions = new Set(profile.prohibitions.map((row) => row.id));
  const exclusionIds = new Set(profile.exclusions.map((row) => row.id));
  const rateLimit = prohibitions.has('dos') || prohibitions.has('bruteforce') ? 10 : 20;
  const blockedTemplates = new Set();

  for (const id of exclusionIds) {
    for (const template of CLASS_TEMPLATES[id] || []) blockedTemplates.add(template);
  }
  if (prohibitions.has('bruteforce')) blockedTemplates.add('default-creds');
  if (prohibitions.has('dos')) {
    for (const template of ['race-condition', 'request-smuggling', 'cache-poisoning']) blockedTemplates.add(template);
  }
  if (prohibitions.has('shells')) blockedTemplates.add('upload-stored-xss');

    /* What the policy puts IN scope decides which classes are worth a probe. An
     upload surface means upload/deserialization/stored-XSS; an asset list means
     recon and access control; a login means auth. Without this the scan runs the
     same defaults against every program, which is how a report fills up with
     hardening findings the program explicitly does not pay for. A class the
     policy excluded is never proposed. */
  const includeTags = new Set();
  if (profile.uploads?.inScope) {
    for (const tag of ['upload', 'deserialization', 'xss']) includeTags.add(tag);
  }
  if (profile.assets?.assets?.length) {
    for (const tag of ['recon', 'access-control']) includeTags.add(tag);
  }
  if (prohibitions.has('bruteforce')) includeTags.add('auth-manual');
  if (!prohibitions.has('dos')) includeTags.add('race');
  if (!exclusionIds.has('cors')) includeTags.add('cors');
  if (!exclusionIds.has('open_redirect')) includeTags.add('redirect');
  if (!exclusionIds.has('csp')) includeTags.add('csp');
  if (!exclusionIds.has('cookie_flags')) includeTags.add('cookies');
  if (!exclusionIds.has('clickjacking')) includeTags.add('clickjacking');
  /* Anything the policy named as excluded is dropped even if a rule above
     added it: the exclusion list wins. */
  for (const id of exclusionIds) {
    for (const tag of CLASS_TAGS[id] || []) includeTags.delete(tag);
  }

  const scanOptions = {
  rateLimit,
  maxEndpoints: 40,
  timeoutMinutes: 60,
  scriptStage: false,
  scriptBudget: 400,
  libraryStage: true,
  libraryIntrusive: false,
  libraryBudget: 1200,
  activeProbe: false,
  excludeTags: 'intrusive,dos',
  includeTags: [...includeTags].sort().join(','),
  };

  const manualChecks = [];
  if (profile.uploads.inScope) {
    manualChecks.push({
      id: 'upload-filter-bypass',
      title: 'Upload filter bypass (extension + content detector)',
      target: profile.assets.primaryAsset ? `https://${profile.assets.primaryAsset}` : 'in-scope upload feature',
      allowedExtensions: profile.uploads.allowedExtensions,
      marker: profile.uploads.contentMarker,
      limits: [
        'Use only your own test account and a file you created.',
        'The proof is that the file is stored and served back; do not upload a shell, a backdoor or anything that executes commands.',
        'If the program requires a full hack, stop at the demonstration that the uploaded file is reachable and rendered — do not modify the index page or read other users’ data.',
        'Delete your own test artefact when the program allows it.',
      ],
      why: 'The policy names an upload prevention system and a content detector, so this is an intended test surface.',
    });
  }
  if (profile.auth.twoFactor) {
    manualChecks.push({
      id: '2fa-bypass',
      title: 'Two-factor authentication bypass (logic, not brute force)',
      target: profile.assets.primaryAsset ? `https://${profile.assets.primaryAsset}` : 'in-scope login',
      limits: [
        'Request a test account from the program; never use a customer or employee account.',
        'Test response manipulation, code reuse, missing binding to the session and backup-code logic.',
        'Maximum 5 code guesses on your own account, 2 s apart; stop on 429, lockout or a warning banner.',
        'Do not rotate accounts, IPs or sessions to defeat a rate limit.',
      ],
      why: 'The scope asks for a 2FA bypass; the Program Rules forbid credential brute force.',
    });
  }

  return {
    scanOptions,
    blockedTemplates: [...blockedTemplates].sort(),
    reportGate: {
      excludedClasses: [...exclusionIds].sort(),
      requirePoc: true,
      requireVideo: profile.report.videoRequired,
      requiredSections: profile.report.sections,
    },
    manualChecks,
  };
}

function buildPlan(profile, config) {
  const steps = [];
  const primary = profile.assets.primaryAsset || 'the in-scope asset';
  steps.push({
    id: 'scope',
    title: 'Confirm the asset is listed',
    detail: `Primary asset: ${primary}. ${profile.assets.testSite ? `Program test site: ${profile.assets.testSite}. ` : ''}Anything outside the published scope is not eligible, even if it is reachable.`,
    limits: ['Do not touch excluded domains, employees, customers or third-party vendors.'],
  });
  if (profile.auth.twoFactor) {
    steps.push({
      id: 'auth',
      title: 'Authenticate with a program-provided test account',
      detail: 'Use the test account the program issues; keep the session jar for the scan only. Never store the password in a report or a log.',
      limits: ['No customer accounts.', 'Stop if the account is locked or the program asks you to.'],
    });
  }
  steps.push({
    id: 'recon',
    title: 'Passive and low-rate active mapping',
    detail: `Scan at ${config.scanOptions.rateLimit} req/s with a ${config.scanOptions.timeoutMinutes}-minute ceiling and ${config.scanOptions.maxEndpoints} endpoints. The gates are the policy, not the tool defaults.`,
    limits: ['One host at a time.', 'No DoS, no flood, no credential stuffing.'],
  });
  if (config.manualChecks.length) {
    for (const check of config.manualChecks) {
      steps.push({
        id: check.id,
        title: check.title,
        detail: check.why,
        limits: check.limits,
      });
    }
  }
  steps.push({
    id: 'evidence',
    title: 'Capture a reproducible proof',
    detail: 'Save the request/response pair, the exact payload, the account used and a timestamp. If the program requires a video, record the full sequence before reporting.',
    limits: ['No PII beyond your own test data.', 'Do not exfiltrate a database to prove access; demonstrate the first row or the index change.'],
  });
  steps.push({
    id: 'report',
    title: 'Write to the required format',
    detail: `Sections: ${profile.report.sections.join(' · ')}.`,
    limits: [
      profile.report.videoRequired ? 'A recorded video is required by this program.' : 'Video is optional unless the report needs it.',
      'State honestly whether the issue is publicly known.',
      'One root cause, one report; duplicates are closed.',
    ],
  });
  return steps;
}

/**
 * Parse a pasted policy. `text` is the whole page; the parser never fetches a
 * URL, so the operator can review exactly what was read.
 */
function parse(text, meta = {}) {
  const body = norm(text);
  if (body.trim().length < 120) {
    return {
      ok: false,
      error: 'POLICY_TOO_SHORT',
      detail: 'paste the program policy (scope + rules + reporting format), not just the hostname',
    };
  }

  const name = extractName(body, meta.name);
  const assets = extractAssets(body);
  const uploads = extractUploads(body);
  const auth = extractAuth(body);
  const prohibitions = extractProhibitions(body);
  const exclusions = extractExclusions(body);
  const sections = extractSections(body);
  const conflicts = extractConflicts(body, prohibitions, auth);
  const videoRequired = /record(?:ed)?\s+a\s+video|video\s+must\s+be\s+included|video\s+is\s+required/i.test(body);
  const safeHarbor = /safe\s+harbor/i.test(body);
  const disclosureRestricted = /may\s+not\s+discuss|express\s+consent|confidential/i.test(body);
  const cvss = /cvss|common\s+vulnerability\s+scoring/i.test(body);
  const duplicatePolicy = /duplicate|same\s+root\s+cause/i.test(body);

  const profile = {
    version: 1,
    name,
    slug: slugify(meta.slug || name),
    generatedAt: new Date().toISOString(),
    assets,
    uploads,
    auth,
    prohibitions,
    exclusions,
    report: {
      sections,
      videoRequired,
      cvss,
      safeHarbor,
      disclosureRestricted,
      duplicatePolicy,
      format: 'hackerone',
    },
    conflicts,
  };

  const config = buildConfig(profile);
  profile.config = config;
  profile.plan = buildPlan(profile, config);

  const warnings = [];
  if (!assets.assets.length) warnings.push('No hostname was found in the text; paste the scope list as well as the rules.');
  if (!exclusions.length) warnings.push('No out-of-scope class was detected; the report gate will only apply the generic HackerOne list.');
  if (conflicts.length) warnings.push(`${conflicts.length} conflict(s) between scope wording and Program Rules were resolved conservatively.`);
  profile.warnings = warnings;

  return {
    ok: true,
    profile,
    summary: {
      name,
      assets: assets.assets.length,
      primaryAsset: assets.primaryAsset,
      prohibitions: prohibitions.length,
      exclusions: exclusions.length,
      sections: sections.length,
      videoRequired,
      manualChecks: config.manualChecks.length,
      conflicts: conflicts.length,
    },
  };
}

/* --------------------------------------------------------------- storage */

function saveProfile(profile) {
  if (!profile || !profile.slug) return { ok: false, error: 'PROFILE_REQUIRED' };
  fs.mkdirSync(PROGRAMS_DIR, { recursive: true });
  const file = path.join(PROGRAMS_DIR, `${slugify(profile.slug)}.json`);
  fs.writeFileSync(file, JSON.stringify(profile, null, 2), 'utf8');
  return { ok: true, saved: true, slug: slugify(profile.slug), file };
}

function save({ name, text, slug } = {}) {
  const parsed = parse(text, { name, slug });
  if (!parsed.ok) return parsed;
  const stored = saveProfile(parsed.profile);
  return { ...parsed, ...stored };
}

function load(slug) {
  const key = slugify(slug);
  const file = path.join(PROGRAMS_DIR, `${key}.json`);
  try {
    const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
    return { ok: true, profile: doc, file };
  } catch (_) {
    return { ok: false, error: 'PROGRAM_NOT_FOUND', detail: `no saved program "${key}"`, dir: PROGRAMS_DIR };
  }
}

function list() {
  try {
    return fs.readdirSync(PROGRAMS_DIR)
      .filter((file) => file.endsWith('.json'))
      .map((file) => {
        try {
          const doc = JSON.parse(fs.readFileSync(path.join(PROGRAMS_DIR, file), 'utf8'));
          return {
            slug: file.replace(/\.json$/, ''),
            name: doc.name || file,
            primaryAsset: doc.assets?.primaryAsset || '',
            generatedAt: doc.generatedAt || null,
            exclusions: (doc.exclusions || []).length,
          };
        } catch (_) {
          return null;
        }
      })
      .filter(Boolean);
  } catch (_) {
    return [];
  }
}

function remove(slug) {
  const key = slugify(slug);
  const file = path.join(PROGRAMS_DIR, `${key}.json`);
  try {
    fs.unlinkSync(file);
    return { ok: true, removed: key };
  } catch (_) {
    return { ok: false, error: 'PROGRAM_NOT_FOUND' };
  }
}

module.exports = {
  parse,
  save,
  saveProfile,
  load,
  list,
  remove,
  slugify,
  DEFAULT_SECTIONS,
  EXCLUSION_RULES,
  PROHIBITION_MATCHERS,
  PROGRAM_DIR: PROGRAMS_DIR,
};