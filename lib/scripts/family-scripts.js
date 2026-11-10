'use strict';

/**
 * NEXUS-BOUNTY :: family scripts
 * ---------------------------------------------------------------------------
 * The payload forge answers "what strings exist for this class". The active
 * probe answers "does this endpoint react to one of them". Between the two
 * there was a gap: the probe picked payloads and verified them inline, with no
 * identity of its own — the scan could not name what ran, the console could not
 * show per-family status, and a blocked family was indistinguishable from a
 * family that simply did not fire.
 *
 * A family script closes that gap. It is the join row between the payload
 * library (hunt) and the verifier:
 *
 *   id            stable identity, also the finding's template id (`family:xss`)
 *   payloadFamily which slice of the forge it pulls from (and how many)
 *   applicable()  when the family can run at all against this endpoint
 *   ladder        whether an encoded retry is worth attempting after a block
 *   verify        the detector that turns a response into a finding
 *
 * `probe` is attached by lib/inject.js at load (the detectors live there), so
 * this module stays a pure description with no dependency cycle.
 *
 * The 19 ids match lib/inject.js FAMILIES and lib/families.js FAMILY_TAGS.
 */

const hunt = require('../hunt');

const DEFINITIONS = [
  { id: 'xss', name: 'Reflected XSS', severity: 'High', cwe: 'CWE-79', ladder: true,
    verify: 'raw payload survives into an HTML body',
    selector: 'query/body parameters with any value' },
  { id: 'sqli', name: 'SQL injection', severity: 'High', cwe: 'CWE-89', ladder: true,
    verify: 'SQL error string, or a true/false boolean differential',
    selector: 'query/body parameters with any value' },
  { id: 'ssrf', name: 'Server-side request forgery', severity: 'High', cwe: 'CWE-918', ladder: true,
    verify: 'server fetched a loopback/IMDS target and returned its body',
    selector: 'url/host/next-shaped parameters' },
  { id: 'ssti', name: 'Server-side template injection', severity: 'High', cwe: 'CWE-1336', ladder: true,
    verify: 'template arithmetic evaluated server-side (9359)',
    selector: 'query/body parameters with any value' },
  { id: 'lfi', name: 'Local file inclusion', severity: 'High', cwe: 'CWE-22', ladder: true,
    verify: 'file marker (/etc/passwd, win.ini, base64 PHP source)',
    selector: 'file/page/path-shaped parameters' },
  { id: 'open_redirect', name: 'Open redirect', severity: 'Med', cwe: 'CWE-601', ladder: true,
    verify: 'Location leaves the target host',
    selector: 'redirect/next/url-shaped parameters' },
  { id: 'xxe', name: 'XML external entity', severity: 'High', cwe: 'CWE-611', ladder: false,
    verify: 'external entity resolved into the response',
    selector: 'POST endpoints that accept XML' },
  { id: 'cmdi', name: 'Command injection', severity: 'Critical', cwe: 'CWE-78', ladder: true,
    verify: 'command output (uid=, gid=, host banner) in the body',
    selector: 'host/ip/name-shaped parameters' },
  { id: 'crlf', name: 'CRLF / header injection', severity: 'Med', cwe: 'CWE-113', ladder: true,
    verify: 'injected header name appears in the response',
    selector: 'any parameter that reaches a response header' },
  { id: 'nosqli', name: 'NoSQL injection', severity: 'High', cwe: 'CWE-943', ladder: false,
    verify: 'operator payload ($ne/$gt) turns a failed login into a success',
    selector: 'POST JSON or form auth endpoints' },
  { id: 'jwt', name: 'JWT alg:none', severity: 'High', cwe: 'CWE-347', ladder: false,
    verify: 'forged unsigned token accepted by the admin endpoint',
    selector: 'token/admin endpoint pairs' },
  { id: 'graphql', name: 'GraphQL introspection', severity: 'Low', cwe: 'CWE-200', ladder: false,
      verify: '__schema returned without auth, or cross-account node read',
      selector: 'POST endpoints whose path or content-type is GraphQL' },
  { id: 'proto', name: 'Prototype pollution', severity: 'High', cwe: 'CWE-1321', ladder: false,
    verify: 'polluted property reflected by a follow-up request',
    selector: 'POST JSON endpoints that merge objects' },
  { id: 'cloud_meta', name: 'Cloud metadata (IMDS)', severity: 'High', cwe: 'CWE-918', ladder: true,
    verify: 'IMDS body (ami-id, instance-id, AccessKeyId) returned',
    selector: 'url/host-shaped parameters' },
  { id: 'bypass_403', name: '403 bypass', severity: 'High', cwe: 'CWE-863', ladder: false,
    verify: 'a path trick turns 403 into 200 with content',
    selector: 'endpoints whose baseline is 403' },
  { id: 'cors', name: 'CORS origin reflection', severity: 'Med', cwe: 'CWE-942', ladder: false,
    verify: 'ACAO reflects an attacker origin, optionally with credentials',
    selector: 'every endpoint (header-based)' },
  { id: 'host_header', name: 'Host header injection', severity: 'Med', cwe: 'CWE-644', ladder: false,
    verify: 'injected Host lands in a link, Location or script origin',
    selector: 'every endpoint (header-based)' },
  { id: 'deser', name: 'Unsafe deserialization', severity: 'High', cwe: 'CWE-502', ladder: false,
    verify: 'serialized object reaches a parser (error/behaviour delta)',
    selector: 'POST endpoints' },
  { id: 'jndi', name: 'JNDI injection', severity: 'Critical', cwe: 'CWE-917', ladder: true,
    verify: 'lookup string reflected into an error or callback',
    selector: 'parameters that reach a logger' },
];

function contentType(target) {
  for (const [name, value] of Object.entries(target.headers || {})) {
    if (name.toLowerCase() === 'content-type') return String(value).toLowerCase();
  }
  return '';
}

function hasPoints(target) {
  try {
    const url = new URL(target.url);
    if ([...url.searchParams.keys()].length) return true;
  } catch (_) { /* invalid url is filtered earlier */ }
  return target.method === 'POST' && Boolean(target.body);
}

function pathOf(target) {
  try { return new URL(target.url).pathname; } catch (_) { return ''; }
}

function paramNames(target) {
  const names = [];
  try {
    const url = new URL(target.url);
    for (const key of url.searchParams.keys()) names.push(key.toLowerCase());
  } catch (_) { /* validated elsewhere */ }
  if (target.method === 'POST' && target.body) {
    const type = contentType(target);
    if (type.includes('json')) {
      try {
        for (const key of Object.keys(JSON.parse(target.body))) names.push(key.toLowerCase());
      } catch (_) { /* invalid json */ }
    } else {
      for (const key of new URLSearchParams(target.body).keys()) names.push(key.toLowerCase());
    }
  }
  return names;
}

const NAME_SETS = {
  sqli: /(^|_)(id|uid|pid|user|account|cat|category|product|item|order|sort|search|q|query|filter|report|invoice|row|record|num|no|key)$/,
  ssrf: /^(url|uri|host|dest|destination|target|link|next|feed|proxy|image|img|avatar|callback|webhook)$/,
  lfi: /(file|page|path|include|require|template|view|load|download|doc|folder|dir|lang|theme|module|src)/,
  redirect: /(redirect|next|return|continue|goto|dest|destination|url|uri|target|callback)/,
  cmdi: /^(host|ip|addr|address|domain|ping|cmd|command|exec|run|query)$/,
  jndi: /^(q|query|search|name|user|username|input|data|msg|message|log)$/,
};

/**
 * How well a target fits a family, 0 = not applicable. The runner sorts by
 * score and takes the top few, so on a large endpoint list `sqli` tests the
 * parameters that look like identifiers instead of the first three URLs.
 */
const SCORE = {
  xss: (t) => (hasPoints(t) ? 2 : 0),
  sqli: (t) => {
    if (!hasPoints(t)) return 0;
    return paramNames(t).some((name) => NAME_SETS.sqli.test(name)) ? 4 : 1;
  },
  ssrf: (t) => {
    if (!hasPoints(t)) return 0;
    return paramNames(t).some((name) => NAME_SETS.ssrf.test(name)) ? 5 : 0;
  },
  ssti: (t) => (hasPoints(t) ? 2 : 0),
  lfi: (t) => {
    if (!hasPoints(t)) return 0;
    return paramNames(t).some((name) => NAME_SETS.lfi.test(name)) ? 5 : 0;
  },
  open_redirect: (t) => {
    if (!hasPoints(t)) return 0;
    if (paramNames(t).some((name) => NAME_SETS.redirect.test(name))) return 5;
    return /(redirect|out|goto|link|sso|oauth)/i.test(pathOf(t)) ? 3 : 0;
  },
  xxe: (t) => (t.method !== 'POST' ? 0 : (contentType(t).includes('xml') ? 5 : 2)),
  cmdi: (t) => {
    if (!hasPoints(t)) return 0;
    return paramNames(t).some((name) => NAME_SETS.cmdi.test(name)) ? 5 : 1;
  },
  crlf: (t) => {
    if (!hasPoints(t)) return 0;
    if (/(crlf|header|redirect|location)/i.test(pathOf(t))
      || paramNames(t).some((name) => /^(next|url|uri|redirect|return|continue|goto|location|header)$/.test(name))) return 5;
    return 1;
  },
  nosqli: (t) => (t.method === 'POST' && /json|x-www-form-urlencoded/.test(contentType(t)) ? 3 : 0),
  jwt: (t) => (/jwt|\/token\b|\/admin\b/i.test(t.url) || t.jwtTokenUrl ? 5 : 0),
  /* A JSON or /graphql path is the classic shape, but an object endpoint with
     numeric ids is where BOLA actually lives. When the operator supplied more
     than one identity, an id-bearing endpoint is worth a cross-account read
     regardless of verb. */
  graphql: (t, baseline, opts = {}) => {
    if (t.method === 'POST' && (/graphql/i.test(pathOf(t)) || contentType(t).includes('json'))) return 4;
    if (opts.multiRole && /\/\d{1,10}(?=[/?#]|$)/.test(t.url)) return opts.roles.length >= 2 ? 3 : 0;
    return 0;
  },
  proto: (t) => (t.method === 'POST' && contentType(t).includes('json') ? 3 : 0),
  cloud_meta: (t) => {
    if (!hasPoints(t)) return 0;
    return paramNames(t).some((name) => NAME_SETS.ssrf.test(name)) ? 4 : 0;
  },
  bypass_403: (t, baseline) => (baseline && baseline.status === 403 ? 5 : 0),
  cors: () => 1,
  host_header: () => 1,
  deser: (t) => (t.method === 'POST' ? 3 : 0),
  jndi: (t) => {
    if (!hasPoints(t)) return 0;
    return paramNames(t).some((name) => NAME_SETS.jndi.test(name)) ? 3 : 1;
  },
};

/* Encoded retries, only attempted after the plain payload set was blocked.
   Double encoding is the one that routinely survives a single-decode filter;
   case mixing and whitespace comments defeat keyword rules that forgot to
   normalise. */
const ENCODINGS = [
  { id: 'plain', wrap: (payload) => payload },
  { id: 'double-url', wrap: (payload) => encodeURIComponent(encodeURIComponent(payload)) },
  { id: 'case-mix', wrap: (payload) => payload.replace(/[a-z]/g, (c) => (Math.random() < 0.5 ? c.toUpperCase() : c)) },
  { id: 'comment-split', wrap: (payload) => payload.replace(/\s+/g, '/**/') },
];

/* What one target costs a family, in requests, at the default four payloads.
   The runner used to split the budget by a relative weight, which told it how
   *valuable* a family was but not what a family *needed*: jwt was handed 21
   requests for six targets when a token fetch plus a forged replay is five
   requests each, so it stopped with "family budget spent" while cheap
   families (cors, host header) never spent their share. Costs turn the budget
   into breadth: how many targets each family can actually finish. */
const COST = {
  xss: 5, sqli: 12, ssrf: 2, ssti: 6, lfi: 6, open_redirect: 4, xxe: 4,
  cmdi: 5, crlf: 3, nosqli: 3, jwt: 3, graphql: 3, proto: 3, cloud_meta: 2,
  bypass_403: 6, cors: 1, host_header: 1, deser: 6, jndi: 4,
};

let cache = null;

function payloadCount(family) {
  try { return hunt.search({ family, limit: 500 }).length; } catch (_) { return 0; }
}

function list() {
  if (cache) return cache;
  cache = DEFINITIONS.map((definition) => ({
    id: definition.id,
    family: definition.id,
    name: definition.name,
    title: definition.name,
    severity: definition.severity,
    cwe: definition.cwe,
    verify: definition.verify,
    selector: definition.selector,
    ladder: definition.ladder,
    payloads: payloadCount(definition.id),
    templateId: `family:${definition.id}`,
    cost: COST[definition.id] || 4,
  }));
  return cache;
}

function get(id) {
  const key = String(id || '').toLowerCase();
  return list().find((script) => script.id === key) || null;
}

/**
 * Attach the verifier functions from lib/inject.js. Kept explicit so a missing
 * detector fails at boot (a family with no verifier is a payload dump, and a
 * payload dump on a scan is noise).
 */
function attachProbes(map = {}) {
  for (const script of list()) {
    const probe = map[script.id];
    if (typeof probe !== 'function') {
      throw new Error(`family script "${script.id}" has no verifier attached`);
    }
    script.probe = probe;
    script.score = SCORE[script.id] || (() => 1);
    script.applicable = (target, baseline) => script.score(target, baseline) > 0;
  }
  return list();
}

module.exports = { list, get, attachProbes, ENCODINGS, DEFINITIONS };