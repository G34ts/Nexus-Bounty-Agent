'use strict';

/**
 * NEXUS-BOUNTY :: script-library stage
 * ---------------------------------------------------------------------------
 * The Script Library holds the reviewed, parameterised checks (exposed files,
 * source maps, secret scanning, SQLi/SSRF/LFI ladders, request smuggling).
 * Until now they ran only when the operator clicked Run on one of them. This
 * stage makes the safe subset part of a normal scan:
 *
 *   - one template = one check, run against the scan's own endpoint list;
 *   - the target and parameter are filled from a discovered URL, so a template
 *     does not need a hand-typed `/sqli?id=1`;
 *   - intrusive templates stay opt-in (`libraryIntrusive`), because a scan
 *     must not start guessing credentials or dropping tables;
 *   - the finding goes through store.addFinding with `script:<id>` as the
 *     template id, so it lands in the same lifecycle/diff/report path;
 *   - a template that throws is a warning line, never a failed scan.
 */

const fs = require('node:fs');
const path = require('node:path');
const registry = require('./scripts/registry');
const detectorPrecision = require('./detector-precision');
const proofProvenance = require('./proof-provenance');
const cveCatalog = require('./cve-catalog');
const triage = require('./triage');
const baselineLib = require('./baseline');

/* The safe, auto-fillable default. Every entry is non-intrusive in the
   registry and takes either `path` or `paths`, so the stage can point it at a
   real endpoint. Anything that needs credentials, a token pair, a SKU or a
   second identity is deliberately absent; the operator can still add it by id
   with libraryScripts. */
const DEFAULT_TEMPLATES = [
  'security-headers',
  'clickjacking',
  'http-method-tamper',
  'cors-misconfig',
  'host-header-injection',
  'graphql-introspection',
  'graphql-suggestions',
  'exposed-files',
  'directory-listing',
  'source-map-exposure',
  'secret-in-js',
  'api-key-leak',
  'open-redirect',
  'ssrf-internal',
  'lfi-traversal',
  'sqli-error',
  'sqli-boolean',
  'xss-reflect',
  'ssti',
  'crlf-injection',
  'xxe',
  'deserialization-detect',
  'prototype-pollution',
  'request-smuggling',
  'nextjs-middleware-bypass',
];

/* Templates that should run against the site root, not the endpoint the
   injection families prefer. Header/exposure checks are host-wide. */
const ROOT_TEMPLATES = new Set([
  'security-headers', 'clickjacking', 'http-method-tamper',
  'cors-misconfig', 'host-header-injection', 'exposed-files',
  'directory-listing', 'source-map-exposure', 'secret-in-js', 'api-key-leak',
]);

/* Default parameter per template when the chosen endpoint has no query
   string. Matches the template's own default, kept here so the stage does not
   have to parse the template source to discover it. */
const DEFAULT_PARAM = {
  'xss-reflect': 'q',
  'sqli-error': 'id',
  'sqli-boolean': 'id',
  'lfi-traversal': 'file',
  'ssrf-internal': 'url',
  'open-redirect': 'next',
  'crlf-injection': 'next',
  'ssti': 'name',
  'cmd-injection': 'host',
};

const SEVERITY_ORDER = { Critical: 0, High: 1, Med: 2, Low: 3 };

function headerObject(lines) {
  const out = {};
  for (const line of lines || []) {
    const at = String(line).indexOf(':');
    if (at <= 0) continue;
    out[String(line).slice(0, at).trim()] = String(line).slice(at + 1).trim();
  }
  return out;
}

function readEndpointArtifact(logDir, scanId) {
  const file = path.join(logDir, `${scanId}.endpoints.txt`);
  if (!fs.existsSync(file)) return [];
  const seen = new Set();
  const urls = [];
  for (const raw of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    let url;
    try { url = new URL(line); } catch (_) { continue; }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') continue;
    if (seen.has(url.toString())) continue;
    seen.add(url.toString());
    urls.push(url.toString());
  }
  return urls;
}

function pathOf(url) {
  try {
    const parsed = new URL(url);
    return `${parsed.pathname}${parsed.search}` || '/';
  } catch (_) {
    return '/';
  }
}

function pathnameOf(url) {
  try {
    return new URL(url).pathname || '/';
  } catch (_) {
    return '/';
  }
}

function firstParam(url) {
  try {
    const parsed = new URL(url);
    return [...parsed.searchParams.keys()][0] || '';
  } catch (_) {
    return '';
  }
}

/** Prefer a parameter-bearing endpoint; otherwise the first non-root path. */
function chooseEndpoint(urls, template) {
  const list = Array.isArray(urls) ? urls.filter(Boolean) : [];
  if (!list.length) return '';
  if (ROOT_TEMPLATES.has(template.id)) return list[0];
  const withQuery = list.find((url) => firstParam(url));
  if (withQuery) return withQuery;
  const nonRoot = list.find((url) => {
    try { return new URL(url).pathname !== '/'; } catch (_) { return false; }
  });
  return nonRoot || list[0];
}

/* Templates whose `value` parameter is the payload, not a base value to
   mutate. */
const PAYLOAD_VALUE_TEMPLATES = new Set([
  'nextjs-middleware-bypass',
]);

/* Which family vocabulary selects the parameter for a template. A template
   that injects into an id-shaped parameter must be pointed at an id-shaped
   parameter: handing `lfi-traversal` a `?page=2` and `open-redirect` the same
   `?page=2` tests neither class, and the run logs two clean negatives against
   parameters that could never have carried the payload's meaning. */
const PARAM_FAMILY = {
  'sqli-error': 'sqli',
  'sqli-boolean': 'sqli',
  'lfi-traversal': 'lfi',
  'open-redirect': 'redirect',
  'crlf-injection': 'redirect',
  'ssrf-internal': 'ssrf',
  'cmd-injection': 'cmdi',
  'xss-reflect': 'jndi',
  'ssti': 'jndi',
};

/* A template may spend at most what the run has left. The old `max(4, ...)`
   handed 4 requests to a run with 1 remaining, which is how a "budget" stage
   overspends its own cap. Zero means stop, not "try anyway". */
function allocatePerRun(remaining) {
  const left = Math.max(0, Number(remaining) || 0);
  return Math.min(60, left);
}

/* Parameters that are *canonical* injection points for a family, as opposed to
   merely plausible. `?sort=asc` matches the SQLi vocabulary but is almost never
   query-concatenated; `?id=17` is. Without this tier the selector took whichever
   matching endpoint came first in the crawl and spent the class's budget on a
   sort cursor.

   The tier is a *preference*, not a filter: a family with no strong candidate
   still falls back to a weak match, because a weak match is a real test and a
   skipped class is not. */
const STRONG_TOKENS = {
  sqli: new Set(['id', 'uid', 'pid', 'user', 'account', 'order', 'invoice', 'product', 'item', 'report', 'record', 'cat', 'category', 'no', 'num', 'key']),
  lfi: new Set(['file', 'path', 'page', 'include', 'template', 'download', 'doc', 'dir', 'folder', 'load', 'src', 'module']),
  redirect: new Set(['next', 'redirect', 'return', 'continue', 'goto', 'url', 'uri', 'dest', 'destination', 'callback']),
  /* `next` is a redirect parameter, not a fetch target: ranking it strong for
     SSRF sent the SSRF probe at a redirect handler and it reported a clean
     negative while the real `?url=` surface went untested. */
  ssrf: new Set(['url', 'uri', 'dest', 'destination', 'target', 'proxy', 'image', 'img', 'avatar', 'callback', 'webhook', 'fetch', 'remote', 'feed', 'source', 'src', 'endpoint', 'site', 'domain']),
  cmdi: new Set(['host', 'ip', 'addr', 'address', 'domain', 'ping', 'cmd', 'command', 'exec', 'run']),
  jndi: new Set(['q', 'query', 'search', 'name', 'user', 'username', 'input', 'data', 'msg', 'message', 'log', 'param', 'value', 'text']),
};

/* Extracted so the stage can be tested without a live crawl: every
   (url, param) pair is scored, and an endpoint whose own query carries a
   strong parameter beats one that carries a weak match. */
/* Score a bare parameter name. Mined body points carry a dotted path
   (`purposes.tcf_feature_1.legalBasisCode`); the leaf is what the class cares
   about, and it never appears in a URL query for the scorer above to read. */
function scoreParamName(template, name, familyScripts) {
  const family = PARAM_FAMILY[template.id];
  if (!family || !name) return 0;
  if (!familyScripts || !familyScripts.paramMatches(family, name)) return 0;
  const strong = STRONG_TOKENS[family] || new Set();
  const parts = String(name).replace(/([a-z0-9])([A-Z])/g, '$1 $2').split(/[^a-z0-9]+/i)
    .filter(Boolean).map((part) => part.toLowerCase());
  return parts.some((part) => strong.has(part)) ? 2 : 1;
}

function scoreParameter(template, url, familyScripts) {
  const family = PARAM_FAMILY[template.id];
  if (!family) return 0;
  let parsed;
  try { parsed = new URL(url); } catch (_) { return 0; }
  const names = [...parsed.searchParams.keys()];
  if (!names.length) return 0;
  const strong = STRONG_TOKENS[family] || new Set();
  return names.reduce((best, name) => {
    if (!familyScripts.paramMatches(family, name)) return best;
    /* Split the same way the selector does, so `userId` scores strong. */
    const parts = String(name).replace(/([a-z0-9])([A-Z])/g, '$1 $2').split(/[^a-z0-9]+/i)
      .filter(Boolean).map((part) => part.toLowerCase());
    const isStrong = parts.some((part) => strong.has(part));
    return Math.max(best, isStrong ? 2 : 1);
  }, 0);
}

/** The matching parameter itself, preferring a strong one. */
function bestParameter(template, url, familyScripts) {
  const family = PARAM_FAMILY[template.id];
  if (!family) return firstParam(url);
  const strong = STRONG_TOKENS[family] || new Set();
  const names = [...new URL(url).searchParams.keys()];
  const split = (name) => String(name).replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .split(/[^a-z0-9]+/i).filter(Boolean).map((part) => part.toLowerCase());
  return names.find((name) => split(name).some((part) => strong.has(part)))
    || names.find((name) => familyScripts.paramMatches(family, name))
    || firstParam(url);
}

/**
 * Pick the endpoint *and* the parameter for a template.
 *
 * A crawl produces plenty of URLs but few of them carry a parameter the class
 * can use. Trying each candidate parameter in turn is what turns a clean
 * negative into a test: the scan spends one request on `page` and then finds
 * `id`, instead of reporting "SQLi clean" against a pagination cursor.
 */
function chooseTarget(urls, template, familyScripts, surface = null) {
  const list = Array.isArray(urls) ? urls.filter(Boolean) : [];
  const family = PARAM_FAMILY[template.id];

  /* Mined injection points are candidates too. A POST whose parameters live in
     a JSON body has no query string, so a URL-only chooser can never select it:
     measured on a live run, 29 body points were mined and 0 were probed. Only
     injection classes take a body point — a header or config check has no
     parameter to inject and keeps its URL target. */
  const points = surface && Array.isArray(surface.points) ? surface.points : [];
  if (points.length && family && familyScripts) {
    const scored = points
      .filter((p) => p && p.url && p.param)
      .map((p) => ({ p, score: scoreParamName(template, String(p.param).split('.').pop(), familyScripts) }))
      .filter((row) => row.score > 0)
      .sort((a, b) => b.score - a.score);
    if (scored.length) {
      const best = scored[0].p;
      return { endpoint: best.url, param: best.param, point: best };
    }
  }

  if (!list.length) return { endpoint: '', param: '' };
  const endpoint = chooseEndpoint(list, template);
  if (!family || !familyScripts) {
    return { endpoint, param: firstParam(endpoint) };
  }

  /* Rank the parameterised endpoints by whether one of their own parameters
     matches the class, then fall back to the chosen endpoint's first param. */
  const ranked = list
    .map((url) => ({ url, score: scoreParameter(template, url, familyScripts) }))
    .filter((row) => row.score > 0)
    .sort((a, b) => b.score - a.score);

  if (ranked.length) {
    const best = ranked[0].url;
    return { endpoint: best, param: bestParameter(template, best, familyScripts) };
  }
  return { endpoint, param: bestParameter(template, endpoint, familyScripts) };
}

function buildParams(template, endpoint, chosenParam = '') {
  const params = {};
  const ep = endpoint || '';
  const epPath = ep ? pathOf(ep) : '/';
  const epName = ep ? pathnameOf(ep) : '/';
  const queryName = ep ? firstParam(ep) : '';
  let queryValue = '';
  try {
    if (queryName) queryValue = new URL(ep).searchParams.get(queryName) || '';
  } catch (_) { /* endpoint already validated */ }

  for (const spec of template.params || []) {
    const name = spec.name;
    if (name === 'path' || name === 'privatePath' || name === 'staticPath' || name === 'authorizePath') {
      /* A root template should inspect `/`; an injection template should test
         the discovered endpoint. GraphQL keeps its own default. */
      if (template.id.startsWith('graphql-')) params[name] = '/graphql';
      /* Injection templates append `?param=payload` themselves. Handing them
         `/search?q=test` produces `/search?q=test&q=payload`, and the server
         reads the first value (`test`) - the probe then reports a clean
         negative without sending the payload at all. */
      else params[name] = ROOT_TEMPLATES.has(template.id) ? '/' : epName;
      continue;
    }
    if (name === 'paths') continue; // template default list
    if (name === 'param') {
      params.param = chosenParam || queryName || DEFAULT_PARAM[template.id] || spec.default || 'q';
      continue;
    }
    if (name === 'value') {
      /* A template whose value IS the payload keeps its own default; filling it
         with the discovered query value overwrote the exploit header value
         (nextjs) and the check tested nothing. The rest get the discovered
         value so an id-shaped parameter stays id-shaped. */
      params.value = PAYLOAD_VALUE_TEMPLATES.has(template.id)
        ? String(spec.default || '')
        : (queryValue || String(spec.default || '1'));
      continue;
    }
    if (name === 'method') {
      params.method = 'GET';
      continue;
    }
    if (name === 'maxRequests' || name === 'maxScripts') {
      params[name] = 12;
      continue;
    }
    if (name === 'timeoutMs') {
      params.timeoutMs = 2500;
      continue;
    }
    /* `host`, `origin`, `payload`, `file` and the rest keep their default. */
  }

  for (const spec of template.params || []) {
    if (!spec.required) continue;
    const value = params[spec.name] ?? spec.default;
    if (value === undefined || value === null || value === '') return null;
  }
  return params;
}

/**
 * A minimal `http(url, { as })` for role validation: resolves the named role to
 * its header bag and returns { ok, status, body }.
 *
 * Deliberately separate from the script engine's client. Validation runs before
 * any template and must not inherit a template's request shaping, transforms or
 * per-run quota - it is one GET per role against a profile path.
 */
function roleAwareHttp(options, names) {
  const roles = require('./scripts/roles');
  /* roles.headersFor takes the parsed Map, not the raw option. Parsed once here
     because the parse throws on a malformed file and that must surface as a
     skipped validation, not a crash mid-stage. */
  let roleMap = null;
  try { roleMap = roles.parseRoles(options.roles); } catch (_) { roleMap = null; }
  return async (url, { as } = {}) => {
    let headers = {};
    try {
      const bag = roleMap ? roles.headersFor(roleMap, as) : null;
      if (bag) headers = bag;
    } catch (_) { headers = {}; }
    if (!Object.keys(headers).length && names.includes(as)) {
      /* No resolver available: the stage cannot impersonate the role, so say so
         instead of fetching as the operator and calling it validation. */
      return { ok: false, status: 0, body: '', error: `role ${as} could not be resolved` };
    }
    try {
      const res = await fetch(url, {
        redirect: 'follow',
        signal: AbortSignal.timeout(10000),
        headers: { 'User-Agent': 'nexus-bounty-role-check/1.0', ...headers },
      });
      const body = await res.text();
      return { ok: res.ok, status: res.status, body: body.slice(0, 200000) };
    } catch (err) {
      return { ok: false, status: 0, body: '', error: String(err.message || err) };
    }
  };
}

/**
 * Validate the role set once per stage, before any template that compares two
 * identities runs. Cached so N templates cost one validation.
 *
 * Returns a gate object: { allow, downgrade, reason }. `allow:false` means the
 * two roles resolved to the same account and a cross-account claim would be
 * false, so templates requiring two identities are skipped outright.
 */
async function roleGateFor(options, say) {
  if (options._roleGate) return options._roleGate;
  const roleCheck = require('./role-check');
  const names = Array.isArray(options.roles)
    ? options.roles
    : (require('./scripts/roles').parseRolesNames ? require('./scripts/roles').parseRolesNames(options.roles) : []);
  if (!Array.isArray(names) || names.length < 2) {
    options._roleGate = { allow: true, downgrade: true, reason: 'fewer than two roles' };
    return options._roleGate;
  }
  const baseUrl = options._baseUrl || options.baseUrl || '';
  if (!baseUrl) {
    options._roleGate = { allow: true, downgrade: true, reason: 'no base url to validate roles against' };
    return options._roleGate;
  }
  /* Build the fetcher here rather than trusting the caller: validation needs the
     same identity resolution a template gets, and a stage that forgot to pass
     one would silently validate nothing. */
  const http = options._roleHttp || roleAwareHttp(options, names);
  try {
    const verdict = await roleCheck.validate({
      baseUrl,
      roleNames: names,
      http,
      log: (line) => say(`roles · ${line}`),
    });
    options._roleVerdict = verdict;
    options._roleGate = roleCheck.gate(verdict.verdict);
    if (verdict.verdict !== 'distinct') say(`roles · ${verdict.verdict}: ${verdict.reason}`, verdict.verdict === 'identical');
    return options._roleGate;
  } catch (err) {
    options._roleGate = { allow: true, downgrade: true, reason: `role validation failed: ${String(err.message || err).slice(0, 120)}` };
    return options._roleGate;
  }
}

function requiresSatisfied(template, options) {
  for (const requirement of template.requires || []) {
    if (requirement === 'roles:2') {
      const roles = Array.isArray(options.roles) ? options.roles : [];
      if (roles.length < 2) return `needs two roles (${requirement})`;
    }
  }
  return '';
}

/* A plain GET for the baseline probe. It cannot use ctx.http because it runs
   outside a template run, so it repeats the two things that matter: the scan's
   proxy (a baseline taken direct while every finding goes through a proxy would
   compare two different egress points) and a bounded timeout. Failures are
   returned, never thrown - a missing baseline must degrade to "no suppression",
   not to a failed scan. */
function httpFor(endpoint, proxy = '') {
  return async (pathOrUrl) => {
    let url;
    try { url = new URL(pathOrUrl, endpoint).toString(); } catch (_) {
      return { ok: false, status: 0, error: 'bad url', body: '', headers: {}, url: String(pathOrUrl) };
    }
    const started = Date.now();
    try {
      const options = { signal: AbortSignal.timeout(10000), headers: { 'User-Agent': 'nexus-bounty-baseline/1.0' } };
      if (proxy) options.dispatcher = require('./proxy-pool').dispatcherFor(proxy);
      const res = await fetch(url, options);
      const body = await res.text().catch(() => '');
      const headers = {};
      for (const [key, value] of res.headers) headers[key.toLowerCase()] = value;
      return { ok: true, status: res.status, headers, body, url, timeMs: Date.now() - started };
    } catch (err) {
      return { ok: false, status: 0, error: String(err.message || err).slice(0, 160), body: '', headers: {}, url, timeMs: Date.now() - started };
    }
  };
}

async function runLibraryStage({
  scan,
  target,
  options = {},
  logDir,
  store,
  broadcast,
  endpoints,
  budget = 400,
  label = 'library',
  stageName = 'library',
}) {
  /* The loop below shadows `target` with the endpoint it picked for a template,
     so the owning record has to be captured before that: using target.id inside
     the loop wrote NULL into findings.target_id and every library finding was
     silently dropped ("could not persist … NOT NULL constraint failed"). */
  const targetRecord = target;

  const say = (text, warn = false) => {
    const line = `[${label}] ${text}`;
    try {
      if (typeof broadcast === 'function') {
        broadcast(scan.id, {
          type: warn ? 'warn' : 'log',
          scanId: scan.id,
          stage: stageName,
          raw: false,
          data: line,
          ts: new Date().toISOString(),
        });
      }
    } catch (_) { /* a dead socket must not kill the run */ }
    try {
      store.addEvents(scan.id, stageName, [{ stream: warn ? 'stderr' : 'operator', line }]);
    } catch (_) { /* history is best effort */ }
  };

  const urls = Array.isArray(endpoints) && endpoints.length
    ? endpoints
    : readEndpointArtifact(logDir, scan.id);

  if (!urls.length) {
    say('no endpoint to run against, skipping', true);
    return { ok: false, reason: 'no-endpoints', templates: 0, findings: 0, persisted: 0, requests: 0, results: [] };
  }

  const all = registry.list();
    const byId = new Map(all.map((template) => [template.id, template]));
    const requested = Array.isArray(options.libraryScripts) && options.libraryScripts.length
      ? options.libraryScripts
      : null;

    /* CVE band: one probe per family, chosen from the catalog. This is the
       difference between "145k templates" and "19 probes": the band selects the
       families, not one run per CVE. The probes are family templates and stay
       behind the intrusive gate like any other payload-sending template. */
    /* "Known vuln classes": a category selection replaces the default safe
       subset, so ticking Injection runs the injection templates rather than 14
       unrelated recon checks. Explicit ids still add to the set. */
    const classWanted = new Set((Array.isArray(options.libraryClasses) ? options.libraryClasses : [])
      .map((value) => String(value || '').trim().toLowerCase())
      .filter(Boolean));
    const ids = requested ? requested.slice() : (classWanted.size ? [] : DEFAULT_TEMPLATES.slice());
    if (classWanted.size) {
      const picked = all.filter((template) => classWanted.has(String(template.category || '').toLowerCase()));
      for (const template of picked) if (!ids.includes(template.id)) ids.push(template.id);
      say(`library classes · ${[...classWanted].join(', ')} · ${picked.length} template(s)`);
      if (!picked.length) say('no template matches those classes', true);
    }
    let cveBand = null;
    if (options.cveYears) {
      try {
        const band = await cveCatalog.representatives({
          years: options.cveYears,
          family: options.cveFamily,
          kevOnly: options.cveKevOnly,
          maxFamilies: options.cveMaxFamilies,
          perFamily: 2,
        });
        if (!band.ok) {
          say(`cve band ${options.cveYears} · unavailable · ${band.error}${band.hint ? ` · ${band.hint}` : ''}`, true);
        } else if (!band.families.length) {
          say(`cve band ${band.years} · ${band.cveTotal} CVE(s) · no family with a probe`);
        } else {
          cveBand = {
            years: band.years,
            cveTotal: band.cveTotal,
            classified: band.classified,
            unclassified: band.unclassified,
            kev: band.kev,
            familyCount: band.familyCount,
            truncatedFamilies: band.truncatedFamilies,
            families: band.families.map((family) => ({
              family: family.family,
              probe: family.probe,
              total: family.total,
              kev: family.kev,
              cves: family.cves.map((cve) => cve.id),
            })),
          };
          say(`cve band ${band.years} · ${band.cveTotal} CVE(s) · ${band.classified} testable · ${band.unclassified} unclassified · ${band.families.length} probe(s)`);
          for (const family of band.families) {
            say(`  ${family.probe} · ${family.total} CVE(s) · ${family.kev} KEV · ${family.cves.map((cve) => cve.id).join(', ')}`);
            if (!ids.includes(family.probe)) ids.push(family.probe);
          }
          /* A truncated band that says nothing reads as "this is everything".
             Name the families that were cut and the knob that includes them. */
          if (band.truncatedFamilies) {
            say(`${band.truncatedFamilies} families not selected · ${band.familyCount} in band · raise "Max probes" (cveMaxFamilies) to ${band.familyCount} to include them`, true);
          }
        }
      } catch (err) {
        say(`cve band ${options.cveYears} · failed · ${String(err.message || err).slice(0, 200)}`, true);
      }
    }

    let selected = ids.map((id) => byId.get(String(id))).filter(Boolean);

    /* Detectors earn their place from reviewed outcomes. A detector with at
       least 10 labels and precision below the threshold is demoted out of the
       run unless the operator explicitly asks for it. Below 10 labels it is
       insufficient, not bad. */
    try {
      const labelRows = store && typeof store.trainingLabelRows === 'function' ? store.trainingLabelRows() : [];
      const demoted = detectorPrecision.demoted(labelRows);
      if (demoted.size) {
        const removed = selected.filter((template) => demoted.has(template.id));
        if (removed.length) {
                  say(`${removed.length} template(s) demoted by precision · ${removed.map((template) => template.id).join(', ')}`, true);
                  /* A demotion changes what a scan tests, so the decision and its
                     override are recorded. Without the audit row an operator cannot
                     later tell whether a class was skipped by the gate or by choice. */
                  const detail = {
                    demoted: removed.map((template) => template.id),
                    overridden: options.includeDemoted === true,
                    minLabels: detectorPrecision.MIN_LABELS,
                    threshold: detectorPrecision.DEMOTE_BELOW,
                  };
                  try {
                    if (store && typeof store.audit === 'function') {
                      store.audit(options.includeDemoted === true ? 'precision.demotion.override' : 'precision.demotion', detail);
                    }
                  } catch (_) { /* an audit failure must not stop the scan */ }
                  if (options.includeDemoted === true) say('explicit includeDemoted keeps them in this run');
                  else selected = selected.filter((template) => !demoted.has(template.id));
                }
      }
    } catch (err) {
      say(`precision gate unavailable · ${String(err.message || err).slice(0, 120)}`, true);
    }

  /* Stable, useful order: cheap/high-value first, then severity. The budget is
     spent on checks that are likely to fire before a deep injection ladder. */
  selected.sort((a, b) => {
    const ar = ROOT_TEMPLATES.has(a.id) ? 0 : 1;
    const br = ROOT_TEMPLATES.has(b.id) ? 0 : 1;
    if (ar !== br) return ar - br;
    return (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
  });

  if (!selected.length) {
    say('no template selected (check libraryScripts ids)', true);
    return { ok: false, reason: 'no-templates', templates: 0, findings: 0, persisted: 0, requests: 0, results: [] };
  }

  const headers = headerObject(options.headers);
  const maxBudget = Math.max(20, Math.min(5000, Number(budget) || 400));
  let used = 0;
  let findings = 0;
  /* Hits whose evidence matched the host's catch-all page. Kept for the report:
     "suppressed N as catch-all" is the number that stops an operator wondering
     why a check they expected did not fire. */
  const suppressed = [];
  const baselineCache = baselineLib.createCache();
  const hostPacer = options.hostPacer || null;
  let persisted = 0;
  /* Distinct rows written vs sightings deduplicated in-scan. `addFinding`
     returns the existing row for a repeat fingerprint, so the old counter
     (one per successful call) disagreed with the row count in the report and
     read as data loss. Both numbers are kept apart now. */
  let deduped = 0;
  const results = [];

  /* A skipped template is still an attempt the operator selected. Without a row
     it disappears from the coverage ledger, and "selected but never ran" becomes
     indistinguishable from "never considered". */
  const noteSkip = (template, reason, extra = {}) => {
    try {
      store.addExperiment({
        scanId: scan.id,
        targetId: targetRecord.id,
        stage: 'library',
        detector: template.id,
        detectorVersion: proofProvenance.proofIdentity(template),
        endpoint: extra.endpoint || null,
        param: extra.param || null,
        egress: options.egressHttp ? 'browser' : (options.proxy ? 'proxy' : 'direct'),
        outcome: 'untested',
        reason: String(reason).slice(0, 200),
        evidence: { status: 'skipped', reason: String(reason).slice(0, 200) },
      });
    } catch (err) {
      say(`experiment record not written for ${template.id} · ${String(err.message || err).slice(0, 160)}`, true);
    }
  };

  say(`start · ${selected.length} template(s) · ${urls.length} endpoint(s) · ${maxBudget} request budget`);

  /* Before anything that compares two identities: prove the identities are
     actually different. A stage with no role-requiring template skips this
     entirely, so a single-identity scan pays nothing. */
  let roleGate = null;
  if (selected.some((t) => (t.requires || []).includes('roles:2'))) {
    roleGate = await roleGateFor({ ...options, _baseUrl: urls[0] || '' }, say);
  }

  for (const template of selected) {
    if (scan.killed || scan.timedOut) {
      say('stopped by operator', true);
      break;
    }
    if (used >= maxBudget) {
      say(`request budget spent (${used}/${maxBudget})`, true);
      break;
    }

    /* The intrusive gate is not a suggestion: even an explicitly named
       template needs the operator's second opt-in, because a scan must not
       start dropping tables or guessing credentials by accident. */
    if (template.intrusive && options.libraryIntrusive !== true) {
      say(`${template.id} · skipped · intrusive (enable "Include intrusive templates")`);
      results.push({ id: template.id, status: 'skipped', reason: 'intrusive' });
      noteSkip(template, 'intrusive');
      continue;
    }

    const missing = requiresSatisfied(template, options);
    if (missing) {
      say(`${template.id} · skipped · ${missing}`);
      results.push({ id: template.id, status: 'skipped', reason: missing });
      noteSkip(template, missing);
      continue;
    }

    /* A template that compares two identities is only meaningful if they ARE
       two identities. Two jars for the same account make every cross-account
       result fiction, and the finding cannot show it. Validated once per stage
       (the verdict is cached on options._roleVerdict) because it costs requests
       and does not change between templates. */
    if ((template.requires || []).some((r) => r === 'roles:2')) {
      if (roleGate && !roleGate.allow) {
        say(`${template.id} · skipped · ${roleGate.reason}`, true);
        results.push({ id: template.id, status: 'skipped', reason: 'roles-identical' });
        noteSkip(template, 'roles-identical');
        continue;
      }
    }

    /* Endpoint and parameter are chosen together: a crawl has many URLs and
       few parameters the class can actually use, so the selector picks the
       pair instead of always taking the first query string it sees. */
    const target = chooseTarget(urls, template, familyScripts, options.surface || null);
    const params = buildParams(template, target.endpoint, target.param);
    if (!params) {
      say(`${template.id} · skipped · a required parameter has no value`);
      results.push({ id: template.id, status: 'skipped', reason: 'required-param' });
      noteSkip(template, 'required-param', { endpoint: target.endpoint, param: target.param });
      continue;
    }
    if (target.param) {
      say(`${template.id} · target ${pathOf(target.endpoint)} · param ${target.param}`);
    }

    const remaining = maxBudget - used;
    if (remaining <= 0) {
      say(`request budget spent (${used}/${maxBudget})`, true);
      break;
    }
    const perRun = allocatePerRun(remaining);
    const targetHost = (() => { try { return new URL(target.endpoint).hostname; } catch (_) { return null; } })();
    if (hostPacer && targetHost && typeof hostPacer.before === 'function') {
      const waited = await hostPacer.before(targetHost);
      if (waited > 0) say(`${template.id} · paced ${waited}ms for ${targetHost}`, true);
    }
    let result;
    try {
      /* A mined body point needs its payload in the JSON body, not the query.
         The adapter rewrites the template's request at the transport, so no
         template has to know about body injection. */
      const bodyInject = target.point && ['body-json', 'body-form', 'graphql-variables', 'graphql', 'path-id', 'numeric-id', 'uuid'].includes(String(target.point.in))
        ? bodyInjectMod.adapterFor(target.point, (options.surface && options.surface.points) || [])
        : null;
      result = await engineRun(template.id, {
              bodyInject,
              target: target.endpoint,
              params,
              maxRequests: perRun,
              timeoutMs: 12000,
              runTimeoutMs: 60000,
              headers,
              roles: options.roles,
              proxy: options.proxy,
              /* Browser egress: the engine uses this client instead of its own
                 transport, so the probe carries a real browser's fingerprint. */
              egressHttp: options.egressHttp || null,
            });
    } catch (err) {
      say(`${template.id} · error · ${String(err.message || err).slice(0, 200)}`, true);
      results.push({ id: template.id, status: 'error', error: String(err.message || err).slice(0, 200) });
      /* A template that threw is an attempt that produced no answer; recording
         it keeps "error" from disappearing between the log and the record. */
      try {
        store.addExperiment({
          scanId: scan.id,
          targetId: targetRecord.id,
          stage: 'library',
          detector: template.id,
          detectorVersion: proofProvenance.proofIdentity(template),
          endpoint: target.endpoint || null,
          egress: options.egressHttp ? 'browser' : (options.proxy ? 'proxy' : 'direct'),
          outcome: 'inconclusive',
          reason: String(err.message || err).slice(0, 200),
          baselineRef: `baseline:${String(target.endpoint || '').slice(0, 200)}`,
          evidence: { status: 'error' },
          budget: { requests: 0 },
        });
      } catch (_) { /* the results row already carries the error */ }
      continue;
    }

    used += Number(result.requests) || 0;
    const hits = result.findings || [];
    findings += hits.length;

    /* Against the host's catch-all baseline, drop any hit whose evidence is
       indistinguishable from "this path does not exist". A check that asks for a
       random id and gets the generic page back has found the router, not a bug,
       and that is the single most common false positive this tool produces. The
       baseline is one request per origin and cached for the whole run. */
    const survivors = [];
    for (const hit of hits) {
      const baseline = await baselineCache.get(httpFor(target.endpoint, options.proxy), hit.endpoint || target.endpoint);
      if (!baseline || !baseline.ok) { survivors.push(hit); continue; }
      const verdict = baselineLib.isCatchAll(baseline, {
        status: hit.status ?? hit.evidence?.status,
        body: hit.body ?? hit.evidence?.sample,
        headers: hit.headers,
      });
      if (!verdict.same) { survivors.push(hit); continue; }
      say(`${template.id} · catch-all suppressed · ${verdict.why}`);
      suppressed.push({ id: template.id, title: hit.title, why: verdict.why });
    }

    /* Every hit passes the triage gate before it can become a row. The gate is
       the only place that knows a class is informative-by-definition, so
       skipping it here is how the log fills with hardening notes. */
    const triaged = triage.triageAll(survivors, { templateId: template.id, targetId: targetRecord.id });
    if (triaged.summary.closed) {
      say(`${template.id} · ${triaged.summary.closed} closed pre-report · ${triaged.summary.closedClasses.join(', ')}`);
    }

    let findingId = null;
    const findingIds = [];
    for (const hit of [...triaged.kept, ...triaged.closed]) {
      try {
        const stored = store.addFinding({
          targetId: targetRecord.id,
          scanId: scan.id,
          severity: hit.severity,
          title: hit.title,
          endpoint: hit.endpoint,
          rawProof: JSON.stringify({ source: 'library', scriptId: template.id, ...hit }),
          /* A finding that names its attack family is fingerprinted by that
             family, not by the script that happened to produce it. `cve-sweep`
             runs the same probes as the family stage, so keying on the script id
             made one bug two rows with two triage decisions. */
          templateId: hit.family ? `family:${hit.family}` : `script:${template.id}`,
          tags: (template.tags || []).join(','),
          matcher: hit.param || hit.title,
          confidence: hit.confidence,
          triage: hit.triage,
        });
        if (stored && stored.id) {
          if (!findingId) findingId = stored.id;
          if (!findingIds.includes(stored.id)) findingIds.push(stored.id);
        }
        if (stored && stored.created === false) deduped += 1;
        else persisted += 1;
        /* Same contract as the probe stage: a stored row the panel cannot see
           yet reads as "nothing found" while the scan is still running. */
        try {
          broadcast(scan.id, {
            type: 'finding',
            scanId: scan.id,
            data: {
              severity: hit.severity,
              title: hit.title,
              endpoint: hit.endpoint,
              templateId: `script:${template.id}`,
              families: [],
            },
            ts: new Date().toISOString(),
          });
        } catch (_) { /* live update is best effort */ }
      } catch (err) {
        say(`could not persist ${template.id} finding: ${String(err.message || err).slice(0, 160)}`, true);
      }
    }

    /* A run that sent no request tested nothing. Until now every such run was
       recorded as "clean", so tls-certificate-audit on an http target,
       cve-sweep with no band selected, and the family adapters whose
       transport bypassed the meter all counted as coverage the scan never
       had. `not-run` keeps that honest in the record and in every export. */
    const requests = Number(result.requests) || 0;
    const status = result.ok ? (hits.length ? 'proven' : (requests === 0 ? 'not-run' : 'clean')) : 'error';
    const suffix = result.ok ? '' : ` · ${String(result.error || 'failed').slice(0, 160)}`;
    say(`${template.id} · ${status} · ${hits.length} finding(s) · ${requests} request(s)${suffix}`);
    results.push({
      id: template.id,
      status,
      findings: hits.length,
      requests,
      error: result.ok ? null : String(result.error || '').slice(0, 200),
    });

    /* P2: the attempt record, not just the outcome. `skipped` keeps its reason
       (intrusive / missing param / roles) so "not tested" can never be read as
       "tested and clean". */
    try {
      const lastResponse = (result.responses && result.responses[result.responses.length - 1]) || null;
      const timedOut = !result.ok && (result.errorCode === 'TIMEOUT' || /timed out/i.test(String(result.error || '')));
      const outcome = status === 'proven' ? 'proven'
        : status === 'clean' ? 'no-signal'
        : status === 'not-run' ? 'untested'
        : timedOut ? ((lastResponse && lastResponse.status === 429) ? 'throttled' : 'untested')
        : status === 'error' ? 'inconclusive' : 'untested';
      if (hostPacer && targetHost && typeof hostPacer.note === 'function') {
        hostPacer.note(targetHost, {
          status: lastResponse ? lastResponse.status : 0,
          headers: lastResponse ? lastResponse.headers : null,
        });
      }
      store.addExperiment({
        scanId: scan.id,
        targetId: targetRecord.id,
        findingId,
        findingIds,
        stage: 'library',
        detector: template.id,
        detectorVersion: proofProvenance.proofIdentity(template),
        endpoint: target.endpoint || null,
        egress: options.egressHttp ? 'browser' : (options.proxy ? 'proxy' : 'direct'),
        responseClass: lastResponse ? (lastResponse.blocked ? 'filter' : 'app') : null,
        contentType: lastResponse ? lastResponse.contentType || null : null,
        outcome,
        reason: result.ok
          ? (status === 'not-run' ? 'no request sent · preconditions not met' : status)
          : (timedOut ? 'timeout' : String(result.error || 'failed').slice(0, 200)),
        timingMs: Number(result.durationMs ?? result.timeMs) || null,
        timeoutMs: 12000,
        testRef: findingId ? `finding:${findingId}` : null,
        controlRef: Array.isArray(result.controls) && result.controls.length ? result.controls[0] : null,
        baselineRef: `baseline:${String(target.endpoint || '').slice(0, 200)}`,
        evidence: {
          status,
          findings: hits.length,
          requests: Number(result.requests) || 0,
          params: Object.keys(template.params || {}),
        },
        budget: { requests: Number(result.requests) || 0 },
      });
    } catch (err) {
      say(`experiment record not written for ${template.id} · ${String(err.message || err).slice(0, 160)}`, true);
    }
  }

  const byStatus = results.reduce((acc, row) => {
    acc[row.status] = (acc[row.status] || 0) + 1;
    return acc;
  }, {});
  say(`done · ${findings} finding(s) · ${persisted} new row(s) · ${deduped} duplicate sighting(s) · ${used} request(s) · ${Object.entries(byStatus).map(([k, v]) => `${v} ${k}`).join(' · ') || 'no template'}`);

  try {
    store.audit('scan.library_stage', {
      scanId: scan.id,
      target: target.apex_domain,
      templates: selected.length,
      findings,
      persisted,
      deduped,
      requests: used,
      byStatus,
      cve: cveBand ? { years: cveBand.years, cveTotal: cveBand.cveTotal, families: cveBand.families.length } : null,
    });
  } catch (_) { /* audit is best effort */ }

  return {
    ok: true,
    templates: selected.length,
    findings,
    persisted,
    deduped,
    requests: used,
    results,
    byStatus,
    cve: cveBand,
  };
}

/* Loaded lazily so a broken template cannot crash the server at require time;
   the registry already validates the whole library, so this is belt and
   braces for a test that stubs it out. */
const familyScripts = require('./scripts/family-scripts');

let engineRun = null;
try {
const bodyInjectMod = require('./body-inject');
  ({ runScript: engineRun } = require('./scripts/engine'));
} catch (_) {
  engineRun = async () => { throw new Error('script engine unavailable'); };
}

module.exports = { runLibraryStage, DEFAULT_TEMPLATES, chooseEndpoint, chooseTarget, buildParams, allocatePerRun, PARAM_FAMILY };