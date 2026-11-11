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

function buildParams(template, endpoint) {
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
      params.param = queryName || DEFAULT_PARAM[template.id] || spec.default || 'q';
      continue;
    }
    if (name === 'value') {
      params.value = queryValue || String(spec.default || '1');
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

function requiresSatisfied(template, options) {
  for (const requirement of template.requires || []) {
    if (requirement === 'roles:2') {
      const roles = Array.isArray(options.roles) ? options.roles : [];
      if (roles.length < 2) return `needs two roles (${requirement})`;
    }
  }
  return '';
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

  let selected = requested
    ? requested.map((id) => byId.get(String(id))).filter(Boolean)
    : DEFAULT_TEMPLATES.map((id) => byId.get(id)).filter(Boolean);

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
  let persisted = 0;
  const results = [];

  say(`start · ${selected.length} template(s) · ${urls.length} endpoint(s) · ${maxBudget} request budget`);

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
      continue;
    }

    const missing = requiresSatisfied(template, options);
    if (missing) {
      say(`${template.id} · skipped · ${missing}`);
      results.push({ id: template.id, status: 'skipped', reason: missing });
      continue;
    }

    const endpoint = chooseEndpoint(urls, template);
    const params = buildParams(template, endpoint);
    if (!params) {
      say(`${template.id} · skipped · a required parameter has no value`);
      results.push({ id: template.id, status: 'skipped', reason: 'required-param' });
      continue;
    }

    const remaining = maxBudget - used;
    const perRun = Math.max(4, Math.min(60, remaining));
    let result;
    try {
      result = await engineRun(template.id, {
        target: endpoint,
        params,
        maxRequests: perRun,
        timeoutMs: 12000,
        runTimeoutMs: 60000,
        headers,
        roles: options.roles,
      });
    } catch (err) {
      say(`${template.id} · error · ${String(err.message || err).slice(0, 200)}`, true);
      results.push({ id: template.id, status: 'error', error: String(err.message || err).slice(0, 200) });
      continue;
    }

    used += Number(result.requests) || 0;
    const hits = result.findings || [];
    findings += hits.length;

    for (const hit of hits) {
      try {
        store.addFinding({
          targetId: target.id,
          scanId: scan.id,
          severity: hit.severity,
          title: hit.title,
          endpoint: hit.endpoint,
          rawProof: JSON.stringify({ source: 'library', scriptId: template.id, ...hit }),
          templateId: `script:${template.id}`,
          tags: (template.tags || []).join(','),
          matcher: hit.param || hit.title,
        });
        persisted += 1;
      } catch (err) {
        say(`could not persist ${template.id} finding: ${String(err.message || err).slice(0, 160)}`, true);
      }
    }

    const status = result.ok ? (hits.length ? 'proven' : 'clean') : 'error';
    const suffix = result.ok ? '' : ` · ${String(result.error || 'failed').slice(0, 160)}`;
    say(`${template.id} · ${status} · ${hits.length} finding(s) · ${result.requests || 0} request(s)${suffix}`);
    results.push({
      id: template.id,
      status,
      findings: hits.length,
      requests: Number(result.requests) || 0,
      error: result.ok ? null : String(result.error || '').slice(0, 200),
    });
  }

  const byStatus = results.reduce((acc, row) => {
    acc[row.status] = (acc[row.status] || 0) + 1;
    return acc;
  }, {});
  say(`done · ${findings} finding(s) · ${persisted} persisted · ${used} request(s) · ${Object.entries(byStatus).map(([k, v]) => `${v} ${k}`).join(' · ') || 'no template'}`);

  try {
    store.audit('scan.library_stage', {
      scanId: scan.id,
      target: target.apex_domain,
      templates: selected.length,
      findings,
      persisted,
      requests: used,
      byStatus,
    });
  } catch (_) { /* audit is best effort */ }

  return {
    ok: true,
    templates: selected.length,
    findings,
    persisted,
    requests: used,
    results,
    byStatus,
  };
}

/* Loaded lazily so a broken template cannot crash the server at require time;
   the registry already validates the whole library, so this is belt and
   braces for a test that stubs it out. */
let engineRun = null;
try {
  ({ runScript: engineRun } = require('./scripts/engine'));
} catch (_) {
  engineRun = async () => { throw new Error('script engine unavailable'); };
}

module.exports = { runLibraryStage, DEFAULT_TEMPLATES, chooseEndpoint, buildParams };