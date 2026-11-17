'use strict';

/**
 * NEXUS-BOUNTY :: family probes as first-class script templates
 * ---------------------------------------------------------------------------
 * lib/scripts/family-scripts.js describes one script per payload family, but
 * until now those declarations were only reachable through the active-probe
 * batch (scan stage, /api/families/run, `npm run inject`). This module turns
 * each declaration into a normal registry template, so the operator can run
 * one family, from the script library, the CLI or the API, with its own
 * parameters and its own history row.
 *
 * The heavy lifting stays in lib/inject.js: the template is a thin adapter that
 * calls runProbe({ families: [id] }) and maps its findings onto the script
 * engine's finding shape. One declaration, one verifier, no second payload
 * list to drift.
 *
 * The `source` string on each definition is the writeup the class was
 * calibrated against; it is part of the description, not decoration.
 */

const familyScripts = require('./family-scripts');
const { runProbe } = require('../inject');

const SOURCES = {
  xss: 'HackerOne #1481207 (stored XSS + CSP bypass) and #1549206 (reflected XSS)',
  sqli: 'HackerOne #273946 (error-based SQLi) and #952501 (Solr injection)',
  ssrf: 'HackerOne #2262382 ($25k SSRF via Analytics Reports) and #826361',
  ssti: 'PortSwigger Web Security Academy — server-side template injection',
  lfi: 'HackerOne #1439593 (GitLab arbitrary file read, CVSS 9.6) and #822262',
  open_redirect: 'HackerOne #1865991 and #683298 — low alone, OAuth chain when combined',
  xxe: 'PortSwigger Web Security Academy — XML external entity injection',
  cmdi: 'PortSwigger Web Security Academy — OS command injection',
  crlf: 'HackerOne #1200647 (Grafana CRLF to RCE) and #1878489 (undici Host CRLF)',
  nosqli: 'PortSwigger / OWASP NoSQL injection methodology',
  jwt: 'PortSwigger Web Security Academy — JWT attacks (alg:none, kid, jku)',
  graphql: 'PortSwigger Web Security Academy — GraphQL introspection and BOLA',
  proto: 'PortSwigger prototype pollution research and aw-junaid methodology',
  cloud_meta: 'HackerOne #2262382 — SSRF to AWS metadata credentials',
  bypass_403: 'aufzayed 403-bypass methodology and PortSwigger access-control labs',
  cors: 'PortSwigger Web Security Academy — CORS misconfiguration',
  host_header: 'PortSwigger Web Security Academy — host header injection',
  deser: 'HackerOne #1529790 (Kafka Connect JNDI) and #274990 (RubyGems RCE)',
  jndi: 'HackerOne #1529790 (Log4Shell-class JNDI lookup)',
};

/* State-changing or shell-reaching families are gated behind --confirm in the
   CLI/API. A reflected-XSS probe is not. */
const INTRUSIVE = new Set([
  'sqli', 'ssrf', 'ssti', 'lfi', 'xxe', 'cmdi', 'nosqli',
  'proto', 'cloud_meta', 'deser', 'jndi',
]);

function templateFor(script) {
  const source = SOURCES[script.id] || 'the project research set';
  return {
    id: `family-${script.id.replace(/_/g, '-')}`,
    name: `${script.name} family probe`,
    category: 'Family probe',
    severity: script.severity,
    description: `${script.verify}. Sends ${script.payloads} forge payload(s)${script.ladder ? ' with a plain → double-url retry' : ''} through the family verifier. Source: ${source}.`,
    tags: ['family', script.id, 'active-probe', script.cwe.toLowerCase()],
    intrusive: INTRUSIVE.has(script.id),
    params: [
      { name: 'method', label: 'HTTP method', type: 'select', options: ['GET', 'POST'], default: 'GET' },
      { name: 'body', label: 'POST body', type: 'textarea', default: '', placeholder: '{"user":"a","pass":"b"}', help: 'Required when method is POST' },
      { name: 'contentType', label: 'Content-Type', default: 'application/json' },
      { name: 'perFamily', label: 'Payloads per point', type: 'number', default: 5, help: '2–12, capped by the family script' },
      { name: 'maxRequests', label: 'Request budget', type: 'number', default: 20, help: '4–60 for this single-family run' },
    ],
    async run(ctx) {
      const method = String(ctx.params.method || 'GET').toUpperCase() === 'POST' ? 'POST' : 'GET';
      const body = String(ctx.params.body || '');
      const contentType = String(ctx.params.contentType || 'application/json');
      if (method === 'POST' && !body) {
        ctx.log('method is POST but the body is empty; a body-family probe has nothing to mutate');
        return;
      }
      const target = {
        url: ctx.target,
        method,
        headers: contentType ? { 'Content-Type': contentType } : {},
        ...(method === 'POST' ? { body } : {}),
      };
      const maxRequests = Math.max(4, Math.min(60, Number(ctx.params.maxRequests) || 20));
      const perFamily = Math.max(2, Math.min(12, Number(ctx.params.perFamily) || 5));
      const result = await runProbe({
        targets: [target],
        families: [script.id],
        maxRequests,
        perFamily,
        rateLimit: 0,
        timeoutMs: 8000,
        log: (line) => ctx.log(line),
      });
      /* runProbe has its own budget; without this the run's request count
       stayed 0 and the family looked like it had tested nothing. */
      ctx.charge(result.requests);
      const row = (result.scripts || [])[0] || { status: 'skipped', note: 'family did not run' };
      ctx.log(`${script.id} · ${row.status}${row.note ? ` · ${row.note}` : ''} · ${result.requests}/${maxRequests} request(s)`);

      for (const hit of result.findings || []) {
        ctx.finding({
          severity: hit.severity || script.severity,
          title: hit.title || script.name,
          endpoint: hit.endpoint,
          param: hit.param || '',
          payload: hit.payload || '',
          confidence: hit.confidence || 'likely',
          evidence: {
            ...hit.evidence,
            family: script.id,
            cwe: script.cwe,
            scriptStatus: row.status,
            source,
          },
          note: row.note || '',
        });
      }
    },
  };
}

function list() {
  return familyScripts.list().map(templateFor);
}

module.exports = { list, templateFor, SOURCES, INTRUSIVE };