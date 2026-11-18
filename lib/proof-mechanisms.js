'use strict';

/**
 * NEXUS-BOUNTY :: proof mechanisms
 * ---------------------------------------------------------------------------
 * A detector's name says which class it tests. This module says how it tried to
 * prove it, because two detectors in the same class can carry very different
 * evidence strength:
 *
 *   readback               write a value, read the persisted state back
 *   identity-differential  the same request as two identities, compared
 *   browser-execution      the payload's own hook fired in a browser
 *   response-differential  baseline vs payload vs control, repeated
 *   timing                 a delay that tracks the injected delay
 *   callback               an out-of-band interaction on a per-attempt token
 *   signature              a known marker/header/banner matched
 *
 * The mapping is intentionally partial: an unknown detector returns `unknown`
 * rather than a guessed mechanism. The yield view then shows how much of the
 * confirmation came from `unknown` evidence, which is the number to shrink.
 */

const MECHANISMS = [
  { id: 'readback', label: 'state read-back' },
  { id: 'identity-differential', label: 'two-identity differential' },
  { id: 'browser-execution', label: 'browser execution hook' },
  { id: 'response-differential', label: 'response differential' },
  { id: 'timing', label: 'timing' },
  { id: 'callback', label: 'out-of-band callback' },
  { id: 'signature', label: 'signature / marker' },
  { id: 'unknown', label: 'not classified' },
];

/* Prefix rules first, then exact ids. Order matters: `family-*` is a prefix. */
const PREFIX_RULES = [
  { prefix: 'nuclei:', mechanism: 'signature' },
  { prefix: 'cve-', mechanism: 'signature' },
  { prefix: 'family-', mechanism: null }, // resolved by the family table below
];

const FAMILY_MECHANISM = {
  xss: 'browser-execution',
  sqli: 'response-differential',
  sqli_blind: 'timing',
  lfi: 'response-differential',
  cmdi: 'callback',
  cmd_injection: 'callback',
  'cmd-injection': 'callback',
  ssrf: 'callback',
  cloud_meta: 'response-differential',
  'cloud-meta': 'response-differential',
  xxe: 'callback',
  jndi: 'callback',
  deser: 'signature',
  ssti: 'response-differential',
  open_redirect: 'signature',
  'open-redirect': 'signature',
  crlf: 'response-differential',
  cors: 'response-differential',
  host_header: 'response-differential',
  'host-header': 'response-differential',
  bypass_403: 'response-differential',
  'bypass-403': 'response-differential',
  graphql: 'response-differential',
  jwt: 'readback',
  proto: 'response-differential',
  race: 'readback',
  nosqli: 'response-differential',
};

const EXACT = {
  'idor-cross-account': 'identity-differential',
  'idor-numeric': 'identity-differential',
  'graphql-bola': 'identity-differential',
  'api-auth-missing': 'identity-differential',
  'basket-idor': 'identity-differential',
  'mass-assignment': 'readback',
  'price-manipulation': 'readback',
  'negative-quantity': 'readback',
  'stored-xss-review': 'readback',
  'upload-stored-xss': 'readback',
  'xss-reflect': 'browser-execution',
  'jwt-kid': 'readback',
  'jwt-none': 'readback',
  'jwt-alg-confusion': 'readback',
  'jwt-weak-secret': 'readback',
  'sqli-boolean': 'response-differential',
  'sqli-error': 'response-differential',
  'sqli-time': 'timing',
  'race-condition': 'readback',
  'request-smuggling': 'timing',
  'ssrf-internal': 'response-differential',
  'xxe': 'callback',
  'security-headers': 'signature',
  'exposed-files': 'signature',
  'exposed-debug-endpoints': 'signature',
  'secret-in-js': 'signature',
  'source-map-exposure': 'signature',
  'directory-listing': 'signature',
  'tls-certificate-audit': 'signature',
  'waf-fingerprint': 'signature',
  'client-side-sink-audit': 'signature',
  'api-verbose-errors': 'signature',
  'api-key-leak': 'signature',
  'cors-misconfig': 'response-differential',
  'api-version-drift': 'signature',
  '403-bypass': 'response-differential',
  'cache-deception': 'response-differential',
  'cache-poisoning': 'response-differential',
  'cache-key-poisoning-detect': 'response-differential',
  clickjacking: 'signature',
  'cookie-attribute-audit': 'signature',
  'coupon-abuse': 'readback',
  'crlf-injection': 'response-differential',
  'csp-weakness-audit': 'signature',
  'csrf-token-absent': 'signature',
  'default-creds': 'readback',
  'deserialization-detect': 'signature',
  'email-html-injection': 'response-differential',
  'exposed-env-file': 'signature',
  'graphql-introspection': 'signature',
  'graphql-suggestions': 'signature',
  'graphql-field-suggestions': 'signature',
  'host-header-injection': 'response-differential',
  'host-header-routing': 'response-differential',
  'http-method-tamper': 'response-differential',
  'http-verbs-allowed': 'response-differential',
  'lfi-traversal': 'response-differential',
  'nextjs-middleware-bypass': 'response-differential',
  'nosql-injection': 'response-differential',
  'nosql-operator-injection': 'response-differential',
  'oauth-redirect': 'signature',
  'oauth-state-missing': 'response-differential',
  'open-redirect': 'signature',
  'open-redirect-param-scan': 'signature',
  'prototype-pollution': 'response-differential',
  'rate-limit-login': 'timing',
  'reset-poisoning': 'response-differential',
  'sensitive-path-probe': 'signature',
  'sri-missing': 'signature',
  'waf-bypass-ladder': 'response-differential',
  'upload-stored-xss': 'readback',
};

function mechanismOf(detector) {
  const id = String(detector || '').toLowerCase();
  if (!id) return 'unknown';
  if (EXACT[id]) return EXACT[id];
  for (const rule of PREFIX_RULES) {
    if (id.startsWith(rule.prefix)) {
      if (rule.mechanism) return rule.mechanism;
      const family = id.slice(rule.prefix.length);
      return FAMILY_MECHANISM[family] || 'unknown';
    }
  }
  if (id.startsWith('script:')) return mechanismOf(id.slice('script:'.length));
  /* The active-probe stage names families without the `family-` prefix
     (`cmd-injection`, `bypass_403`, `cors`). They are the same probes and must
     map to the same mechanism, or their claims fall into `unknown`. */
  if (FAMILY_MECHANISM[id]) return FAMILY_MECHANISM[id];
  return 'unknown';
}

function labelOf(id) {
  return (MECHANISMS.find((row) => row.id === id) || MECHANISMS[MECHANISMS.length - 1]).label;
}

/* Yield by mechanism over the same attempt rows the ledger already groups:
   attempts, claims, proven and confirmed. A mechanism with many claims and no
   confirmation is where false-positive pressure lives. */
function summarise(detectors = []) {
  const byId = new Map(MECHANISMS.map((row) => [row.id, { ...row, attempts: 0, claims: 0, proven: 0, confirmed: 0, detectors: 0 }]));
  for (const detector of detectors) {
    const id = mechanismOf(detector.id);
    const bucket = byId.get(id) || byId.get('unknown');
    bucket.detectors += 1;
    bucket.attempts += Number(detector.attempts) || 0;
    bucket.claims += (Number(detector.outcomes.proven) || 0)
      + (Number(detector.outcomes.refuted) || 0)
      + (Number(detector.outcomes.inconclusive) || 0);
    bucket.proven += Number(detector.outcomes.proven) || 0;
    bucket.confirmed += Number(detector.confirmed) || 0;
  }
  const rows = [...byId.values()].filter((row) => row.detectors > 0);
  return {
    rows,
    note: 'mechanism is a property of the proof the detector is designed to produce; confirmed counts only human-reviewed findings',
  };
}

module.exports = { mechanismOf, labelOf, summarise, MECHANISMS };