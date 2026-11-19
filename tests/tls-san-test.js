'use strict';

/**
 * TLS SAN matching contract.
 *
 * The audit used `subjectaltname.includes(host)`, which is wrong in both
 * directions: a valid `*.example.com` certificate does not contain the literal
 * string `api.example.com`, so a correct wildcard was reported as a mismatch;
 * and `notexample.com` contains `example.com`, so a wrong certificate passed.
 *
 * This suite pins the matcher's behaviour on both sides. It reads the predicate
 * out of the template source so the test cannot drift from the implementation.
 */

const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const SRC = fs.readFileSync(path.join(__dirname, '..', 'lib', 'scripts', 'templates', 'tls-certificate-audit.js'), 'utf8');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* The template must parse DNS entries rather than substring-match. */
check('the audit parses DNS SAN entries', /\/\^DNS:\/i/.test(SRC) && /\.slice\(4\)/.test(SRC));
check('the audit no longer substring-matches the hostname',
  !/altNames\.toLowerCase\(\)\.includes\(host/.test(SRC));
check('the audit records a control', /ctx\.control\('control:san-list-parsed-and-matched'\)/.test(SRC));
check('a mismatch is only claimed when DNS entries exist', /dnsNames\.length && !sanMatch/.test(SRC));

/* Rebuild the predicate exactly as the template expresses it and exercise it. */
const body = SRC.slice(SRC.indexOf('const sanMatch = dnsNames.some('), SRC.indexOf('/* Control: only claim a mismatch'));
const predicateSrc = body.replace('const sanMatch = dnsNames.some(', '').replace(/\);\s*$/, '');
// eslint-disable-next-line no-new-func
const matcher = new Function('dnsNames', 'host', `
  const target = host.toLowerCase();
  return dnsNames.some(${predicateSrc});
`);

const CASES = [
  [['example.com'], 'example.com', true, 'exact match'],
  [['*.example.com'], 'api.example.com', true, 'wildcard covers one label'],
  [['*.example.com'], 'example.com', false, 'wildcard does not cover the apex'],
  [['*.example.com'], 'a.b.example.com', false, 'wildcard does not cover two labels'],
  [['notexample.com'], 'example.com', false, 'substring must not match'],
  [['example.com'], 'notexample.com', false, 'reverse substring must not match'],
  [['*.example.com'], 'evil-example.com', false, 'suffix confusion must not match'],
  [['api.example.com', 'example.com'], 'example.com', true, 'multi-entry list'],
  [[], 'example.com', false, 'empty list matches nothing'],
  [['*.EXAMPLE.COM'], 'API.example.com', true, 'case-insensitive'],
];

for (const [names, host, want, label] of CASES) {
  let got;
  try { got = matcher(names, host); } catch (err) { got = `threw: ${err.message}`; }
  check(`SAN: ${label}`, got === want, `got ${got}, want ${want}`);
}

console.log(`\n  ${passed} passed, ${failures.length} failed`);
if (failures.length) process.exit(1);