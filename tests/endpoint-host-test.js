'use strict';

/**
 * endpointHost() fixtures.
 *
 * Regression that motivated this file: nuclei writes `matched-at` as
 * "host:port" for network templates, `new URL()` parses "host:" as a scheme and
 * returns an empty hostname, and every SSH/TLS finding was silently dropped by
 * the scope validator while the console reported "0 findings".
 *
 *   node tests/endpoint-host-test.js
 */

const assert = require('node:assert');
const { endpointHost } = require('../lib/endpoints');

const cases = [
  // [input, expected, why]
  ['https://api.example.com/v1/users?q=1', 'api.example.com', 'http template with path + query'],
  ['http://scanme.nmap.org:80/', 'scanme.nmap.org', 'http with an explicit port'],
  ['scanme.nmap.org:22', 'scanme.nmap.org', 'network template, no scheme — the regression'],
  ['api.example.com:8443', 'api.example.com', 'alt port'],
  ['api.example.com', 'api.example.com', 'dns template, bare host'],
  ['https://user:pass@api.example.com:8443/x', 'api.example.com', 'userinfo + port'],
  ['http://[::1]:8080/health', '::1', 'bracketed IPv6 with port'],
  ['[2001:db8::1]:443', '2001:db8::1', 'IPv6 without a scheme'],
  ['  https://api.example.com  ', 'api.example.com', 'whitespace trimmed'],
  ['', '', 'empty input'],
  [null, '', 'null input'],
  ['not-a-hostname', 'not-a-hostname', 'left for the grammar gate to reject'],
];

let passed = 0;
for (const [input, expected, why] of cases) {
  try {
    assert.strictEqual(endpointHost(input), expected);
    passed += 1;
    console.log(`  ok   ${JSON.stringify(input)} -> ${expected}  (${why})`);
  } catch (err) {
    console.log(`  FAIL ${JSON.stringify(input)} -> expected ${expected}, got ${JSON.stringify(endpointHost(input))}  (${why})`);
    process.exitCode = 1;
  }
}

console.log(`\n  ${passed} passed, ${cases.length - passed} failed`);
if (passed !== cases.length) process.exitCode = 1;