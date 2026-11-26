'use strict';
/**
 * Regression tests for the dnsx output parser.
 *
 * Real dnsx 1.3.1 with `-resp` prints ANSI-colored, double-bracketed records:
 *   example.com \x1b[35mA\x1b[0m] [\x1b[32m104.20.23.154\x1b[0m]
 * The original single-bracket regex silently resolved 0 of 37 hosts. These
 * fixtures are copied verbatim from a live capture.
 */

const fs = require('node:fs');
const path = require('node:path');

const SRC = fs.readFileSync(path.join(__dirname, '..', 'lib', 'endpoint-funnel.js'), 'utf8');

function grab(name) {
  const start = SRC.indexOf(`function ${name}(`);
  if (start < 0) throw new Error(`server.js: function ${name} not found`);
  // Top-level functions close with a brace in column 0. Naive brace counting is
  // unsafe here: parseDnsxRecord contains '{' inside a string and regexes.
  const end = SRC.indexOf('\n}', start);
  if (end < 0) throw new Error(`server.js: could not find end of ${name}`);
  return SRC.slice(start, end + 2);
}

/* eslint-disable no-new-func */
const { parseDnsxRecord } = new Function(`${grab('stripAnsi')}\n${grab('parseDnsxRecord')}\nreturn { parseDnsxRecord };`)();

const cases = [
  {
    name: 'dnsx 1.3.1 -json -a',
    line: '{"host":"www.github.com","ttl":2396,"resolver":["1.0.0.1:53"],"a":["20.205.243.166"],"cname":["github.com"],"status_code":"NOERROR"}',
    host: 'www.github.com',
    ip: '20.205.243.166',
  },
  {
    name: 'dnsx -resp with ANSI + CRLF',
    line: 'example.com [\u001b[35mA\u001b[0m] [\u001b[32m104.20.23.154\u001b[0m] \r',
    host: 'example.com',
    ip: '104.20.23.154',
  },
  {
    name: 'plain bracket form',
    line: 'api.example.com [93.184.216.34]',
    host: 'api.example.com',
    ip: '93.184.216.34',
  },
  {
    name: 'host-only response',
    line: 'mail.example.com',
    host: 'mail.example.com',
    ip: '',
  },
  { name: 'informational line is ignored', line: '[INF] no records found', host: null },
  { name: 'empty line is ignored', line: '   ', host: null },
];

let passed = 0;
let failed = 0;

for (const testCase of cases) {
  const record = parseDnsxRecord(testCase.line);
  const ok = testCase.host === null ? record === null : Boolean(record) && record.host === testCase.host && record.ip === testCase.ip;
  if (ok) {
    passed += 1;
    console.log(`  PASS  ${testCase.name}`);
  } else {
    failed += 1;
    console.log(`  FAIL  ${testCase.name} -> ${JSON.stringify(record)}`);
  }
}

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;