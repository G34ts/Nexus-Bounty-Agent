'use strict';

/**
 * Agent-loop options regression (the open product gap).
 *
 * The loop used to rebuild a preset every iteration and blank the operator's
 * seedUrls/headers/ports/proxy; it never ran a script or library verifier, so
 * "deep" only meant more Nuclei tags. This pins the new contract:
 *
 *   - iteration 1 is discovery, no payload stages;
 *   - later iterations run only the planner-selected family verifiers;
 *   - already-proven classes are not re-run;
 *   - base session/egress options survive every iteration.
 *
 * Run: node tests/agent-plan-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.PORT = '0';
process.env.NEXUS_PORT = '0';
process.env.NEXUS_DB_PATH = path.join(os.tmpdir(), `nexus-agent-plan-${process.pid}.db`);

const { agentOptions, server } = require('../server');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const base = {
  seedUrls: ['https://app.example/login'],
  headers: ['Authorization: Bearer test-token'],
  ports: '8443',
  proxy: 'socks5://127.0.0.1:1080',
  libraryIntrusive: false,
};

const first = agentOptions('balanced', 1, base, null);
check('iteration 1 is discovery only', first.scriptStage === false && first.libraryStage === false && first.activeProbe === false,
  JSON.stringify({ script: first.scriptStage, library: first.libraryStage, probe: first.activeProbe }));
check('the operator session survives iteration 1',
  JSON.stringify(first.seedUrls) === JSON.stringify(base.seedUrls) &&
  JSON.stringify(first.headers) === JSON.stringify(base.headers) &&
  first.ports === base.ports && first.proxy === base.proxy,
  JSON.stringify({ seeds: first.seedUrls, ports: first.ports, proxy: first.proxy }));

const plan = {
  order: [
    { classId: 'xss', state: 'never-attempted', families: ['xss'] },
    { classId: 'sqli', state: 'inconclusive', families: ['sqli'] },
    { classId: 'lfi', state: 'proven', families: ['lfi'] },
  ],
};
const second = agentOptions('balanced', 2, base, plan);
check('iteration 2 runs the planner-selected family verifiers', second.libraryStage === true,
  String(second.libraryStage));
check('selected families are the planned ones, not the whole registry',
  second.libraryScripts.includes('family-xss') && second.libraryScripts.includes('family-sqli'),
  JSON.stringify(second.libraryScripts));
check('an already-proven class is not re-run', !second.libraryScripts.includes('family-lfi'),
  JSON.stringify(second.libraryScripts));
check('the family adapters are not double-spent', second.scriptStage === false, String(second.scriptStage));
check('the session still survives iteration 2', second.proxy === base.proxy && second.ports === base.ports);

const noPlan = agentOptions('balanced', 2, base, { order: [] });
check('without a plan the loop falls back to discovery, not a guessed class',
  noPlan.libraryStage === false, String(noPlan.libraryStage));

console.log(`\n  ${passed} passed, ${failures.length} failed`);
try { server.close(); } catch (_) { /* already closed */ }
process.exit(failures.length ? 1 : 0);