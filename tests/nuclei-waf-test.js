'use strict';

/**
 * nuclei WAF gate regression.
 *
 * Pins:
 *   - a block/challenge response (body or header signature) is detected;
 *   - a plain application answer — even a 403 — is NOT a block (status is not a
 *     signal), so a protected page never buries a real finding;
 *   - the verdict is cached per endpoint (one probe, not one per match);
 *   - a failed probe is "not blocked", never evidence of a block.
 *
 * Run: node tests/nuclei-waf-test.js
 */

const { createWafGate } = require('../lib/nuclei-waf');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

(async () => {
  let calls = 0;
  const gateBlock = createWafGate({
    http: async () => { calls += 1; return { ok: true, status: 403, body: '<html>Request Rejected</html>', headers: {} }; },
  });
  const v1 = await gateBlock.check('https://x.test/a');
  check('a block page is detected', v1.blocked === true, v1.reason);
  const v2 = await gateBlock.check('https://x.test/a');
  check('the verdict is cached per endpoint', calls === 1 && v2.blocked === true, `calls=${calls}`);
  await gateBlock.check('https://x.test/b');
  check('a distinct endpoint is probed again', calls === 2, `calls=${calls}`);

  const gateHdr = createWafGate({ http: async () => ({ ok: true, status: 200, body: 'ok', headers: { 'cf-mitigated': 'challenge' } }) });
  check('a WAF header is detected', (await gateHdr.check('https://x.test/c')).blocked === true);

  const gateJson = createWafGate({ http: async () => ({ ok: true, status: 200, body: '{"response":"block"}', headers: {} }) });
  check('a JSON block body is detected', (await gateJson.check('https://x.test/j')).blocked === true);

  const gateOk = createWafGate({ http: async () => ({ ok: true, status: 200, body: '<html>Welcome to the app</html>', headers: { 'content-type': 'text/html' } }) });
  check('a normal app page is not blocked', (await gateOk.check('https://x.test/d')).blocked === false);

  const gate403 = createWafGate({ http: async () => ({ ok: true, status: 403, body: '{"error":"not permitted"}', headers: {} }) });
  check('a plain 403 is not a block (status is not a signal)', (await gate403.check('https://x.test/e')).blocked === false);

  const gateErr = createWafGate({ http: async () => { throw new Error('timeout'); } });
  check('a failed probe is not a block', (await gateErr.check('https://x.test/f')).blocked === false);
  check('an empty endpoint is not blocked', (await gateErr.check('')).blocked === false);

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => { console.error(err.stack || err.message); process.exit(1); });