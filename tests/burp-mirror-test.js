'use strict';
/**
 * Burp hand-off tests.
 *
 * The mirror is the only code that can make a scan wait on a second tool, so it
 * is tested for the things that matter: it builds a valid raw request, it is off
 * by default, it caps itself, it never rejects into the caller, and a dead Burp
 * is a status line rather than a failed scan.
 *
 * No network here beyond the mock MCP server: the real Burp path is covered by
 * tests/burp-test.js.
 */

const assert = require('node:assert');

let passed = 0;
let failed = 0;
function check(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.log(`  FAIL  ${name} -> ${err.message}`);
  }
}

async function checkAsync(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.log(`  FAIL  ${name} -> ${err.message}`);
  }
}

const { BurpMirror, rawRequestFor, tabNameFor, MAX_PUSH } = require('../lib/burp-mirror');

(async () => {
  check('raw request has a request line, Host, and a blank line terminator', () => {
    const req = rawRequestFor('https://app.example/account?id=7', { 'X-Scan-By': 'nexus' });
    assert.ok(req, 'request built');
    const lines = req.content.split('\r\n');
    assert.equal(lines[0], 'GET /account?id=7 HTTP/1.1');
    assert.equal(lines[1], 'Host: app.example');
    assert.ok(lines.includes('X-Scan-By: nexus'), 'custom header carried');
    assert.ok(req.content.endsWith('\r\n\r\n'), 'header/body separator present');
  });

  check('port and scheme are derived from the URL, not guessed', () => {
    const https = rawRequestFor('https://app.example/x');
    assert.equal(https.targetPort, 443);
    assert.equal(https.usesHttps, true);
    const explicit = rawRequestFor('http://app.example:8080/x');
    assert.equal(explicit.targetPort, 8080);
    assert.equal(explicit.usesHttps, false);
    const httpsCustom = rawRequestFor('https://app.example:8443/x');
    assert.equal(httpsCustom.targetPort, 8443);
  });

  check('a non-HTTP endpoint yields no request instead of a broken one', () => {
    assert.equal(rawRequestFor('ftp://app.example/x'), null);
    assert.equal(rawRequestFor('not a url'), null);
    assert.equal(rawRequestFor(''), null);
  });

  check('header injection cannot smuggle a second request line', () => {
    const req = rawRequestFor('https://app.example/', { 'X-Evil': 'a\r\nGET /admin HTTP/1.1' });
    assert.ok(!req.content.includes('\r\nGET /admin'), 'CRLF header dropped');
  });

  check('tab name leads with severity and host, and is bounded', () => {
    const name = tabNameFor({
      severity: 'high',
      endpoint: 'https://app.example/account',
      title: 'Exposed admin console',
    });
    assert.ok(name.startsWith('HIGH app.example'), name);
    assert.ok(name.length <= 120, `length ${name.length}`);
  });

  await checkAsync('the hand-off is off unless the operator opts in', async () => {
    delete process.env.NEXUS_BURP_AUTOPUSH;
    const mirror = new BurpMirror();
    mirror.push({ severity: 'high', endpoint: 'https://app.example/', title: 'x' });
    const tally = await mirror.finish();
    assert.equal(tally.enabled, false);
    assert.equal(mirror.queued, 0, 'nothing was queued while disabled');
  });

  await checkAsync('a dead Burp is a warning, never a rejection', async () => {
    process.env.NEXUS_BURP_AUTOPUSH = '1';
    const warnings = [];
    const mirror = new BurpMirror({ onStatus: (kind, text) => warnings.push(text) });
    /* config/burp.json points at 127.0.0.1:9876, where nothing is listening in
       CI, so this exercises the real failure path end to end. */
    mirror.push({ severity: 'critical', endpoint: 'https://app.example/a', title: 't1' });
    mirror.push({ severity: 'high', endpoint: 'https://app.example/b', title: 't2' });
    const tally = await mirror.finish();
    assert.equal(tally.enabled, true);
    assert.equal(tally.queued, 2);
    assert.equal(tally.opened, 0);
    assert.equal(tally.failed, 2);
    assert.equal(warnings.length, 1, 'a burst of identical failures is reported once');
    delete process.env.NEXUS_BURP_AUTOPUSH;
  });

  await checkAsync('the queue is capped and says so once', async () => {
    process.env.NEXUS_BURP_AUTOPUSH = '1';
    const warnings = [];
    const mirror = new BurpMirror({ onStatus: (_kind, text) => warnings.push(text) });
    for (let i = 0; i < MAX_PUSH + 10; i += 1) {
      mirror.push({ severity: 'low', endpoint: `https://app.example/${i}`, title: `t${i}` });
    }
    assert.equal(mirror.queued, MAX_PUSH, 'queued count capped');
    assert.equal(mirror.skipped, 10, 'overflow counted as skipped');
    await mirror.finish();
    const capLines = warnings.filter((line) => line.includes('stopped at'));
    assert.equal(capLines.length, 1, 'cap announced exactly once');
    delete process.env.NEXUS_BURP_AUTOPUSH;
  });

  await checkAsync('an endpoint that cannot be parsed is skipped, not counted as opened', async () => {
    process.env.NEXUS_BURP_AUTOPUSH = '1';
    const mirror = new BurpMirror();
    mirror.push({ severity: 'low', endpoint: '::::', title: 'broken' });
    const tally = await mirror.finish();
    assert.equal(tally.opened, 0);
    assert.equal(tally.skipped, 1);
    delete process.env.NEXUS_BURP_AUTOPUSH;
  });

  console.log(`\n  ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
})();