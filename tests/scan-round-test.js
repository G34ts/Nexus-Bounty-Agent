'use strict';

/**
 * NEXUS-BOUNTY :: 2026-11-22 scan-round regression test
 * ---------------------------------------------------------------------------
 * Offline. Fixtures are the response shapes recorded in the m.dana.id and
 * work.8x8.com runs of 2026-11-22, sanitized. No live host is contacted.
 *
 * Three things were wrong in those runs and each is asserted in both
 * directions here:
 *
 *   1. m.dana.id denies in a JSON body with no Server header and no challenge
 *      title. detectChallenge() said "not blocked", so the host was handed to
 *      nuclei as scannable and 2,702 requests came back 403. A normal JSON
 *      response, and a JSON application 403, must still be scannable.
 *   2. The same body names Akamai by reference id. waf-fingerprint said "without
 *      naming itself" and graded a working control Med.
 *   3. request-smuggling used a fixed 2.5 s timeout, so a 909 ms baseline plus
 *      normal jitter reached the cutoff. The timeout must scale, and a stall
 *      that does not reproduce must not be reported.
 *
 *   node tests/scan-round-test.js
 */

const http = require('node:http');
const net = require('node:net');
const engine = require('../lib/scripts/engine');
const { detectChallenge, edgeBodyVendor } = require('../lib/challenge-detect');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

const template = require('../lib/scripts/templates/waf-fingerprint');

/* Recorded m.dana.id denial body (sanitized: reference id and address changed). */
const DANA_BODY = JSON.stringify({
  resultStatus: 1000,
  result: {
    success: false,
    errorMessage: '0.a60e0317.1795347644.4b9cb1ef : 203.0.113.10',
    errorCode: 'AE15002058022999',
    location: 'AKAMAI',
    errorMsg: '0.a60e0317.1795347644.4b9cb1ef : 203.0.113.10',
  },
  tips: 'Processing succeeded',
}, null, 0);

(async () => {
  console.log('\nchallenge detection: a JSON denial is a block');
  const danaRec = { status_code: 403, content_type: 'application/json', cdn_name: '', webserver: '', title: '', header: {}, body_preview: DANA_BODY };
  const verdict = detectChallenge(danaRec);
  check('the recorded JSON denial is detected as an edge response', verdict.blocked === true, verdict.kind);
  check('and the vendor is named from the body', edgeBodyVendor(danaRec) === 'Akamai', edgeBodyVendor(danaRec));
  check('the reference id is recoverable for the evidence', template.bodyReferenceId(DANA_BODY) !== '');

  console.log('challenge detection: normal answers stay scannable');
  check('a 200 JSON body mentioning the vendor is not a block',
    detectChallenge({ status_code: 200, body_preview: '{"location":"AKAMAI park","ok":true}' }).blocked === false);
  check('an application JSON 403 is not a block',
    detectChallenge({ status_code: 403, body_preview: '{"error":"forbidden"}' }).blocked === false);
  check('an HTML challenge page is still a block',
    detectChallenge({ status_code: 403, title: 'Just a moment...' }).blocked === true);
  check('cf-mitigated is still a block',
    detectChallenge({ status_code: 403, header: { 'cf-mitigated': 'challenge' } }).blocked === true);

  console.log('\nwaf-fingerprint: an edge that names itself in the body');
  const edge = http.createServer((req, res) => {
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end(DANA_BODY);
  });
  await new Promise((r) => edge.listen(0, '127.0.0.1', r));
  const edgeRun = await engine.runScript('waf-fingerprint', {
    target: `http://127.0.0.1:${edge.address().port}/`, params: { path: '/', param: 'q' }, maxRequests: 10, runTimeoutMs: 15000,
  });
  const found = edgeRun.findings[0] || {};
  check('a finding is produced', edgeRun.findings.length === 1, `${edgeRun.findings.length}`);
  check('the vendor is named instead of "without naming itself"', /Akamai/.test(String(found.title || '')), found.title);
  check('a block is graded Low, never Med', found.severity === 'Low', found.severity);
  check('the reference id lands in the evidence', Boolean(found.evidence && found.evidence.referenceId), String(found.evidence && found.evidence.referenceId));
  edge.close();

  /* A page that merely answers 200 with a vendor word in a data field must not
     produce a fingerprint claim about a block. */
  const clean = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
  });
  await new Promise((r) => clean.listen(0, '127.0.0.1', r));
  const cleanRun = await engine.runScript('waf-fingerprint', {
    target: `http://127.0.0.1:${clean.address().port}/`, params: { path: '/', param: 'q' }, maxRequests: 10, runTimeoutMs: 15000,
  });
  check('an unidentified, unblocked endpoint reports nothing', cleanRun.findings.length === 0, `${cleanRun.findings.length} finding(s)`);
  clean.close();

  console.log('\nrequest-smuggling: the timeout follows the baseline');
  /* Slow-but-honest origin: every request takes ~700 ms and never stalls. The
     old fixed 2.5 s cutoff plus this latency is where jitter became a finding. */
  const slow = http.createServer((req, res) => {
    req.resume();
    setTimeout(() => { res.writeHead(200, { 'Content-Type': 'text/plain' }); res.end('ok'); }, 700);
  });
  await new Promise((r) => slow.listen(0, '127.0.0.1', r));
  const slowRun = await engine.runScript('request-smuggling', {
    target: `http://127.0.0.1:${slow.address().port}/`, params: {}, maxRequests: 20, runTimeoutMs: 60000,
  });
  check('a uniformly slow origin is not reported as a desync', slowRun.findings.length === 0,
    slowRun.findings.map((f) => f.title).join(' | ') || 'none');
  check('the scaled timeout is stated in the log', slowRun.logs.some((l) => /probe timeout \d+ms/.test(l)),
    slowRun.logs.find((l) => /probe timeout/.test(l)) || 'no line');
  slow.close();

  /* A real desync must still be reported, so the scaling did not turn the
     detector off. Raw socket that holds any dual-framing request for 6 s. */
  const desync = net.createServer((socket) => {
    let buf = '';
    let done = false;
    socket.on('data', (c) => {
      buf += c.toString('latin1');
      if (done || !buf.includes('\r\n\r\n')) return;
      done = true;
      const head = buf.slice(0, buf.indexOf('\r\n\r\n')).toLowerCase();
      const dual = head.includes('transfer-encoding') && head.includes('content-length');
      if (dual) { setTimeout(() => socket.end('HTTP/1.1 400 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'), 6000); return; }
      socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok');
    });
  });
  await new Promise((r) => desync.listen(0, '127.0.0.1', r));
  const desyncRun = await engine.runScript('request-smuggling', {
    target: `http://127.0.0.1:${desync.address().port}/`, params: {}, maxRequests: 30, runTimeoutMs: 90000,
  });
  check('a genuine stall is still reported', desyncRun.findings.length === 1,
    `${desyncRun.findings.length} finding(s)${desyncRun.error ? `, ${desyncRun.error}` : ''}`);
  const ev = (desyncRun.findings[0] || {}).evidence || {};
  check('the evidence records whether the stall reproduced', ev.clteReproduced !== undefined || ev.teclReproduced !== undefined,
    `clte=${ev.clteReproduced} tecl=${ev.teclReproduced}`);
  desync.close();

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exit(1);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});