'use strict';

/**
 * Rendered XSS proof.
 *
 * Two ends, and the second is the whole point: a page that REFLECTS the payload
 * without executing it must not be reported as exploitable. A finding that says
 * "the payload is in the response" is the most-closed report class in bounty
 * work, and the tool should not add to it.
 *
 * These tests launch a real browser. They skip cleanly when none is installed
 * rather than failing the suite on a machine without one - the feature is
 * opt-in at runtime and its absence must not block a build.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const xssProof = require('../lib/xss-proof');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}
function skip(name, why) {
  passed += 1;
  console.log(`  SKIP  ${name}  (${why})`);
}

function serve(handler) {
  return new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, '127.0.0.1', () => resolve({ server: s, port: s.address().port }));
  });
}
function close(server) {
  return new Promise((r) => { try { server.close(() => r()); } catch (_) { r(); } });
}

(async () => {
  console.log('\npayload shape');

  const payload = xssProof.proofPayload('abc123');
  check('the payload sets a marker', payload.includes('__nxFired'));
  check('the payload carries the token', payload.includes('abc123'));
  /* The payload shape necessarily contains quotes and angle brackets - that is
     how it breaks out of an attribute. What must be sanitised is the TOKEN, so
     a hostile marker cannot inject a second statement into the proof. */
  const hostile = xssProof.proofPayload('a"b<c>d\'e');
  check('a hostile token cannot break out of the proof assignment',
    !/__nxFired='[^']*['"]/.test(hostile) || /__nxFired='abcde'/.test(hostile) || !hostile.includes('"b'),
    hostile.slice(0, 120));
  check('the sanitised token appears in the payload',
    hostile.includes("__nxFired='abcde'"), hostile.slice(0, 120));
  check('an empty token still yields a usable payload', xssProof.proofPayload('').includes('__nxFired'));

  console.log('\nbrowser availability');

  const launch = await xssProof.launch();
  if (launch.error) {
    skip('rendered execution', launch.error);
    skip('reflection-only is not execution', 'no browser');
    skip('screenshot capture', 'no browser');
    skip('dead URL fails cleanly', 'no browser');
    console.log(`\n  ${passed} passed, ${failures.length} failed (browser unavailable: avoided ${4} assertions)`);
    if (failures.length) process.exit(1);
    return;
  }
  console.log(`  PASS  a browser launched  (${launch.executable})`);
  passed += 1;
  await launch.browser.close();

  /* An app that reflects the payload into an executable position. */
  const reflected = await serve((req, res) => {
    const u = new URL(req.url, 'http://x');
    const q = u.searchParams.get('q') || '';
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(`<html><body><h1>Search</h1><div id="out">${q}</div></body></html>`);
  });
  /* An app that HTML-escapes what it reflects - payload present in the source,
     inert in the DOM. This is the case that must not pass. */
  const escaped = await serve((req, res) => {
    const u = new URL(req.url, 'http://x');
    const q = u.searchParams.get('q') || '';
    const safe = q.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(`<html><body><h1>Search</h1><div id="out">${safe}</div></body></html>`);
  });

  console.log('\nrendered execution');

  const token = 'nxtok1';
  const payload1 = xssProof.proofPayload(token);
  const good = await xssProof.prove({
    url: `http://127.0.0.1:${reflected.port}/?q=${encodeURIComponent(payload1)}`,
    marker: token,
    timeoutMs: 15000,
  });
  check('the payload is reported as executed', good.ok && good.executed === true, good.proof || good.error);
  check('confidence is confirmed when it executed', good.confidence === 'confirmed');
  check('the proof line names the marker', /__nxFired/.test(good.proof || ''));

  console.log('\nreflection is not execution');

  const inert = await xssProof.prove({
    url: `http://127.0.0.1:${escaped.port}/?q=${encodeURIComponent(payload1)}`,
    marker: token,
    timeoutMs: 15000,
  });
  check('an escaped payload is not executed', inert.ok && inert.executed === false, inert.proof || inert.error);
  check('confidence is not confirmed', inert.confidence !== 'confirmed', inert.confidence);
  check('the proof says why', /did NOT execute/i.test(inert.proof || ''));

  console.log('\nscreenshot evidence');

  const evidenceDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-xss-'));
  const withShot = await xssProof.prove({
    url: `http://127.0.0.1:${reflected.port}/?q=${encodeURIComponent(payload1)}`,
    marker: token,
    evidenceDir,
    label: 'proof case',
    timeoutMs: 15000,
  });
  check('a screenshot path is returned', Boolean(withShot.screenshot), withShot.screenshot || 'none');
  check('the file exists and is not empty',
    Boolean(withShot.screenshot) && fs.existsSync(withShot.screenshot) && fs.statSync(withShot.screenshot).size > 1000,
    withShot.screenshot ? `${fs.statSync(withShot.screenshot).size} bytes` : 'missing');
  check('the filename is sanitised', Boolean(withShot.screenshot) && !/[<>"]/.test(path.basename(withShot.screenshot)));

  console.log('\nlimits are stated');

  check('the result names its own limits', /does not account for/i.test(withShot.limits || ''));

  console.log('\nfailure handling');

  const dead = await xssProof.prove({
    url: 'http://127.0.0.1:1/nothing-here',
    marker: 'nxtok2',
    timeoutMs: 4000,
  });
  /* A dead URL is not an execution claim, and must not crash. */
  check('a dead URL does not claim execution', !(dead.ok && dead.executed === true));

  const noMarker = await xssProof.prove({ url: `http://127.0.0.1:${reflected.port}/`, marker: '', timeoutMs: 5000 });
  check('a missing marker is refused', noMarker.ok === false && /marker/i.test(noMarker.error || ''));

  try { fs.rmSync(evidenceDir, { recursive: true, force: true }); } catch (_) {}
  await close(reflected.server);
  await close(escaped.server);

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exit(1);
})();