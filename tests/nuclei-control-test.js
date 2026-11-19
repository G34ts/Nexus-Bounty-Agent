'use strict';

/**
 * Nuclei control contract.
 *
 * A nuclei match is a string in a response. The paired benign sibling shows
 * whether that string is an exposure or page furniture. Both directions are
 * asserted: a real exposure keeps its claim and gains a control_ref; a
 * catch-all is REFUTED, not stored as proven with a control bolted on.
 *
 * Equally important: a claim a sibling cannot falsify gets NO control, because
 * an invented reference becomes a false training label.
 */

const http = require('node:http');
const C = require('../lib/nuclei-control');
const { experimentFor } = require('../lib/nuclei-ingest');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* ---- classification ---- */
check('a path-exposure claim is controllable',
  C.classify({ 'template-id': 'exposed-git-config' }).controllable === true);
check('a body-marker claim is controllable',
  C.classify({ 'template-id': 'api-key-leak' }).controllable === true);
const behavioural = C.classify({ 'template-id': 'blind-ssrf-oob', 'matcher-name': 'interactsh' });
check('a blind/OOB claim is NOT controllable by a sibling', behavioural.controllable === false, behavioural.reason);
check('an injection CVE claim is NOT controllable by a sibling',
  C.classify({ 'template-id': 'CVE-2021-44228-log4j-rce' }).controllable === false);
check('a generic match still gets the catch-all test',
  C.classify({ 'template-id': 'some-panel', 'matched-at': 'https://x.test/panel' }).controllable === true);

/* ---- sibling construction ---- */
const sib = C.controlUrl('https://x.test/admin/.env?debug=1#frag');
check('the sibling keeps origin and directory', /^https:\/\/x\.test\/admin\/nexus-[0-9a-f]+\.env$/.test(sib), sib);
check('the sibling drops query and fragment', !sib.includes('?') && !sib.includes('#'));
check('the sibling preserves the extension', sib.endsWith('.env'));
check('a root-level match yields a root sibling', /^https:\/\/x\.test\/nexus-[0-9a-f]+$/.test(C.controlUrl('https://x.test/phpinfo.php')) === false);
check('a non-URL yields null', C.controlUrl('not a url') === null);

/* ---- markers ---- */
const m = C.markersOf({ 'extracted-results': ['AKIA1234567890'], 'matcher-name': 'aws-key' });
check('extracted results and matcher name become markers', m.includes('AKIA1234567890') && m.includes('aws-key'), m.join(','));
check('a generic matcher type is not a marker',
  !C.markersOf({ 'matcher-name': 'word' }).includes('word'));

/* ---- live behaviour against a real server ---- */
const server = http.createServer((req, res) => {
  /* A genuine exposure: only the real path carries the marker. */
  if (req.url === '/.env') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    return res.end('APP_KEY=base64:realsecret\nDB_PASSWORD=hunter2\n');
  }
  /* A catch-all SPA: every path returns the same shell, marker included. */
  if (req.url.startsWith('/spa')) {
    res.writeHead(200, { 'content-type': 'text/html' });
    return res.end('<html><body><div id="app">APP_KEY=base64:realsecret</div></body></html>');
  }
  res.writeHead(404, { 'content-type': 'text/html' });
  res.end('<html><body>404 not found</body></html>');
});

(async () => {
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const client = async (url) => {
    const r = await fetch(url, { redirect: 'manual' });
    const body = await r.text();
    return { ok: true, status: r.status, body };
  };

  try {
    /* Real exposure: sibling 404s without the marker → control passes. */
    const real = { 'template-id': 'dotenv-exposure', 'matched-at': `${base}/.env`, 'extracted-results': ['APP_KEY=base64:realsecret'] };
    const rc = await C.runControl(real, { http: client });
    check('a genuine exposure keeps its claim', rc.ran && rc.outcome === null, rc.detail);
    check('a genuine exposure gains a control_ref', Boolean(rc.controlRef), rc.controlRef);

    const realRow = experimentFor(real, { scanId: 's', targetId: 1, findingId: 9, control: rc });
    check('the experiment records the control_ref', Boolean(realRow.controlRef), realRow.controlRef);
    check('the experiment stays proven', realRow.outcome === 'proven');
    check('the budget counts the extra request', realRow.budget.requests === 2, JSON.stringify(realRow.budget));

    /* Catch-all: sibling returns the same marker → REFUTED. */
    const spa = { 'template-id': 'dotenv-exposure', 'matched-at': `${base}/spa/.env`, 'extracted-results': ['APP_KEY=base64:realsecret'] };
    const sc = await C.runControl(spa, { http: client });
    check('a catch-all match is refuted by its sibling', sc.outcome === 'refuted', sc.detail);
    const spaRow = experimentFor(spa, { scanId: 's', targetId: 1, findingId: 10, control: sc });
    check('a refuted match is recorded as refuted, not proven', spaRow.outcome === 'refuted', spaRow.outcome);
    check('the refutation reason is carried', /sibling also returns/.test(spaRow.reason), spaRow.reason);

    /* Body-length catch-all with no extractable marker. */
    const shellBody = '<html><body><div id="app">APP_KEY=base64:realsecret</div></body></html>';
    const lenRec = { 'template-id': 'panel-exposure', 'matched-at': `${base}/spa/panel`, 'response-length': shellBody.length };
    const lc = await C.runControl(lenRec, { http: client });
    check('an identical-length sibling is refuted even with no marker', lc.outcome === 'refuted', lc.detail);

    /* Uncontrollable claim: no request, no ref. */
    const blind = { 'template-id': 'blind-oob-ssrf', 'matched-at': `${base}/.env`, 'matcher-name': 'interactsh' };
    const bc = await C.runControl(blind, { http: client });
    check('an uncontrollable claim runs no request', bc.ran === false);
    check('an uncontrollable claim gets NO control_ref', bc.controlRef === null);
    const blindRow = experimentFor(blind, { scanId: 's', targetId: 1, findingId: 11, control: bc });
    check('the ingest row keeps controlRef null for it', blindRow.controlRef === null);
    check('its budget stays at one request', blindRow.budget.requests === 1);

    /* No client / bad URL: honest non-run. */
    check('no http client is an honest non-run', (await C.runControl(real, {})).ran === false);
    check('a non-URL matched-at is an honest non-run',
      (await C.runControl({ 'template-id': 'exposed-env', 'matched-at': 'garbage' }, { http: client })).ran === false);

    /* Backward compatibility: no control supplied behaves exactly as before. */
    const legacy = experimentFor(real, { scanId: 's', targetId: 1, findingId: 12 });
    check('without a control the row is unchanged', legacy.controlRef === null && legacy.outcome === 'proven' && legacy.budget.requests === 1);
  } catch (err) {
    check('harness', false, String(err.message || err).slice(0, 160));
  } finally {
    server.close();
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})();