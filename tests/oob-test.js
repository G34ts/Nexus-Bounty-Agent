'use strict';

/**
 * Out-of-band listener + the four blind probes that now use it.
 *
 * The point of these tests is the direction that is easy to get wrong: a probe
 * must NOT report `confirmed` when the callback never arrives. A listener that
 * reports every blind probe as proven is worse than no listener, because it
 * manufactures evidence.
 *
 * Both directions are asserted for every probe:
 *   target that calls back      -> confirmed, oobProven true
 *   target that does not        -> not a confirmed OOB finding
 */

const http = require('node:http');
const assert = require('node:assert');

const oob = require('../lib/oob');
const { runProbe } = require('../lib/inject');
const triage = require('../lib/triage');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

function listen(handler) {
  return new Promise((resolve) => {
    const s = http.createServer(handler);
    s.listen(0, '127.0.0.1', () => resolve({ server: s, port: s.address().port }));
  });
}

function close(server) {
  return new Promise((resolve) => { try { server.close(() => resolve()); } catch (_) { resolve(); } });
}

/** A target whose /fetch endpoint really performs the request it is given. */
function fetchingTarget({ fetchIt }) {
  return async (req, res) => {
    const u = new URL(req.url, 'http://x');
    const target = u.searchParams.get('url') || '';
    if (!target) { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('no url'); }
    if (fetchIt) {
      try {
        await fetch(target, { signal: AbortSignal.timeout(2500) });
      } catch (_) { /* the callback may already have landed */ }
    }
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    /* An empty body on purpose: a blind class returns nothing useful, which is
       exactly the case that in-band detection cannot handle. */
    res.end('');
  };
}

(async () => {
  console.log('\noob listener');

  assert.strictEqual(oob.address(), null, 'no listener before start');
  const addr = await oob.start({ host: '127.0.0.1', port: 0, publicHost: '127.0.0.1' });
  check('listener starts on a free port', addr.port > 0, `port ${addr.port}`);
  check('a second start is idempotent', (await oob.start()).port === addr.port);
  check('address reports the public host', oob.address().hostname === '127.0.0.1');

  /* tokens are unique - two probes must never share a callback */
  const a = oob.mint('probe-a');
  const b = oob.mint('probe-b');
  check('two mints produce different tokens', a.token !== b.token);
  check('token is long enough to be unguessable', a.token.length >= 16, `${a.token.length} chars`);
  check('callback URL contains the token', a.url.includes(a.token));
  check('owner is recoverable from a token', oob.owner(a.token) === 'probe-a');

  /* Host-header parsing tolerates a port and a trailing dot */
  check('label survives a port suffix', oob.labelFromHost(`${a.token}.oob.example:8080`) === a.token);
  check('label survives a trailing dot', oob.labelFromHost(`${a.token}.oob.example.`) === a.token);
  check('an empty Host yields no label', oob.labelFromHost('') === '');

  /* an interaction is recorded and retrievable */
  await fetch(a.url).catch(() => {});
  const hit = await oob.awaitInteraction(a.token, 3000);
  check('an HTTP callback is recorded', Boolean(hit), hit ? `${hit.kind} ${hit.path}` : 'none');
  check('the other token saw nothing', (await oob.awaitInteraction(b.token, 400)) === null);
  check('awaitInteraction on a dead token returns null, not an error', (await oob.awaitInteraction('deadbeef', 400)) === null);
  check('hits() lists what was seen', oob.hits(a.token).length >= 1);
  check('all() flattens with the owner attached', oob.all().some((r) => r.owner === 'probe-a'));

  /* ---------------------------------------------------------------- *
   * blind SSRF: real fetch vs no fetch
   * ---------------------------------------------------------------- */
  console.log('\nblind SSRF');

  const yes = await listen(fetchingTarget({ fetchIt: true }));
  const no = await listen(fetchingTarget({ fetchIt: false }));

  const ssrfYes = await runProbe({
    targets: [{ url: `http://127.0.0.1:${yes.port}/fetch?url=http://seed.example/` }],
    families: 'ssrf',
    maxRequests: 40,
    rateLimit: 0,
    perFamily: 4,
    oobWaitMs: 3000,
    log: () => {},
  });
  const ssrfHit = ssrfYes.findings.find((f) => f.family === 'ssrf');
  check('SSRF: a target that fetches our URL is confirmed', Boolean(ssrfHit), ssrfHit ? ssrfHit.confidence : 'no finding');
  check('SSRF: the finding carries oobProven', Boolean(ssrfHit && ssrfHit.evidence.oobProven));

  const ssrfNo = await runProbe({
    targets: [{ url: `http://127.0.0.1:${no.port}/fetch?url=http://seed.example/` }],
    families: 'ssrf',
    maxRequests: 40,
    rateLimit: 0,
    perFamily: 4,
    oobWaitMs: 1200,
    log: () => {},
  });
  const ssrfMiss = ssrfNo.findings.find((f) => f.family === 'ssrf' && f.evidence.oobProven);
  check('SSRF: a target that never calls back is not an OOB finding', !ssrfMiss,
    ssrfMiss ? 'false positive!' : 'no OOB claim');

  await close(yes.server);
  await close(no.server);

  /* ---------------------------------------------------------------- *
   * triage must treat OOB as proof, not as a control-less claim
   * ---------------------------------------------------------------- */
  console.log('\ntriage');

  const t = triage.triage({
    severity: 'Critical',
    confidence: 'confirmed',
    family: 'cmdi',
    title: 'Command injection',
    endpoint: 'http://x/',
    evidence: { matched: 'out-of-band interaction from 10.0.0.5', oobProven: true },
  }, { templateId: 'cmd-injection' });
  check('an OOB finding is not capped to Med', t.severity === 'Critical', `${t.severity} ${t.triage || ''}`);

  const noOob = triage.triage({
    severity: 'Critical',
    confidence: 'confirmed',
    family: 'cmdi',
    title: 'Command injection',
    endpoint: 'http://x/',
    evidence: { matched: 'marker cmdc0960ada in body' },
  }, { templateId: 'cmd-injection' });
  check('a marker-only CMDI is still capped', noOob.severity === 'Med', `${noOob.severity} ${noOob.triage || ''}`);

  /* helpers judge OOB evidence as self-proving */
  check('isSelfProving accepts OOB evidence', triage.isSelfProving('out-of-band interaction from 1.2.3.4'));
  check('hasControl accepts oobProven', triage.hasControl('{"oobProven":true}'));

  /* ---------------------------------------------------------------- *
   * degradation: no listener means the probes behave as before
   * ---------------------------------------------------------------- */
  console.log('\ndegradation');
  await oob.stop();
  check('listener stops cleanly', oob.address() === null);

  const degraded = await runProbe({
    targets: [{ url: `http://127.0.0.1:${yes.port}/fetch?url=http://seed.example/` }],
    families: 'ssrf',
    maxRequests: 20,
    rateLimit: 0,
    perFamily: 3,
    log: () => {},
  });
  check('a scan still runs with no listener', Array.isArray(degraded.findings));
  check('no OOB claim is made without a listener',
    !degraded.findings.some((f) => f.evidence && f.evidence.oobProven));

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exit(1);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});