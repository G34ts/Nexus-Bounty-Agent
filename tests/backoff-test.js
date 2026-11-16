'use strict';

/**
 * NEXUS-BOUNTY :: transport behaviour tests (P3)
 * ---------------------------------------------------------------------------
 *   - a 403 that is the app's own authorisation decision is not a WAF block;
 *   - a challenge page is not a filter, and neither is a 429;
 *   - Retry-After is honoured and capped;
 *   - a throttled attempt never teaches "class absent";
 *   - the probe client actually waits and retries instead of hammering.
 *
 * Run: node tests/backoff-test.js
 */

const http = require('node:http');
const backoff = require('../lib/backoff');
const behaviour = require('../lib/behaviour');
const { runProbe } = require('../lib/inject');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* ------------------------------- classify ------------------------------- */
check('200 is an application answer', backoff.classify(200) === 'app');
check('401 means the identity was refused', backoff.classify(401) === 'auth');
check('a bare 403 is an authorisation decision, not a WAF block',
  backoff.classify(403, {}, '{"error":"forbidden"}') === 'authz');
check('a Cloudflare interstitial is a challenge',
  backoff.classify(403, {}, '<title>Just a moment...</title>') === 'challenge');
check('a WAF rejection page is a filter',
  backoff.classify(403, {}, 'Request blocked by security policy') === 'filter');
check('429 is rate-limit, not filter', backoff.classify(429) === 'rate-limit');
check('503 is a shedding backend', backoff.classify(503) === 'throttled-backend');
check('500 is a server error', backoff.classify(500) === 'server');
check('no status is transport', backoff.classify(0) === 'transport');

/* ------------------------------ Retry-After ------------------------------ */
check('delta-seconds is honoured', backoff.retryAfterMs({ 'retry-after': '2' }) === 2000);
check('an HTTP date is honoured', (() => {
  const at = new Date(Date.now() + 3000).toUTCString();
  const ms = backoff.retryAfterMs({ 'retry-after': at });
  return ms >= 1500 && ms <= 3200;
})(), 'date form');
check('a missing header still pauses', backoff.retryAfterMs({}) === 750);
check('the cap wins over a long pause', backoff.retryAfterMs({ 'retry-after': '600' }, 8000) === 8000);
check('garbage falls back to a short pause', backoff.retryAfterMs({ 'retry-after': 'soon' }) === 750);
check('a 403 is not retryable', backoff.isRetryable(403) === false);
check('429 and 503 are retryable', backoff.isRetryable(429) && backoff.isRetryable(503));

/* ------------------------------ learning rule ---------------------------- */
check('only an app answer is learnable', behaviour.learnable('app') === true
  && behaviour.learnable('challenge') === false
  && behaviour.learnable('authz') === false
  && behaviour.learnable('rate-limit') === false);

const rows = [
  { detector: 'xss', outcome: 'no-signal', response_class: 'challenge', created_at: '2026-11-16T01:00:00Z' },
  { detector: 'xss', outcome: 'no-signal', response_class: 'challenge', created_at: '2026-11-16T01:01:00Z' },
  { detector: 'sqli', outcome: 'no-signal', response_class: 'app', created_at: '2026-11-16T01:02:00Z' },
];
const summary = behaviour.summarise(rows);
const xss = summary.find((s) => s.detector === 'xss');
const sqli = summary.find((s) => s.detector === 'sqli');
check('a challenge-page clean result is not learnable', xss.learnable === false, `class=${xss.lastClass}`);
check('an app clean result is learnable', sqli.learnable === true);
check('the planner retries what the WAF answered, and skips what the app answered',
  behaviour.nextAction(xss).action === 'retry' && behaviour.nextAction(sqli).action === 'skip');

const throttled = behaviour.summarise([
  { detector: 'ssrf', outcome: 'throttled', response_class: 'rate-limit' },
]);
check('a throttled detector is marked, not learned', throttled[0].throttles === 1
  && behaviour.nextAction(throttled[0], Date.now(), 0).action !== 'skip');

/* --------------------------- live pacing proof --------------------------- */
function fixture() {
  let hits = 0;
  const server = http.createServer((req, res) => {
    hits += 1;
    if (hits === 1) {
      res.writeHead(429, { 'retry-after': '1', 'content-type': 'text/plain' });
      res.end('slow down');
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<html><body>ok</body></html>');
  });
  return { server, hits: () => hits };
}

(async () => {
  const fx = fixture();
  await new Promise((resolve) => fx.server.listen(0, '127.0.0.1', resolve));
  const port = fx.server.address().port;
  const started = Date.now();
  const result = await runProbe({
    targets: [{ url: `http://127.0.0.1:${port}/search?q=1` }],
    families: ['xss'],
    maxRequests: 20,
    perFamily: 1,
    rateLimit: 0,
    timeoutMs: 4000,
  });
  const elapsed = Date.now() - started;
  fx.server.close();

  check('the throttled request was retried', fx.hits() >= 2, `hits=${fx.hits()}`);
  check('the client waited for Retry-After', elapsed >= 900, `elapsed=${elapsed}ms`);
  check('a throttled probe produces no finding', (result.findings || []).length === 0,
    `findings=${(result.findings || []).length}`);

  /* P2 capture: the family row must carry the response shape, not just a verdict. */
  const row = (result.scripts || [])[0] || {};
  check('the attempt records the content type it was served',
    /text\/html/.test(String(row._contentType || '')), String(row._contentType || 'none'));
  check('the attempt records how long it took', Number(row._timingMs) > 0, `${row._timingMs}ms`);

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => { console.error(err); process.exit(1); });
