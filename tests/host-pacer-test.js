'use strict';

/**
 * Host pacing: one cooldown per host, shared by the stages that consult it.
 *
 * A 429 or 503 opens a window; a 403 does not. The window honours Retry-After
 * but is capped so a hostile header cannot park the scan.
 *
 * Run: node tests/host-pacer-test.js
 */

const { HostPacer } = require('../lib/host-pacer');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

let now = 1_000_000;
const slept = [];
const pacer = new HostPacer({
  now: () => now,
  sleep: async (ms) => { slept.push(ms); now += ms; },
  capMs: 15_000,
});

console.log('\nretryable answers');
const rate = pacer.note('a.example', { status: 429, headers: { 'retry-after': '2' } });
check('429 opens a window', rate.waitMs === 2000 && rate.klass === 'rate-limit', JSON.stringify(rate));
check('the cooldown is visible', pacer.cooldownMs('a.example') === 2000);

(async () => {
  const waited = await pacer.before('a.example');
  check('before() waits the window', waited === 2000 && slept.includes(2000), `${waited}`);
  check('the cooldown is spent afterwards', pacer.cooldownMs('a.example') === 0);

  const throttled = pacer.note('b.example', { status: 503 });
  check('503 opens a short default pause', throttled.waitMs > 0 && throttled.waitMs <= 750, String(throttled.waitMs));
  check('the class is throttled-backend', throttled.klass === 'throttled-backend');

  const long = pacer.note('c.example', { status: 429, headers: { 'retry-after': '3600' } });
  check('a hostile Retry-After is capped', long.waitMs === 15_000, String(long.waitMs));

  const authz = pacer.note('d.example', { status: 403 });
  check('403 is an authorisation answer, not a pause', authz.waitMs === 0 && authz.klass === 'authz');
  check('no cooldown for 403', pacer.cooldownMs('d.example') === 0);

  const app = pacer.note('e.example', { status: 200 });
  check('200 is the application answering', app.waitMs === 0 && app.klass === 'app');

  const transport = pacer.note('f.example', { status: 0 });
  check('no response is classified as transport', transport.klass === 'transport');

  console.log('\nscoping');
  pacer.note('g.example', { status: 429, headers: { 'retry-after': '1' } });
  check('a cooldown does not leak to another host', pacer.cooldownMs('h.example') === 0);
  check('a context is part of the key', pacer.cooldownMs('g.example', 'proxy') === 0);
  check('the same host and context sees the window', pacer.cooldownMs('g.example', '') === 1000);

  console.log('\nsnapshot');
  const rows = pacer.snapshot();
  check('every touched host is listed', rows.length >= 6, String(rows.length));
  const g = rows.find((row) => row.key.startsWith('g.example'));
  check('the snapshot carries class and counters', g && g.lastClass === 'rate-limit' && g.throttles === 1);

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});