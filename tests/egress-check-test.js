'use strict';

/**
 * NEXUS-BOUNTY :: proxy egress policy
 * ---------------------------------------------------------------------------
 * The pre-scan check must fail closed on a dead proxy and must NOT fail when
 * the IP echo service is merely rate-limiting. A real proxied scan aborted on
 * "HTTP 429" from api.ipify.org even though the SOCKS listener had logged the
 * CONNECT and the TLS handshake completed.
 *
 * Run: node tests/egress-check-test.js
 */

const { interpretEcho } = require('../lib/egress');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const json = interpretEcho(200, '{"ip":"203.0.113.7"}');
check('a 200 JSON echo yields the exit IP', json.ok === true && json.ip === '203.0.113.7', JSON.stringify(json));

const plain = interpretEcho(200, '203.0.113.8\n');
check('a plain-text echo is accepted', plain.ok === true && plain.ip === '203.0.113.8', JSON.stringify(plain));

const limited = interpretEcho(429, 'rate limited');
check('a 429 from the echo service does not fail the proxy',
  limited.ok === true && limited.ip === null && limited.status === 429, JSON.stringify(limited));

const down = interpretEcho(503, '<html>maintenance</html>');
check('a 5xx from the echo service does not fail the proxy',
  down.ok === true && down.ip === null && down.status === 503, JSON.stringify(down));

const forbidden = interpretEcho(403, 'blocked');
check('a 403 still fails closed', forbidden.ok === false && forbidden.error === 'HTTP 403', JSON.stringify(forbidden));

const empty = interpretEcho(200, '   ');
check('a 200 with no address fails the check', empty.ok === false && /empty/i.test(empty.error), JSON.stringify(empty));

const nothing = interpretEcho(0, '');
check('a missing status fails closed', nothing.ok === false, JSON.stringify(nothing));

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
