'use strict';

/**
 * Budget: reserve before dispatch, never over-commit.
 *
 * The defects this replaces were counting errors: the library handed 4 requests
 * to a run with 1 remaining, and JS mining checked its cap after reading the
 * next bundle. A budget is only a budget when the refusal happens first.
 *
 * Run: node tests/budget-test.js
 */

const { Budget } = require('../lib/budget');
const { allocatePerRun } = require('../lib/library-stage');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

console.log('\nrequests');
const b = new Budget({ requests: 3 });
check('three reservations fit', b.take().ok && b.take().ok && b.take().ok);
check('the fourth is refused before dispatch', b.take().ok === false && b.reason === 'requests');
check('the used count never exceeds the limit', b.usedRequests === 3 && b.snapshot().remainingRequests === 0);
check('a stopped budget stays stopped', b.take().ok === false);

const zero = new Budget({ requests: 0 });
check('a zero budget refuses the first request', zero.take().ok === false && zero.reason === 'requests');

console.log('\nexternal transport');
const ext = new Budget({ requests: 5 });
ext.spendRequests(4);
check('a transport can charge what it already sent', ext.usedRequests === 4);
check('the last request is still available', ext.take().ok === true);
check('overspend is detected after the fact', ext.spendRequests(1) === false && ext.reason === 'requests');

console.log('\nbytes');
const by = new Budget({ bytes: 10 });
check('bytes under the cap are accepted', by.spendBytes(4) && by.spendBytes(6));
check('bytes over the cap stop the budget', by.spendBytes(1) === false && by.reason === 'bytes');
check('the byte remainder is zero, not negative', by.remainingBytes() === 0);

console.log('\ndeadline');
const dead = new Budget({ deadline: Date.now() - 1 });
check('an expired deadline refuses before anything starts', dead.take().ok === false && dead.reason === 'deadline');
const live = new Budget({ deadline: Date.now() + 60_000 });
check('a live deadline admits work', live.take().ok === true);

console.log('\nlibrary allocation');
check('zero remaining allocates zero', allocatePerRun(0) === 0);
check('one remaining allocates one, not four', allocatePerRun(1) === 1);
check('two remaining allocates two', allocatePerRun(2) === 2);
check('three remaining allocates three', allocatePerRun(3) === 3);
check('the per-template cap still applies', allocatePerRun(500) === 60);
check('negative remaining is zero', allocatePerRun(-5) === 0);

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);