'use strict';

/**
 * Scan pre-flight.
 *
 * The point is to refuse a run that cannot work BEFORE it is handed a budget,
 * without refusing runs that can. Both directions matter: an over-strict gate
 * would block every mock-tool test suite and every library-only scan.
 */

const { preflight, requiredTools } = require('../lib/preflight');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

const ALL = ['subfinder', 'dnsx', 'httpx', 'katana', 'nuclei'].map((t) => ({ tool: t, available: true, detail: `${t} ok` }));
const okDns = async () => ['93.184.216.34'];
const badDns = async () => { const e = new Error('not found'); e.code = 'ENOTFOUND'; throw e; };

(async () => {
  /* ---- the happy path must not be blocked ---- */
  const good = await preflight({ tools: ALL, options: {}, target: 'example.nexus.test', resolve: okDns });
  check('a healthy plan is ready', good.ok && good.blockers.length === 0, good.summary);
  check('the DNS check reports what it observed', good.checks.some((c) => c.id === 'dns' && /93\.184/.test(c.detail)));

  /* ---- required tools follow the plan ---- */
  check('a URL target does not need subfinder/dnsx',
    !requiredTools({}, 'url').includes('subfinder') && !requiredTools({}, 'url').includes('dnsx'),
    requiredTools({}, 'url').join(','));
  check('skipped stages are not required',
    !requiredTools({ skipStages: ['katana'] }, 'domain').includes('katana'));

  /* ---- a missing binary blocks ---- */
  const noNuclei = ALL.filter((t) => t.tool !== 'nuclei');
  const blocked = await preflight({ tools: noNuclei, options: { libraryStage: false }, target: 'x.nexus.test', resolve: okDns });
  check('a missing nuclei with the library off is a blocker',
    !blocked.ok && blocked.blockers.some((b) => b.id === 'tool:nuclei'), blocked.summary);
  check('the blocker carries a remedy',
    blocked.blockers.every((b) => b.remedy && b.remedy.length > 5));

  /* ---- but the same missing binary is only a warning when the library runs ---- */
  const libOnly = await preflight({ tools: noNuclei, options: { libraryStage: true }, target: 'x.nexus.test', resolve: okDns });
  check('a missing nuclei is only a warning when the library stage runs',
    libOnly.ok && libOnly.warnings.some((w) => w.id === 'tool:nuclei'), libOnly.summary);

  /* ---- a skipped tool is never required ---- */
  const skipped = await preflight({
    tools: ALL.filter((t) => t.tool !== 'katana'),
    options: { skipStages: ['katana'] }, target: 'x.nexus.test', resolve: okDns,
  });
  check('a skipped stage does not block on its missing binary', skipped.ok, skipped.summary);

  /* ---- DNS ---- */
  const noDns = await preflight({ tools: ALL, options: {}, target: 'nope.nexus.test', resolve: badDns });
  check('an unresolvable host is a blocker', !noDns.ok && noDns.blockers.some((b) => b.id === 'dns'), noDns.summary);
  const emptyDns = await preflight({ tools: ALL, options: {}, target: 'x.nexus.test', resolve: async () => [] });
  check('an empty resolution is a blocker', !emptyDns.ok && emptyDns.blockers.some((b) => b.id === 'dns'));

  /* ---- scope ---- */
  const outOfScope = await preflight({ tools: ALL, options: {}, target: 'x.test', resolve: okDns, scopeOk: false, scopeReason: 'NOT_IN_IMPORTED_SCOPE' });
  check('an out-of-scope target is a blocker', !outOfScope.ok && outOfScope.blockers.some((b) => b.id === 'scope'));
  check('a refused scope skips the DNS lookup', !outOfScope.checks.some((c) => c.id === 'dns'));

  /* ---- nothing to run ---- */
  const empty = await preflight({
    tools: ALL,
    options: { skipStages: ['subfinder', 'dnsx', 'httpx', 'katana', 'nuclei'], libraryStage: false, activeProbe: false },
    target: 'x.nexus.test', resolve: okDns,
  });
  check('a plan with every stage skipped and no detectors is a blocker',
    !empty.ok && empty.blockers.some((b) => b.id === 'plan'), empty.summary);
  const libCarries = await preflight({
    tools: ALL,
    options: { skipStages: ['subfinder', 'dnsx', 'httpx', 'katana', 'nuclei'], libraryStage: true },
    target: 'x.nexus.test', resolve: okDns,
  });
  check('the library stage alone is a valid plan', libCarries.ok, libCarries.summary);

  /* ---- log dir ---- */
  const ro = await preflight({ tools: ALL, options: {}, target: 'x.nexus.test', resolve: okDns, writable: false });
  check('an unwritable log directory is a blocker', !ro.ok && ro.blockers.some((b) => b.id === 'logdir'));

  /* ---- mock CLIs: a fixture host must not be blocked ---- */
  const mock = await preflight({ tools: ALL, options: {}, target: 'fixture.nexus.invalid', resolve: badDns, mockTools: true });
  check('an unresolvable fixture host is only a warning under mock tools',
    mock.ok && mock.warnings.some((w) => w.id === 'dns'), mock.summary);
  const realSame = await preflight({ tools: ALL, options: {}, target: 'fixture.nexus.invalid', resolve: badDns, mockTools: false });
  check('the same host still blocks a real scan', !realSame.ok);

  /* ---- wiring: the gate must actually run before the scan row ---- */
  const fs = require('node:fs');
  const path = require('node:path');
  const src = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
  const flightAt = src.indexOf('const flight = await preflight.preflight(');
  const createAt = src.indexOf('store.createScan(scanId, target.id, summariseOptions(options));');
  check('preflight runs before the scan row is created', flightAt > 0 && createAt > flightAt, `flight@${flightAt} create@${createAt}`);
  check('a blocked preflight is audited', /scan\.preflight_blocked/.test(src));
  check('warnings reach the operator log', /preflight warning/.test(src));

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})();