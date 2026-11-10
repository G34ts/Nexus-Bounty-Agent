'use strict';

/**
 * NEXUS-BOUNTY :: role test (two-identity access control)
 * ---------------------------------------------------------------------------
 * `idor-numeric` guesses. This test pins the upgrade: a template that reads an
 * object as its owner and then as a second account only reports a finding when
 * the attacker's response carries the victim's distinctive values.
 *
 * What is proven here:
 *   1. roles parse from the three shapes an operator actually has (array, map,
 *      bare credential strings), reject framing headers, and never serialise a
 *      credential into a log or a finding;
 *   2. a vulnerable handler produces exactly one High finding with both role
 *      names in the evidence;
 *   3. a handler that enforces ownership produces zero findings;
 *   4. a catch-all that answers 200 to any id produces zero findings
 *      (control 2 — the difference between a routing artefact and a BOLA);
 *   5. a run with one identity refuses instead of guessing;
 *   6. `as: 'anon'` really strips credentials at the wire.
 *
 * Run: node tests/roles-test.js
 */

const http = require('node:http');
const rolesModule = require('../lib/scripts/roles');
const { runScript, runTemplate } = require('../lib/scripts/engine');

const results = [];
let failures = 0;

function ok(name, detail = '') {
  results.push('PASS');
  console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
}
function fail(name, detail = '') {
  failures += 1;
  results.push('FAIL');
  console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
}
function assert(name, cond, detail) {
  cond ? ok(name, detail) : fail(name, detail);
}

const ACCOUNTS = {
  alice: {
    id: 1,
    owner: 'alice',
    subject: 'Q3 payroll forecast',
    headcount: 412,
    code: 'alice-object-marker-7788',
  },
  bob: {
    id: 2,
    owner: 'bob',
    subject: 'Nimbus migration plan',
    headcount: 37,
    code: 'bob-object-marker-9911',
  },
};

const REPORTS = new Map([
  [1, ACCOUNTS.alice],
  [2, ACCOUNTS.bob],
]);

const COOKIES = {
  alice: 'sid=alice-session-COOKIE-SENTINEL-A',
  bob: 'sid=bob-session-COOKIE-SENTINEL-B',
};

function userFrom(req) {
  const auth = String(req.headers.authorization || '');
  const match = /^Bearer\s+(\w+)$/i.exec(auth);
  return match && ACCOUNTS[match[1]] ? match[1] : null;
}

/** mode: 'open' | 'secure' | 'catchall' */
function startLab() {
  const state = { mode: 'open' };
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://lab');
    const send = (status, body, type = 'application/json') => {
      res.writeHead(status, { 'Content-Type': type });
      res.end(typeof body === 'string' ? body : JSON.stringify(body));
    };

    if (url.pathname === '/api/echo') {
      return send(200, {
        authorization: req.headers.authorization || null,
        cookie: req.headers.cookie || null,
      });
    }

    const match = /^\/api\/reports\/(\d+)$/.exec(url.pathname);
    if (!match) return send(404, { error: 'not found' });

    const user = userFrom(req);
    if (!user) return send(401, { error: 'authentication required' });

    const id = Number(match[1]);
    const report = REPORTS.get(id);

    if (state.mode === 'catchall') {
      /* A route that answers every id with the same page: looks like a BOLA,
         is a routing artefact. */
      return send(200, { object: 'unknown', note: 'generic object page for any id' });
    }
    if (!report) return send(404, { error: 'no such object' });
    if (state.mode === 'secure' && report.owner !== user) {
      return send(403, { error: 'not your object' });
    }
    return send(200, report);
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, state, base: `http://127.0.0.1:${port}` });
    });
  });
}

function rolesJson() {
  return JSON.stringify([
    { name: 'victim', cookie: COOKIES.alice, authorization: 'Bearer alice' },
    { name: 'attacker', cookie: COOKIES.bob, authorization: 'Bearer bob' },
  ]);
}

/** A throwaway template: the only thing it does is report what the wire saw. */
const WIRE_PROBE = {
  id: 'role-wire-probe',
  name: 'role wire probe',
  category: 'Test',
  severity: 'Info',
  description: 'reads /api/echo under three identities',
  params: [],
  async run(ctx) {
    for (const [label, as] of [['role', 'attacker'], ['anon', 'anon'], ['base', undefined]]) {
      const res = await ctx.http('/api/echo', as ? { as } : {});
      let body = {};
      try { body = JSON.parse(res.body); } catch (_) { /* keep empty */ }
      ctx.log(`${label} cookie=${body.cookie || ''} auth=${body.authorization || ''}`);
    }
  },
};

async function main() {
  console.log('\nNEXUS role test\n');

  /* ---------------------------------------------------------------- parsing */
  const array = rolesModule.parseRoles(rolesJson());
  assert('array form yields two named roles', array.size === 2 && array.has('victim') && array.has('attacker'));
  assert('role case is preserved', array.get('victim').headers.Authorization === 'Bearer alice');

  const map = rolesModule.parseRoles({ victim: 'sid=a', attacker: 'sid=b' });
  assert('map of bare cookie strings', map.get('attacker').headers.Cookie === 'sid=b');

  const token = rolesModule.parseRoles([{ name: 'svc', token: 'Bearer abc123' }]);
  assert('token shorthand does not double the scheme', token.get('svc').headers.Authorization === 'Bearer abc123', token.get('svc').headers.Authorization);

  let rejectedHost = false;
  try {
    rolesModule.parseRoles([{ name: 'victim', cookie: 'a=b', headers: { Host: 'evil.example' } }]);
  } catch (err) {
    rejectedHost = /framing header/.test(String(err.message));
  }
  assert('framing header (Host) is rejected', rejectedHost);

  let rejectedDup = false;
  try {
    rolesModule.parseRoles([{ name: 'victim', cookie: 'a=b' }, { name: 'victim', cookie: 'c=d' }]);
  } catch (err) {
    rejectedDup = /duplicate/.test(String(err.message));
  }
  assert('duplicate role names are rejected', rejectedDup);

  let rejectedMany = false;
  try {
    rolesModule.parseRoles(Array.from({ length: 9 }, (_, i) => ({ name: `r${i}`, cookie: `s=${i}` })));
  } catch (err) {
    rejectedMany = /at most 8/.test(String(err.message));
  }
  assert('role count is capped', rejectedMany);

  const fallback = rolesModule.parseRoles(undefined, { cookie: 'sid=legacy' });
  assert('single-cookie runs get a default role', fallback.size === 1 && fallback.has('default'));

  const described = JSON.stringify(rolesModule.describe(array));
  assert('describe() carries no credential values', !described.includes('SENTINEL') && !described.includes('Bearer'));

  let unknownRole = '';
  try {
    rolesModule.apply({ Cookie: 'x=y' }, array, 'nobody');
  } catch (err) {
    unknownRole = String(err.message);
  }
  assert('unknown role fails loudly with the available names', /unknown role "nobody"/.test(unknownRole) && /victim/.test(unknownRole));

  /* ------------------------------------------------------------------- lab */
  const lab = await startLab();
  try {
    /* ------------------------------------------------------- open handler */
    const open = await runScript('idor-cross-account', {
      target: `${lab.base}/api/reports/1`,
      roles: rolesJson(),
      params: { path: '/api/reports/', victimId: '1', attackerId: '2' },
    });
    assert('open handler: run completes', open.ok, open.error || 'ok');
    assert('open handler: exactly one finding', open.findings.length === 1, `${open.findings.length}`);
    const finding = open.findings[0] || {};
    assert('open handler: finding is High', finding.severity === 'High', finding.severity);
    assert('open handler: finding is confirmed', finding.confidence === 'confirmed', finding.confidence);
    assert(
      'open handler: evidence names both identities',
      finding.evidence && finding.evidence.victimRole === 'victim' && finding.evidence.attackerRole === 'attacker',
      JSON.stringify(finding.evidence && { victimRole: finding.evidence.victimRole, attackerRole: finding.evidence.attackerRole }),
    );
    assert(
      'open handler: evidence leaks a victim-only marker',
      Array.isArray(finding.evidence?.leakedSample) && finding.evidence.leakedSample.includes('alice-object-marker-7788'),
      JSON.stringify(finding.evidence?.leakedSample || []),
    );

    const serialised = JSON.stringify(open);
    assert(
      'credentials never reach logs or findings',
      !serialised.includes('COOKIE-SENTINEL') && !serialised.includes('Bearer alice') && !serialised.includes('Bearer bob'),
      'scanned result JSON',
    );

    /* ----------------------------------------------------- secure handler */
    lab.state.mode = 'secure';
    const secure = await runScript('idor-cross-account', {
      target: `${lab.base}/api/reports/1`,
      roles: rolesJson(),
      params: { path: '/api/reports/', victimId: '1', attackerId: '2' },
    });
    assert('secure handler: zero findings', secure.findings.length === 0, `${secure.findings.length}`);
    assert(
      'secure handler: reports enforced ownership',
      secure.logs.some((line) => /ownership enforced/.test(line)),
      secure.logs.join(' | ').slice(0, 160),
    );

    /* --------------------------------------------------- catch-all handler */
    lab.state.mode = 'catchall';
    const catchall = await runScript('idor-cross-account', {
      target: `${lab.base}/api/reports/1`,
      roles: rolesJson(),
      params: { path: '/api/reports/', victimId: '1', attackerId: '2' },
    });
    assert('catch-all handler: zero findings', catchall.findings.length === 0, `${catchall.findings.length}`);
    assert(
      'catch-all handler: control identifies the routing artefact',
      catchall.logs.some((line) => /catch-all/.test(line)),
      catchall.logs.join(' | ').slice(0, 160),
    );

    /* ------------------------------------------------------ one identity */
    lab.state.mode = 'open';
    const single = await runScript('idor-cross-account', {
      target: `${lab.base}/api/reports/1`,
      roles: JSON.stringify([{ name: 'victim', cookie: COOKIES.alice, authorization: 'Bearer alice' }]),
      params: { path: '/api/reports/', victimId: '1', attackerId: '2' },
    });
    assert('single identity: zero findings', single.findings.length === 0, `${single.findings.length}`);
    assert(
      'single identity: asks for a second account instead of guessing',
      single.logs.some((line) => /needs two identities/.test(line)),
      single.logs.join(' | ').slice(0, 160),
    );

    /* ------------------------------------------------------ identity wire */
    const wire = await runTemplate(WIRE_PROBE, {
      target: `${lab.base}/api/echo`,
      cookie: 'sid=base-COOKIE-SENTINEL-C',
      headers: { Authorization: 'Bearer alice' },
      roles: rolesJson(),
      maxRequests: 6,
    });
    assert('wire probe: run completes', wire.ok, wire.error || 'ok');
    const roleLine = wire.logs.find((line) => line.startsWith('role cookie=')) || '';
    const anonLine = wire.logs.find((line) => line.startsWith('anon cookie=')) || '';
    const baseLine = wire.logs.find((line) => line.startsWith('base cookie=')) || '';
    assert('as:<role> replaces the base cookie', roleLine.includes(COOKIES.bob), roleLine.slice(0, 120));
    assert('as:<role> replaces the base Authorization', roleLine.includes('Bearer bob') && !roleLine.includes('Bearer alice'), roleLine.slice(0, 120));
    assert('as:anon strips both credentials', anonLine.trim() === 'anon cookie= auth=', anonLine.slice(0, 120));
    assert('no as keeps the legacy single identity', baseLine.includes('COOKIE-SENTINEL-C') && baseLine.includes('Bearer alice'), baseLine.slice(0, 120));
  } finally {
    await new Promise((resolve) => lab.server.close(resolve));
  }
  /* ------------------------------------------------------------- summary */
  const passed = results.filter((r) => r === 'PASS').length;
  console.log(`\n  ${passed} passed, ${failures} failed\n`);
  if (failures) {
    console.error(`role test failed: ${failures} assertion(s)`);
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err.stack || err.message);
  process.exitCode = 1;
});