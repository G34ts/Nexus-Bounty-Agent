'use strict';

/**
 * Role-set validation.
 *
 * The bug this module exists to prevent: two role files that hold cookies for
 * the SAME account. Every cross-account template then reports "the attacker
 * read the victim's data" - and it is fiction, because there is no attacker and
 * no victim, just one account compared with itself. That failure is invisible
 * in the finding and costs the operator a triager's trust.
 *
 * So the assertions are mostly about what must NOT pass as proof.
 */

const assert = require('node:assert');
const roleCheck = require('../lib/role-check');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

/** http() stand-in: a map of role -> url -> response. */
function fakeHttp(table) {
  return async (url, { as } = {}) => {
    const byRole = table[as || 'default'] || {};
    const hit = byRole[url];
    if (!hit) return { ok: false, status: 404, body: '', error: 'no fixture' };
    return { ok: hit.status >= 200 && hit.status < 300, status: hit.status, body: hit.body };
  };
}

(async () => {
  console.log('\nidentity extraction');

  const ids = roleCheck.identityValues(JSON.stringify({ id: 42, email: 'a@example.com', name: 'Alice' }));
  check('a top-level id is read', ids.includes('id=42'), ids.join(','));
  check('an email is read', ids.includes('email=a@example.com'));
  check('a non-identifier field is not read', !ids.some((v) => v.startsWith('name=')));

  const nested = roleCheck.identityValues(JSON.stringify({ data: { user: { user_id: 'u-9', handle: 'bob' } } }));
  check('a nested identity is read', nested.includes('user_id=u-9'), nested.join(','));
  check('a nested handle is read', nested.includes('handle=bob'));

  check('an HTML body with an email still yields an identifier',
    roleCheck.identityValues('<p>Signed in as carol@example.org</p>').some((v) => v.includes('carol@example.org')));
  check('a uuid is recognised',
    roleCheck.identityValues('{"x":"550e8400-e29b-41d4-a716-446655440000"}').some((v) => v.startsWith('uuid=')));
  check('a body with no identity yields nothing', roleCheck.identityValues('<html>welcome</html>').length === 0);
  check('an empty body yields nothing', roleCheck.identityValues('').length === 0);
  check('malformed JSON does not throw', Array.isArray(roleCheck.identityValues('{oops')));

  console.log('\ndistinct accounts');

  const base = 'https://app.example/';
  const distinct = await roleCheck.validate({
    baseUrl: base,
    roleNames: ['alice', 'bob'],
    http: fakeHttp({
      alice: { [`${base}api/me`]: { status: 200, body: '{"id":1,"email":"alice@example.com"}' } },
      bob: { [`${base}api/me`]: { status: 200, body: '{"id":2,"email":"bob@example.com"}' } },
    }),
  });
  check('different identifiers means distinct', distinct.verdict === 'distinct', distinct.verdict);
  check('the probe path is reported', distinct.path === '/api/me');
  check('per-role evidence is kept', Object.keys(distinct.perRole).length === 2);
  check('distinct is allowed and not downgraded',
    roleCheck.gate(distinct.verdict).allow === true && roleCheck.gate(distinct.verdict).downgrade === false);

  console.log('\nthe same account twice - must NOT pass');

  const identical = await roleCheck.validate({
    baseUrl: base,
    roleNames: ['alice', 'alice2'],
    http: fakeHttp({
      alice: { [`${base}api/me`]: { status: 200, body: '{"id":1,"email":"alice@example.com"}' } },
      alice2: { [`${base}api/me`]: { status: 200, body: '{"id":1,"email":"alice@example.com"}' } },
    }),
  });
  check('the same identifiers means identical', identical.verdict === 'identical', identical.verdict);
  check('the overlap is reported', identical.overlap.length > 0, (identical.overlap || []).join(','));
  check('identical is refused', roleCheck.gate(identical.verdict).allow === false);
  check('identical is downgraded', roleCheck.gate(identical.verdict).downgrade === true);

  /* The hard case: two different accounts whose profile pages share a layout.
     A token diff would call them identical if it looked at the whole page; the
     identity-field check is what distinguishes them. */
  const sameLayout = await roleCheck.validate({
    baseUrl: base,
    roleNames: ['alice', 'bob'],
    http: fakeHttp({
      alice: { [`${base}api/me`]: { status: 200, body: '<html><body><header>ACME Portal</header><div>Alice — alice@example.com</div><footer>ACME Portal</footer></body></html>' } },
      bob: { [`${base}api/me`]: { status: 200, body: '<html><body><header>ACME Portal</header><div>Bob — bob@example.com</div><footer>ACME Portal</footer></body></html>' } },
    }),
  });
  check('different accounts behind a shared layout are distinct', sameLayout.verdict === 'distinct' || sameLayout.verdict === 'probable',
    sameLayout.verdict);

  console.log('\nnothing to compare with');

  const noEndpoint = await roleCheck.validate({
    baseUrl: base,
    roleNames: ['a', 'b'],
    http: fakeHttp({}),  // every probe path 404s
  });
  check('no endpoint means unknown, not a failure', noEndpoint.verdict === 'unknown', noEndpoint.verdict);
  check('unknown is allowed with a caveat',
    roleCheck.gate(noEndpoint.verdict).allow === true && roleCheck.gate(noEndpoint.verdict).downgrade === true);

  const oneRole = await roleCheck.validate({
    baseUrl: base, roleNames: ['solo'], http: fakeHttp({}),
  });
  check('fewer than two roles is unknown', oneRole.verdict === 'unknown');

  const anonOnly = await roleCheck.validate({
    baseUrl: base, roleNames: ['anon', 'default'], http: fakeHttp({}),
  });
  check('anonymous identities do not count as roles', anonOnly.verdict === 'unknown');

  console.log('\ngate contract');

  check('distinct gate has no reason', roleCheck.gate('distinct').reason === '');
  check('identical gate explains why', /same account/i.test(roleCheck.gate('identical').reason));
  check('unknown gate calls the result a lead', /lead/i.test(roleCheck.gate('unknown').reason));
  check('probable is not treated as proof', roleCheck.gate('probable').downgrade === true);

  console.log('\nprobe path sanity');

  check('there is more than one probe path', roleCheck.PROBE_PATHS.length > 5, `${roleCheck.PROBE_PATHS.length}`);
  check('probe paths start with a slash', roleCheck.PROBE_PATHS.every((p) => p.startsWith('/')));
  check('identity fields include the common spellings',
    ['id', 'email', 'userId', 'user_id'].every((f) => roleCheck.ID_FIELDS.includes(f)));

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exit(1);
})();