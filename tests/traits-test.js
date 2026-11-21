'use strict';

/**
 * NEXUS-BOUNTY :: target traits — write path, read path, and the rules between
 * ---------------------------------------------------------------------------
 * `target_traits` and store.addTrait()/traitsFor() landed with the scaffolding
 * commit and had NO callers: nothing wrote an observation and no scan read one
 * back. This pins the behaviour that makes the store worth having, and the four
 * rules the plan states, each of which is a way the memory could go wrong:
 *
 *   - an expired trait is ignored and visible as expired, never silently reused;
 *   - a trait is an observation, not a finding (nothing here writes one);
 *   - a proxy observation cannot silently become a direct-context trait;
 *   - a trait never changes whether the scope guard allows a request. apply()
 *     has no allow/deny output, and that is asserted structurally.
 *
 * Run: node tests/traits-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-traitsflow-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'traitsflow.db');

const store = require('../database/db');
const traits = require('../lib/traits');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

const target = store.createTarget({ apexDomain: 'flow.test', wildcardScope: false, blacklistCidrs: [] });
store.createScan('scan_a', target.id, {});

console.log('\nextraction');

const rows = traits.extract({
  scan: { id: 'scan_a' },
  host: 'WWW.Flow.Test',
  challenge: { total: 9, blocked: 3, vendors: ['cloudflare'] },
  paramDiscovery: { found: [{ endpoint: 'https://www.flow.test/api/items', names: ['redirect_uri', 'page'] }] },
  surface: { counts: { points: 12, query: 3, bodyJson: 6, bodyForm: 1, graphql: 2, pathIds: 2 } },
  experiments: [
    { response_class: 'auth-required', outcome: 'no-signal' },
    { response_class: 'auth-required', outcome: 'no-signal' },
  ],
  egress: 'direct',
});

check('a challenge vendor is recorded', rows.some((r) => r.trait === traits.TRAITS.WAF_VENDOR && r.value === 'cloudflare'));
check('the host is normalised to lowercase', rows.every((r) => r.host === 'www.flow.test'), rows[0]?.host);
check('every trait names the scan that produced it', rows.every((r) => r.scanId === 'scan_a'));
check('a discovered parameter name is recorded',
  rows.some((r) => r.trait === traits.TRAITS.PARAM_KEYED && r.value.includes('redirect_uri')), JSON.stringify(rows.map((r) => [r.trait, r.value])));
check('the mined surface shape is recorded as structured data',
  rows.some((r) => r.trait === traits.TRAITS.SURFACE_PARAMS && /bodyJson/.test(r.value)));
check('the auth shape is recorded', rows.some((r) => r.trait === traits.TRAITS.AUTH_SHAPE));
check('the egress context is part of the trait NAME', rows.some((r) => r.trait === 'egress.context:direct'),
  rows.map((r) => r.trait).join(','));
check('a WAF trait expires faster than a parameter trait', (() => {
  const waf = rows.find((r) => r.trait === traits.TRAITS.WAF_VENDOR);
  const param = rows.find((r) => r.trait === traits.TRAITS.PARAM_KEYED);
  return waf.ttlDays < param.ttlDays;
})());
check('an observation about nothing is not written', (() => {
  const empty = traits.extract({ scan: { id: 's' }, host: 'x.test' });
  return !empty.some((r) => r.trait === traits.TRAITS.WAF_VENDOR);
})());

console.log('\npersistence round trip');

const written = traits.persist(store, rows, { targetId: target.id });
check('every extracted trait is stored', written.written === rows.length, `${written.written} of ${rows.length}`);
check('no write error', written.errors.length === 0, written.errors.join(' | '));

const readBack = store.traitsFor('www.flow.test');
check('the host reads its traits back', readBack.length === rows.length, `${readBack.length} rows`);
check('the WAF vendor survived the round trip',
  readBack.some((r) => r.trait === traits.TRAITS.WAF_VENDOR && r.value === 'cloudflare'));
check('the provenance scan survived', readBack.every((r) => r.source_scan_id === 'scan_a'));
check('a different host reads nothing', store.traitsFor('other.test').length === 0);

console.log('\nthe read path: hints, and what they may not do');

const applied = traits.apply(readBack);
check('a WAF trait produces ordering hints', applied.hints.some((h) => h.kind === 'order'));
check('a parameter trait produces a seed hint',
  applied.hints.some((h) => h.kind === 'seed' && h.names.includes('redirect_uri')));
check('a rate-limit trait would produce a pacing hint', (() => {
  const any = traits.apply([{ trait: traits.TRAITS.RATE_LIMIT, value: 'Retry-After: 30', expires_at: null }]);
  return any.hints.some((h) => h.kind === 'pace');
})());

/* The rule that matters most: a trait is not an authorisation. */
check('apply() returns no allow/deny field at all', (() => {
  const keys = new Set(applied.hints.flatMap((h) => Object.keys(h)));
  return !['allow', 'deny', 'allowed', 'denied', 'permitted', 'blocked'].some((k) => keys.has(k));
})(), [...new Set(applied.hints.flatMap((h) => Object.keys(h)))].join(','));
check('the notes state that traits cannot authorise a request',
  applied.notes.some((n) => /cannot allow or deny/.test(n)), applied.notes.join(' | '));
check('a WAF hint never carries an exclusion list', (() => {
  const wafHints = applied.hints.filter((h) => /challenge was observed|quiet checks/.test(h.because));
  return wafHints.every((h) => !h.exclude && !h.skip);
})());

console.log('\nexpiry');

/* A two-year-old WAF observation silently ordering a probe is how a scanner
   develops blind spots, so the store withholds it and the read path counts it. */
store.addTrait({ host: 'www.flow.test', trait: 'waf.vendor', value: 'stale-vendor', targetId: target.id, scanId: 'scan_a', ttlDays: -1 });
const live = store.traitsFor('www.flow.test');
check('an expired trait is withheld from the live set', !live.some((r) => r.value === 'stale-vendor'),
  live.map((r) => r.value).join(','));
check('but it stays visible for the audit trail',
  store.traitsFor('www.flow.test', { includeExpired: true }).some((r) => r.value === 'stale-vendor'));
const appliedWithExpired = traits.apply(store.traitsFor('www.flow.test', { includeExpired: true }));
check('the read path counts the withheld row', appliedWithExpired.expiredSeen >= 1, String(appliedWithExpired.expiredSeen));
check('and says so in its notes', appliedWithExpired.notes.some((n) => /expired trait/.test(n)), appliedWithExpired.notes.join(' | '));
check('an expired trait produces no hint', (() => {
  const only = traits.apply([{ trait: traits.TRAITS.WAF_VENDOR, value: 'stale', expires_at: '2020-01-01T00:00:00.000Z' }]);
  return only.hints.length === 0 && only.expiredSeen === 1;
})());

console.log('\ncontext separation');

/* A proxy observation must not become a direct-context trait. They are separate
   trait names, so they are separate rows and neither inherits the other. */
const proxyRows = traits.extract({ scan: { id: 'scan_b' }, host: 'www.flow.test', egress: 'proxy' });
traits.persist(store, proxyRows, { targetId: target.id });
const all = store.traitsFor('www.flow.test');
check('a proxy run writes a distinct trait name', all.some((r) => r.trait === 'egress.context:proxy'));
check('a direct run writes a distinct trait name', all.some((r) => r.trait === 'egress.context:direct'));
check('the two contexts do not collide', (() => {
  const names = all.filter((r) => r.trait.startsWith('egress.context')).map((r) => r.trait);
  return new Set(names).size === names.length;
})(), all.filter((r) => r.trait.startsWith('egress.context')).map((r) => r.trait).join(','));

console.log('\npruning is a scan-path action, not a read');

const pruned = store.pruneTraits();
check('pruneTraits removes the expired row', pruned.removed >= 1, String(pruned.removed));
check('the expired value is gone from the table entirely',
  !store.traitsFor('www.flow.test', { includeExpired: true }).some((r) => r.value === 'stale-vendor'));
check('the live traits survived the prune', store.traitsFor('www.flow.test').length >= 1);

console.log('\ntraits are not findings');

const findingCount = store.raw.prepare('SELECT COUNT(*) AS n FROM findings WHERE target_id = ?').get(target.id);
check('nothing in the trait path wrote a finding', Number(findingCount.n) === 0, String(findingCount.n));

console.log('\nthe log line an operator reads');

check('an empty host says the neutral order stands',
  /neutral order/.test(traits.describe([], { hints: [] })), traits.describe([], { hints: [] }));
check('a live set names the traits it reused',
  (() => {
    const line = traits.describe(store.traitsFor('www.flow.test'), { hints: [{ kind: 'order' }] });
    return /live/.test(line) && /hint/.test(line);
  })());

try { store.raw.close(); } catch (_) { /* ignore */ }
fs.rmSync(TMP, { recursive: true, force: true });
console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
