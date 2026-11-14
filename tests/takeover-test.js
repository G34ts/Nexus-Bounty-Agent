'use strict';

/**
 * Subdomain takeover detector.
 *
 * The failure mode that matters is a detector that calls every 404 a takeover.
 * A wrong Critical costs the operator a triager's trust and an hour of writing,
 * so most of these assertions are about *not* firing:
 *
 *   CNAME at a known provider + that provider's unclaimed page  -> finding
 *   no CNAME                                                     -> nothing
 *   CNAME at an unknown provider                                 -> nothing
 *   a plain 404 from the host itself                             -> nothing
 *   a live app that happens to mention the provider              -> nothing
 */

const assert = require('node:assert');
const takeover = require('../lib/takeover');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

console.log('\nprovider matching');

check('S3 is recognised', takeover.providerFor('bucket.s3.amazonaws.com')?.id === 's3');
check('GitHub Pages is recognised', takeover.providerFor('user.github.io')?.id === 'github-pages');
check('Heroku is recognised', takeover.providerFor('app.herokuapp.com')?.id === 'heroku');
check('Azure is recognised', takeover.providerFor('site.azurewebsites.net')?.id === 'azure');
check('trailing dot is tolerated', takeover.providerFor('bucket.s3.amazonaws.com.')?.id === 's3');
check('case is folded', takeover.providerFor('BUCKET.S3.AMAZONAWS.COM')?.id === 's3');
check('an unknown target is not recognised', takeover.providerFor('some.random.example.net') === null);
check('an empty target is not recognised', takeover.providerFor('') === null);
check('isKnownProvider agrees', takeover.isKnownProvider('x.netlify.app') === true);

console.log('\nCNAME extraction from dnsx');

const rec = { host: 'shop.example.com', cname: ['unclaimed.myshopify.com'], a: ['1.2.3.4'] };
check('array cname is read', takeover.cnamesFromDnsx(rec)[0] === 'unclaimed.myshopify.com');
check('string cname is split', takeover.cnamesFromDnsx({ cname: 'a.s3.amazonaws.com, b.github.io' }).length === 2);
check('trailing dot is stripped', takeover.cnamesFromDnsx({ cname: ['x.herokuapp.com.'] })[0] === 'x.herokuapp.com');
check('a record with no cname yields none', takeover.cnamesFromDnsx({ host: 'a', a: ['1.1.1.1'] }).length === 0);
check('null is tolerated', takeover.cnamesFromDnsx(null).length === 0);
check('duplicates collapse', takeover.cnamesFromDnsx({ cname: ['x.s3.amazonaws.com', 'x.s3.amazonaws.com'] }).length === 1);

console.log('\ndetection - must fire');

const s3 = takeover.detect({
  host: 'cdn.example.com',
  cname: 'gone.s3.amazonaws.com',
  response: { status: 404, body: '<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>' },
});
check('S3 NoSuchBucket is a takeover', Boolean(s3), s3 ? s3.provider : 'null');
check('it is High severity', s3?.severity === 'High');
check('it carries the CNAME as evidence', s3?.evidence.cnameChain === 'gone.s3.amazonaws.com');
check('it explains the claim in words', /whoever registers it controls/i.test(s3?.evidence.claim || ''));

const gh = takeover.detect({
  host: 'docs.example.com',
  cname: 'someone.github.io',
  response: { status: 404, body: "<h1>There isn't a GitHub Pages site here.</h1>" },
});
check('GitHub Pages unclaimed is a takeover', Boolean(gh), gh ? gh.provider : 'null');

const heroku = takeover.detect({
  host: 'app.example.com',
  cname: 'legacy.herokuapp.com',
  response: { status: 404, body: 'No such app<br>There is no app configured at that hostname.' },
});
check('Heroku no-such-app is a takeover', Boolean(heroku));

console.log('\ndetection - must NOT fire');

check('no CNAME means no claim',
  takeover.detect({ host: 'a.example.com', cname: '', response: { status: 404, body: 'NoSuchBucket' } }) === null);

check('an unknown provider with a 404 is not a takeover',
  takeover.detect({ host: 'a.example.com', cname: 'thing.unknown-host.example', response: { status: 404, body: 'NoSuchBucket' } }) === null);

check('a plain 404 from the host is not a takeover',
  takeover.detect({ host: 'a.example.com', cname: 'thing.s3.amazonaws.com', response: { status: 404, body: 'Not Found' } }) === null);

check('a 200 page that merely mentions the provider is not a takeover',
  takeover.detect({
    host: 'a.example.com',
    cname: 'thing.s3.amazonaws.com',
    response: { status: 200, body: 'x'.repeat(9000) + ' our docs mention NoSuchBucket ' },
  }) === null);

check('a live provider app with no error string is not a takeover',
  takeover.detect({ host: 'a.example.com', cname: 'live.herokuapp.com', response: { status: 200, body: '<html>Welcome to our app</html>' } }) === null);

check('an empty response is not a takeover',
  takeover.detect({ host: 'a.example.com', cname: 'thing.s3.amazonaws.com', response: { status: 0, body: '' } }) === null);

check('a 503 with no provider string is not a takeover',
  takeover.detect({ host: 'a.example.com', cname: 'x.netlify.app', response: { status: 503, body: 'Service Unavailable' } }) === null);

console.log('\nprovider table');

check('every provider has an id, a name and a cname suffix',
  takeover.PROVIDERS.every((p) => p.id && p.name && Array.isArray(p.cname) && p.cname.length));
check('every provider has at least one unclaimed pattern',
  takeover.PROVIDERS.every((p) => Array.isArray(p.unclaimed) && p.unclaimed.length > 0));
check('provider ids are unique',
  new Set(takeover.PROVIDERS.map((p) => p.id)).size === takeover.PROVIDERS.length);
check('every unclaimed pattern is a RegExp',
  takeover.PROVIDERS.every((p) => p.unclaimed.every((re) => re instanceof RegExp)));
check('the table is big enough to be useful', takeover.PROVIDERS.length >= 15, `${takeover.PROVIDERS.length} providers`);

console.log(`\n  ${passed} passed, ${failures.length} failed`);
if (failures.length) process.exit(1);