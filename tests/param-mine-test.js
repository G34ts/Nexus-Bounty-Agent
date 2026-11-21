'use strict';

/**
 * Hidden parameter discovery.
 *
 * The assertions that matter are about the difference between "the app echoes
 * my key" and "the app reads my key". A parameter that only appears in the
 * response is a debug echo; promoting every echo to a discovered parameter
 * sends the probe stages at parameters that do nothing, and the resulting
 * findings are noise.
 */

const assert = require('node:assert');
const paramMine = require('../lib/param-mine');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

function fakeHttp(table, fallback) {
  return async (url) => {
    const hit = table[url] || fallback;
    if (!hit) return { ok: false, status: 404, body: '' };
    return { ok: hit.status >= 200 && hit.status < 300, status: hit.status, body: hit.body };
  };
}

(async () => {
  console.log('\ncandidate list');

  const list = paramMine.candidates({ max: 12 });
  check('the cap is honoured', list.length === 12, `${list.length}`);
  check('candidates are unique', new Set(list).size === list.length);
  check('a small pass covers several groups',
    ['url', 'id', 'q', 'file'].filter((n) => list.includes(n)).length >= 3, list.join(','));
  check('redirect names are present in a larger pass',
    paramMine.candidates({ max: 40 }).includes('redirect_uri'));
  check('a group filter narrows the list',
    paramMine.candidates({ max: 50, groups: ['id'] }).every((n) => paramMine.PARAM_GROUPS.id.includes(n)));
  check('an unknown group filter falls back to all',
    paramMine.candidates({ max: 5, groups: ['nope'] }).length === 5);
  check('a zero cap still yields something', paramMine.candidates({ max: 0 }).length >= 1);

  console.log('\ncanary');

  check('canaries differ per name', paramMine.canary('q') !== paramMine.canary('s'));
  check('a canary is lowercase and short', /^nx[a-z0-9]+$/.test(paramMine.canary('redirect_uri')),
    paramMine.canary('redirect_uri'));
  check('a hostile name is sanitised', /^nx[a-z0-9]*$/.test(paramMine.canary('a"b<c>')));

  console.log('\nurl building');

  check('a parameter is appended',
    paramMine.withParam('https://a.example/x', 'q', 'v') === 'https://a.example/x?q=v');
  check('an existing parameter is preserved',
    paramMine.withParam('https://a.example/x?a=1', 'q', 'v').includes('a=1'));
  check('a bad URL yields null', paramMine.withParam('not a url', 'q', 'v') === null);

  console.log('\nclassification - the important part');

  const base = { status: 200, body: '<html><body>hello world, a normal page</body></html>' };

  check('an identical response is ignored',
    paramMine.classify(base, { status: 200, body: base.body }, 'nxc').kind === 'ignored');

  const noise = { status: 200, body: base.body.replace('normal', 'normal ') };
  check('a 1-byte difference is noise, not processing',
    paramMine.classify(base, noise, 'nxc').kind === 'ignored');

  const echo = { status: 200, body: base.body + '<div>nxc</div>' };
  const echoVerdict = paramMine.classify(base, echo, 'nxc');
  check('a reflected canary is reflected, not processed', echoVerdict.kind === 'reflected', echoVerdict.kind);
  check('the reflection flag is set', echoVerdict.reflected === true);

  const grew = { status: 200, body: base.body + 'x'.repeat(200) };
  check('a substantial body change is processed',
    paramMine.classify(base, grew, 'nxc').kind === 'processed');

  const statusChange = { status: 500, body: base.body };
  check('a status change is processed',
    paramMine.classify(base, statusChange, 'nxc').kind === 'processed');

  check('an error response is classified as an error',
    paramMine.classify(base, { error: 'ECONNRESET' }, 'nxc').kind === 'error');
  check('a missing baseline is unknown, not ignored',
    paramMine.classify(null, echo, 'nxc').kind === 'unknown');

  /* A reflected canary that ALSO changes the body substantially is processing,
     not an echo - the flag stays set so the caller can still see it. */
  const reflectedAndGrew = { status: 200, body: base.body + 'nxc' + 'y'.repeat(300) };
  const both = paramMine.classify(base, reflectedAndGrew, 'nxc');
  check('a reflected canary inside a real change is processed', both.kind === 'processed');
  check('and the reflection is still reported', both.reflected === true);

  console.log('\ndiscovery over a fixture');

  const url = 'https://app.example/api/items';
  const baseUrl = url;
  const table = {
    [baseUrl]: base,
    /* `redirect_uri` genuinely changes the app */
    [`${baseUrl}?redirect_uri=nxredirect`]: { status: 302, body: '' },
    /* `page` is echoed by a debug panel - a lead, not processing */
    [`${baseUrl}?page=${paramMine.canary('page')}`]: { status: 200, body: base.body + paramMine.canary('page') },
    /* `order_id` is silently ignored */
    [`${baseUrl}?order_id=${paramMine.canary('order_id')}`]: base,
  };
  const discoveries = await paramMine.discover({
    url,
    max: 40,
    http: fakeHttp(table, base),   // everything else looks identical to baseline
    log: () => {},
  });

  const names = discoveries.found.map((f) => f.name);
  check('a parameter that changed the response is found', names.includes('redirect_uri'), names.join(','));
  check('the found parameter is marked processed',
    discoveries.found.find((f) => f.name === 'redirect_uri')?.kind === 'processed');
  check('a reflected-only parameter is found but marked', 
    discoveries.found.find((f) => f.name === 'page')?.kind === 'reflected');
  check('an ignored parameter is not reported', !names.includes('order_id'), names.join(','));
  check('the baseline is recorded', discoveries.baseline && discoveries.baseline.status === 200);
  check('the test count is reported', discoveries.tested > 0, `${discoveries.tested}`);

  const probeList = paramMine.probeable(discoveries);
  check('probeable puts processed names first', probeList[0] === 'redirect_uri', probeList.join(','));
  check('probeable includes the reflected lead', probeList.includes('page'));

  console.log('\ndiscovery guards');

  const noBaseline = await paramMine.discover({
    url,
    max: 5,
    http: async () => ({ error: 'ECONNREFUSED', status: 0, body: '' }),
    log: () => {},
  });
  check('no baseline means nothing discovered', noBaseline.found.length === 0);
  check('and zero tests spent', noBaseline.tested === 0);

  const alreadyHas = await paramMine.discover({
    url: `${baseUrl}?q=existing`,
    max: 20,
    http: fakeHttp({}, { status: 200, body: 'same' }),
    log: () => {},
  });
  check('a parameter already on the URL is not re-probed for that name',
    !alreadyHas.found.some((f) => f.name === 'q'), alreadyHas.found.map((f) => f.name).join(','));

  console.log('\nheader-based signals (redirect params answer 302 with an empty body)');

  const redirBase = { status: 302, location: '/', body: '' };
  const redirMoved = { status: 302, location: 'nxnext', body: '' };
  const redirVerdict = paramMine.classify(redirBase, redirMoved, 'nxnext');
  /* Measured on the lab: /redirect?next=X returns 302 with a zero-byte body
     whether or not X is sent, so status+body alone cannot see it. */
  check('a moved Location with the same status is processed',
    redirVerdict.kind === 'processed', `${redirVerdict.kind}: ${redirVerdict.why}`);
  check('and the canary in Location marks it reflected', redirVerdict.reflected === true);

  const sameLocation = paramMine.classify(redirBase, { status: 302, location: '/', body: '' }, 'nxnext');
  check('an unchanged Location is still ignored', sameLocation.kind === 'ignored', sameLocation.kind);

  const noHeaders = paramMine.classify({ status: 200, body: base.body }, { status: 200, body: base.body }, 'nxc');
  check('a response with no Location behaves exactly as before',
    noHeaders.kind === 'ignored', noHeaders.kind);

  console.log('\nsurface - one pass over a ranked list');

  const ranked = ['https://app.example/api/items', 'https://app.example/api/orders'];
  const surfaceFound = await paramMine.surface({
    urls: ranked,
    max: 40,
    targets: 2,
    http: fakeHttp({
      [ranked[0]]: base,
      [`${ranked[0]}?redirect_uri=nxredirect`]: { status: 302, body: '' },
      [`${ranked[0]}?page=${paramMine.canary('page')}`]: { status: 200, body: base.body + paramMine.canary('page') },
      [ranked[1]]: base,
      [`${ranked[1]}?q=nxq`]: { status: 500, body: 'boom' },
    }, base),
    log: () => {},
  });
  check('surface reports the endpoint it mined', surfaceFound.found.length === 2, `${surfaceFound.found.length}`);
  check('the processed name is listed per endpoint',
    surfaceFound.found[0].names.includes('redirect_uri'), surfaceFound.found[0].names.join(','));
  /* The bug this pins: only the FIRST discovered name used to be fed back, so a
     redirect-shaped name hid the id-shaped surface behind it. */
  check('every discovered name becomes a URL, not just the first',
    surfaceFound.additive.some((u) => u.includes('redirect_uri=')) && surfaceFound.additive.some((u) => u.includes('page=')),
    surfaceFound.additive.join(' '));
  check('the second endpoint is mined too, not only the first',
    surfaceFound.found.some((r) => r.endpoint === ranked[1] && r.names.includes('q')),
    JSON.stringify(surfaceFound.found.map((r) => r.names)));
  check('additive URLs carry a probeable value',
    surfaceFound.additive.every((u) => /=[^&]+/.test(u)), surfaceFound.additive.join(' '));
  check('the target cap is honoured', await (async () => {
    const one = await paramMine.surface({ urls: ranked, max: 5, targets: 1, http: fakeHttp({}, base), log: () => {} });
    return one.found.length <= 1;
  })());

  const noHttp = await paramMine.surface({ urls: ranked, http: undefined, log: () => {} });
  check('a missing http client spends nothing', noHttp.found.length === 0 && noHttp.additive.length === 0);

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exit(1);
})();