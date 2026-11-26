'use strict';
/**
 * Regression tests for endpoint selection and nuclei progress parsing.
 *
 * The bug this locks down: the endpoint file was built as
 * [...liveRoots, ...crawledPaths].slice(0, maxEndpoints). A target with 30 live
 * hosts and maxEndpoints=40 therefore sent 35 homepages and 5 crawled paths to
 * nuclei — on a real scan katana had found 691 URLs with real paths.
 *
 * The second half covers nuclei -stats-json, the only liveness signal a
 * -silent scan emits.
 */

const fs = require('node:fs');
const path = require('node:path');

const SRC = fs.readFileSync(path.join(__dirname, '..', 'lib', 'endpoint-funnel.js'), 'utf8')
  + '\n'
  + fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');

function grab(name) {
  const start = SRC.indexOf(`function ${name}(`);
  if (start < 0) throw new Error(`server.js: function ${name} not found`);
  const end = SRC.indexOf('\n}', start);
  if (end < 0) throw new Error(`server.js: could not find end of ${name}`);
  return SRC.slice(start, end + 2);
}

/* eslint-disable no-new-func */
const consts = SRC.slice(
  SRC.indexOf('const STAGE_TIME_SHARE'),
  SRC.indexOf('\n', SRC.indexOf('const STAGE_MIN_MS'))
);
const { rankNucleiEndpoints, parseNucleiStats, fitEndpointsToBudget, endpointScore, endpointSelectionStats, planStageTimeout, stageTimeInfo, diagnoseStage, humanDuration } = new Function(
  `${consts}\n${grab('stripAnsi')}\n${grab('parseNucleiStats')}\n${grab('endpointScore')}\n${grab('normaliseEndpoint')}\n${grab('endpointTemplate')}\n${grab('rankNucleiEndpoints')}\n${grab('endpointSelectionStats')}\n${grab('fitEndpointsToBudget')}\n${grab('planStageTimeout')}\n${grab('humanDuration')}\n${grab('stageTimeInfo')}\n${grab('diagnoseStage')}\nconst clean = (s) => String(s == null ? '' : s).replace(/\\u001b\\[[0-9;]*m/g, '').trim();\nreturn { rankNucleiEndpoints, parseNucleiStats, fitEndpointsToBudget, endpointScore, endpointSelectionStats, planStageTimeout, stageTimeInfo, diagnoseStage, humanDuration };`
)();

const cases = [];
const test = (name, fn) => cases.push({ name, fn });

const hostOf = (url) => new URL(url).hostname;
const pathsIn = (urls) => urls.filter((u) => new URL(u).pathname !== '/');

test('real-world shape: 30 hosts + 300 paths keeps most paths', () => {
  const live = Array.from({ length: 30 }, (_, i) => `https://h${i}.target.invalid`);
  const crawled = live.flatMap((base) => Array.from({ length: 10 }, (_, j) => `${base}/p${j}`));
  const picked = rankNucleiEndpoints(live, crawled, 40);
  const roots = picked.filter((u) => new URL(u).pathname === '/').length;
  return [
    [picked.length === 40, `length=${picked.length}`],
    [pathsIn(picked).length >= 24, `paths=${pathsIn(picked).length}, roots=${roots}`],
    [new Set(picked).size === picked.length, 'deduplicated'],
  ];
});

test('WAF challenge noise never reaches nuclei', () => {
  const picked = rankNucleiEndpoints(
    ['https://a.target.invalid'],
    [
      'https://a.target.invalid/_Incapsula_Resource?SWJIYLWA=719d',
      'https://a.target.invalid/cdn-cgi/challenge-platform/scripts/jsd/main.js',
      'https://a.target.invalid/__cf_chl_rt_tk=abc',
      'https://a.target.invalid/real/path',
    ],
    10
  );
  return [
    [!picked.some((u) => /Incapsula|cdn-cgi|__cf_chl_/.test(u)), picked.join(' ')],
    [picked.includes('https://a.target.invalid/real/path'), 'kept the real path'],
  ];
});

test('one noisy host cannot monopolise the budget', () => {
  const live = ['https://a.target.invalid', 'https://b.target.invalid', 'https://c.target.invalid', 'https://d.target.invalid'];
  const crawled = [
    ...Array.from({ length: 50 }, (_, i) => `https://a.target.invalid/deep/${i}`),
    ...Array.from({ length: 3 }, (_, i) => `https://b.target.invalid/b${i}`),
    ...Array.from({ length: 3 }, (_, i) => `https://c.target.invalid/c${i}`),
    ...Array.from({ length: 3 }, (_, i) => `https://d.target.invalid/d${i}`),
  ];
  const picked = rankNucleiEndpoints(live, crawled, 12);
  const hosts = new Set(picked.map(hostOf));
  const noisy = picked.filter((u) => hostOf(u) === 'a.target.invalid').length;
  return [
    [hosts.size === 4, `hosts=${[...hosts].join(',')}`],
    [noisy <= 6, `noisy host took ${noisy}/12`],
    [picked.length === 12, `length=${picked.length}`],
  ];
});

test('trailing slash duplicates collapse', () => {
  const picked = rankNucleiEndpoints(['https://a.target.invalid/'], ['https://a.target.invalid'], 5);
  return [[picked.length === 1, picked.join(' ')]];
});

test('cap zero and empty input are safe', () => {
  return [
    [rankNucleiEndpoints(['https://a.target.invalid'], ['https://a.target.invalid/x'], 0).length === 0, 'cap 0'],
    [rankNucleiEndpoints([], [], 10).length === 0, 'empty'],
  ];
});

test('crawled hosts without a live root still appear', () => {
  const picked = rankNucleiEndpoints([], ['https://only.target.invalid/api/v1/users?id=1'], 5);
  return [[picked.length === 1 && picked[0].includes('/api/v1/users'), picked.join(' ')]]; 
});

/* The bug this locks down, reproduced from a real scan: 352 live hosts, of
   which 347 had no crawled paths at all. Hosts were walked in discovery order
   and every root was pushed unconditionally, so the 40-slot budget filled with
   the first 40 homepages and the 2,733 real paths on the one crawlable host
   were never reached. nuclei then tested 40 homepages and reported "clean". */
test('a wide host set does not bury the one host with paths', () => {
  const hostCount = 352;
  const live = Array.from({ length: hostCount }, (_, i) => `https://h${String(i).padStart(3, '0')}.target.invalid`);
  const crawled = [
    ...Array.from({ length: 40 }, (_, i) => `https://h000.target.invalid/api/item?id=${i}`),
    ...Array.from({ length: 40 }, (_, i) => `https://h000.target.invalid/admin/panel${i}`),
    ...Array.from({ length: 30 }, (_, i) => `https://h000.target.invalid/docs/page${i}.html`),
  ];
  const picked = rankNucleiEndpoints(live, crawled, 40);
  const paths = picked.filter((u) => new URL(u).pathname !== '/');
  const withQuery = picked.filter((u) => u.includes('?'));
  return [
    [picked.length === 40, `length=${picked.length}`],
    [paths.length >= 20, `paths=${paths.length} (was 0)`],
    [withQuery.length >= 1, `query=${withQuery.length} (40 numeric ids collapse to one template)`],
    [picked.some((u) => u.includes('h000.target.invalid/api')), 'best host represented'],
    [new Set(picked).size === picked.length, 'deduplicated'],
  ];
});

test('different parameter names stay separate injection points', () => {
  const picked = rankNucleiEndpoints(
    ['https://a.target.invalid'],
    [
      'https://a.target.invalid/api/item?id=1',
      'https://a.target.invalid/api/item?name=x',
      'https://a.target.invalid/api/item?q=x',
      'https://a.target.invalid/search?query=x',
      'https://a.target.invalid/user?uid=1',
    ],
    5
  );
  const withQuery = picked.filter((u) => u.includes('?'));
  return [
    [withQuery.length === 5, `query=${withQuery.length} (${picked.join(' ')})`],
    [new Set(picked).size === picked.length, 'deduplicated'],
  ];
});

test('static assets never outrank a parameterised endpoint', () => {
  const picked = rankNucleiEndpoints(
    ['https://a.target.invalid'],
    [
      'https://a.target.invalid/shared/css/nst.css?v=2',
      'https://a.target.invalid/shared/js/nst.js?v=2',
      'https://a.target.invalid/nmap/nselib/proxy.lua',
      'https://a.target.invalid/opensshlib/auth.h',
      'https://a.target.invalid/search.html?q=admin',
    ],
    2
  );
  return [
    [picked[0] === 'https://a.target.invalid/search.html?q=admin', picked.join(' ')],
    [picked.length === 2, `length=${picked.length}`],
  ];
});

test('a cache-buster alone is not a meaningful parameter', () => {
  const withBuster = endpointScore('https://a.target.invalid/site.css?v=2');
  const withReal = endpointScore('https://a.target.invalid/item.php?id=2');
  return [
    [withReal > withBuster, `real=${withReal} buster=${withBuster}`],
    [withBuster < 0, `asset must stay negative, got ${withBuster}`],
  ];
});

test('nuclei stats line is decoded', () => {
  const stats = parseNucleiStats(
    '{"duration":"0:00:04","errors":"2","hosts":"1","matched":"3","percent":"61","requests":"676","rps":"158","startedAt":"2026-11-04T08:20:07.19+07:00","templates":"1211","total":"1108"}'
  );
  return [
    [Boolean(stats), 'parsed'],
    [stats && stats.percent === 61, `percent=${stats && stats.percent}`],
    [stats && stats.rps === 158 && stats.requests === 676, 'rps/requests'],
    [stats && stats.matched === 3 && stats.errors === 2, 'matched/errors'],
  ];
});

test('finding JSON is not mistaken for stats', () => {
  const line = JSON.stringify({ 'template-id': 'exposed-panel', info: { name: 'x', severity: 'high' }, 'matched-at': 'https://a.target.invalid' });
  return [[parseNucleiStats(line) === null, 'rejected']];
});

test('plain output and garbage are ignored', () => {
  return [
    [parseNucleiStats('[INF] loaded 1200 templates') === null, 'log line'],
    [parseNucleiStats('{"percent":') === null, 'truncated json'],
    [parseNucleiStats('') === null, 'empty'],
  ];
});

/* The 20-minute-wall bug: nuclei sends ~2.3 requests per template per host, so
   3,393 templates × 40 endpoints is ~314k requests, not 134k — 26 minutes of
   work inside an 18-minute window. */
test('budget trims a 40-endpoint / 3393-template scan to fit 18 minutes', () => {
  const plan = fitEndpointsToBudget(3393, 40, 150, 18 * 60 * 1000);
  return [
    [plan.fit === 11, `fit=${plan.fit}`],
    [plan.rps === 90, `rps=${plan.rps}`],
    [plan.perEndpoint === 8483, `perEndpoint=${plan.perEndpoint}`],
    [plan.requests === 8483 * 11, `requests=${plan.requests}`],
    [plan.minutes <= 18, `minutes=${plan.minutes}`],
  ];
});

test('a smaller budget trims harder', () => {
  const plan = fitEndpointsToBudget(3393, 40, 150, 10 * 60 * 1000);
  return [[plan.fit === 6, `fit=${plan.fit}`], [plan.minutes <= 10, `minutes=${plan.minutes}`]];
});

test('a generous budget keeps every endpoint', () => {
  const plan = fitEndpointsToBudget(100, 40, 150, 18 * 60 * 1000);
  return [[plan.fit === 40, `fit=${plan.fit}`]];
});

test('an impossible budget keeps at least one endpoint', () => {
  const plan = fitEndpointsToBudget(90000, 40, 150, 60 * 1000);
  return [[plan.fit === 1, `fit=${plan.fit}`]];
});

test('unknown template count leaves the list alone', () => {
  const plan = fitEndpointsToBudget(0, 40, 150, 60 * 1000);
  return [[plan.fit === 40, `fit=${plan.fit}`]];
});

/* Reproduces the last real scan exactly: scanme.nmap.org answered, katana
   returned four URLs, all of them .js/.css assets. Every candidate scored -80,
   round 1 filled the list with assets and the budget fitter sliced it to fit=1,
   so nuclei was handed `shared/js/nst.js` — a stylesheet's sibling. Assets must
   never occupy a slot while a real page exists. */
test('an all-asset crawl still selects the page, not the asset', () => {
  const live = ['http://scanme.nmap.org'];
  const crawled = [
    'http://scanme.nmap.org',
    'http://scanme.nmap.org/shared/js/nst.js',
    'http://scanme.nmap.org/shared/css/nst-foot.css',
    'http://scanme.nmap.org/shared/css/nst.css',
    'http://scanme.nmap.org/site.css',
  ];
  const picked = rankNucleiEndpoints(live, crawled, 40);
  const stats = endpointSelectionStats(picked);
  return [
    [picked.length === 1, `length=${picked.length} -> ${picked.join(' ')}`],
    [picked[0] === 'http://scanme.nmap.org', `picked=${picked[0]}`],
    [stats.assets === 0, `assets=${stats.assets}`],
    [stats.root === 1, `roots=${stats.root}`],
  ];
});

/* The root is now scored in the same pool as the paths instead of being
   appended after them, so a homepage can never take slot #1 away from a
   parameterised URL. */
test('a root never outranks a real path in the same pool', () => {
  const picked = rankNucleiEndpoints(
    ['https://a.target.invalid'],
    [
      'https://a.target.invalid',
      'https://a.target.invalid/item.php?id=3',
      'https://a.target.invalid/api/users/7',
      'https://a.target.invalid/about',
    ],
    4
  );
  return [
    [!/\/$/.test(picked[0]), `first=${picked[0]}`],
    [picked[0].includes('?'), `first=${picked[0]}`],
    [picked.length === 4, `length=${picked.length}`],
  ];
});

test('selection stats describe attack surface honestly', () => {
  const stats = endpointSelectionStats([
    'https://a.target.invalid',
    'https://a.target.invalid/api/users?id=1',
    'https://a.target.invalid/admin/panel',
    'https://a.target.invalid/shared/app.js',
    'https://b.target.invalid/x?y=2',
    'not a url',
  ]);
  return [
    [stats.total === 6, `total=${stats.total}`],
    [stats.path === 4, `path=${stats.path}`],
    [stats.root === 1, `root=${stats.root}`],
    [stats.query === 2, `query=${stats.query}`],
    [stats.assets === 1, `assets=${stats.assets}`],
    [stats.hosts === 2, `hosts=${stats.hosts}`],
  ];
});

/* The 64s kill on scan_mw57pzyu_bf11a7: nuclei was handed whatever katana left,
   which can be nothing. Enumeration stages now have a nominal share and nuclei
   keeps the rest, so a slow upstream stage cannot zero out the template pass. */
test('enumeration stages cannot starve nuclei of its budget', () => {
  const total = 20 * 60 * 1000;
  const katana = planStageTimeout('katana', total, total);
  const nuclei = planStageTimeout('nuclei', total, total - katana);
  return [
    [katana === 300_000, `katana=${katana}`],
    [nuclei > 800_000, `nuclei=${nuclei}`],
    [planStageTimeout('subfinder', total, total) === 120_000, 'subfinder share'],
    [planStageTimeout('httpx', total, total) === 156_000, 'httpx share'],
  ];
});

test('a nearly spent budget still leaves the terminal stage room to run', () => {
  const total = 20 * 60 * 1000;
  const late = planStageTimeout('nuclei', total, 3_000);
  const drain = planStageTimeout('katana', total, 3_000);
  return [
    [late >= 20_000, `nuclei=${late} (floor, not 0)`],
    [drain >= 20_000, `katana=${drain} (floor, not 0)`],
    [planStageTimeout('katana', total, -5_000) >= 20_000, 'negative remaining'],
  ];
});

/* A stage that spends its own slice is not a failed scan. subfinder capped at
   90s of a 15m budget used to set the scan-wide timedOut flag, so the UI
   reported failure and the diagnosis blamed "its 15 minute budget" for a
   90 second stop. */
test('spending a stage share is not a scan-wide overrun', () => {
  const total = 15 * 60 * 1000;
  const fresh = stageTimeInfo('subfinder', total, total);
  const starved = stageTimeInfo('subfinder', total, 30_000);
  return [
    [fresh.shareLimited === true, 'fresh budget = share-limited'],
    [fresh.budgetStarved === false, 'fresh budget is not starved'],
    [fresh.clockMs === 90_000, `clock=${fresh.clockMs}`],
    [starved.budgetStarved === true, 'late stage is starved'],
    [starved.clockMs === 30_000, `starved clock=${starved.clockMs}`],
    [stageTimeInfo('nuclei', total, total).shareLimited === false, 'terminal stage never share-limited'],
  ];
});

/* The diagnosis has to name the clock that actually ran out. */
test('a share stop is diagnosed as on-schedule, not as a budget failure', () => {
  const share = diagnoseStage('subfinder', { code: 1, stderrTail: [], artifactLines: 12 }, {
    stageShareExpired: true,
    stageShareLabel: '2 minute',
    timeoutMinutes: 15,
  });
  const real = diagnoseStage('nuclei', { code: 1, stderrTail: [] }, { timedOut: true, timeoutMinutes: 15 });
  return [
    [/share of the scan budget/.test(share), share.slice(0, 80)],
    [/continued to the next stage/.test(share), 'pipeline continues is stated'],
    [!/ran out of its 15 minute budget/.test(share), 'does not blame the whole budget'],
    [/ran out of its 15 minute budget/.test(real), 'real overrun still says so'],
  ];
});
/* 36s of a 6m budget must not be reported as "1 minute": the operator would
   go looking for a cap that was never applied. */
test('a duration is described in the unit it was measured in', () => {
  return [
    [humanDuration(36_000) === '36 second', humanDuration(36_000)],
    [humanDuration(90_000) === '2 minute', humanDuration(90_000)],
    [humanDuration(225_000) === '4 minute', humanDuration(225_000)],
    [humanDuration(0) === '0 second', humanDuration(0)],
  ];
});
let passed = 0;
let failed = 0;

for (const testCase of cases) {
  let checks;
  try {
    checks = testCase.fn();
  } catch (err) {
    checks = [[false, `threw: ${err.message}`]];
  }
  const bad = checks.filter(([ok]) => !ok);
  if (!bad.length) {
    passed += 1;
    console.log(`  PASS  ${testCase.name}`);
  } else {
    failed += 1;
    console.log(`  FAIL  ${testCase.name} -> ${bad.map(([, detail]) => detail).join('; ')}`);
  }
}

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exitCode = failed ? 1 : 0;