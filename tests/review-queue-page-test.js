'use strict';

/**
 * NEXUS-BOUNTY :: paginated review queue
 * ---------------------------------------------------------------------------
 * The Reviews page is server-paged: the number it shows must be the match
 * count, not the page size, otherwise the pager lies and rows are skipped or
 * repeated as the operator works. This test seeds a throwaway DB, boots the
 * real server, and drives the route the page calls:
 *
 *   - limit/offset page correctly, with total + hasMore;
 *   - severity, reason and search filters narrow both rows and total;
 *   - unknown filter values are ignored rather than returning an empty queue;
 *   - a saved review removes the candidate on the next request.
 *
 * Run: node tests/review-queue-page-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-queue-page-'));
const DB = path.join(TMP, 'queue.db');
const PORT = 3900 + Math.floor(Math.random() * 80);

process.env.NEXUS_DB_PATH = DB;
const store = require('../database/db');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* ------------------------------------------------------------- fixtures */
const target = store.createTarget({ apexDomain: 'queue.example', wildcardScope: false, blacklistCidrs: [] });
const targetB = store.createTarget({ apexDomain: 'other.example', wildcardScope: false, blacklistCidrs: [] });

function add({ triage, severity = 'High', title, host = target, endpoint = 'https://queue.example/x' }) {
  return store.addFinding({
    targetId: host.id,
    scanId: null,
    severity,
    title,
    endpoint,
    rawProof: '{}',
    templateId: 'queue-fixture',
    tags: 'test',
    confidence: 'likely',
    triage,
  });
}

/* 12 candidates: 6 High/closed, 4 Med/review, 2 Low/closed. One reportable
   finding must never appear. */
const ids = [];
for (let i = 1; i <= 6; i += 1) {
  ids.push(add({ triage: 'closed:signature-only', severity: 'High', title: `alpha closed ${i}` }).id);
}
for (let i = 1; i <= 4; i += 1) {
  ids.push(add({ triage: 'review:inconclusive', severity: 'Med', title: `beta inconclusive ${i}` }).id);
}
for (let i = 1; i <= 2; i += 1) {
  ids.push(add({ triage: 'closed:hardening-only', severity: 'Low', title: `gamma closed ${i}`, host: targetB }).id);
}
const reportable = add({ triage: null, severity: 'Critical', title: 'reportable finding' });
/* One reportable finding with an experiment: it is label-eligible but must
   never appear in the suppression queue. */
store.addExperiment({
  scanId: null,
  targetId: target.id,
  findingId: reportable.id,
  stage: 'family',
  detector: 'sqli',
  detectorVersion: 'test/1',
  outcome: 'proven',
});

store.close();

/* ---------------------------------------------------------------- http */
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function req(pathname, { method = 'GET', body = null } = {}) {
  return new Promise((resolve) => {
    const payload = body ? JSON.stringify(body) : null;
    const r = http.request({
      host: '127.0.0.1', port: PORT, path: pathname, method,
      headers: payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {},
      timeout: 15_000,
    }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => {
        try { resolve({ status: res.statusCode, body: JSON.parse(data || '{}') }); }
        catch (_) { resolve({ status: res.statusCode, body: { raw: data } }); }
      });
    });
    r.on('error', (err) => resolve({ status: 0, body: { error: String(err.message || err) } }));
    r.on('timeout', () => { r.destroy(); resolve({ status: 0, body: { error: 'timeout' } }); });
    if (payload) r.write(payload);
    r.end();
  });
}

async function waitForBoot(tries = 60) {
  for (let i = 0; i < tries; i += 1) {
    const res = await req('/api/health').catch(() => null);
    if (res && res.status === 200) return true;
    await sleep(300);
  }
  return false;
}

(async () => {
  const server = spawn(process.execPath, [path.join(ROOT, 'server.js')], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(PORT),
      NEXUS_PORT: String(PORT),
      BIND: '127.0.0.1',
      NEXUS_DB_PATH: DB,
      NEXUS_LOG_DIR: path.join(TMP, 'logs'),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  server.stderr.on('data', (c) => { stderr += c.toString(); });
  server.stdout.on('data', () => {});

  try {
    const booted = await waitForBoot();
    check('server boots against the seeded DB', booted, booted ? '' : stderr.slice(0, 200));
    if (!booted) throw new Error('boot failed');

    const first = await req('/api/reviews/queue?limit=5');
    check('the first page returns five rows', first.status === 200 && first.body.count === 5,
      `HTTP ${first.status} count=${first.body.count}`);
    check('total is the match count, not the page size', first.body.total === 12, String(first.body.total));
    check('the first page says there is more', first.body.hasMore === true && first.body.offset === 0);

    const second = await req('/api/reviews/queue?limit=5&offset=10');
    check('the last page returns the remainder', second.body.count === 2 && second.body.total === 12,
      `count=${second.body.count} total=${second.body.total}`);
    check('the last page does not claim more', second.body.hasMore === false);

    const firstIds = first.body.candidates.map((r) => r.id);
    const secondIds = second.body.candidates.map((r) => r.id);
    check('paging does not overlap', secondIds.every((id) => !firstIds.includes(id)), `${firstIds.join(',')} / ${secondIds.join(',')}`);
    check('paging does not skip (7 distinct rows over two pages)', new Set([...firstIds, ...secondIds]).size === 7,
      String(new Set([...firstIds, ...secondIds]).size));
    check('pages are ordered newest first',
      first.body.candidates[0].id > first.body.candidates[4].id,
      `${first.body.candidates[0].id} > ${first.body.candidates[4].id}`);

    const high = await req('/api/reviews/queue?severity=High');
    check('severity narrows rows and total', high.body.count === 6 && high.body.total === 6,
      `count=${high.body.count} total=${high.body.total}`);

    const review = await req('/api/reviews/queue?reason=review');
    check('reason narrows to proof-gate candidates', review.body.count === 4 && review.body.total === 4,
      `count=${review.body.count} total=${review.body.total}`);

    const search = await req('/api/reviews/queue?q=gamma');
    check('search matches the title across hosts', search.body.total === 2, String(search.body.total));

    const bad = await req('/api/reviews/queue?severity=Banana&reason=nope');
    check('unknown filter values are ignored', bad.body.total === 12, String(bad.body.total));

    const reportableSeen = (await req('/api/reviews/queue?limit=100')).body.candidates.some((r) => r.id === reportable.id);
    check('a reportable finding never enters the queue', reportableSeen === false);

    /* The label workbench: every unreviewed finding, optionally only those
       that can produce a P5 label (one with a linked experiment). */
    const all = await req('/api/reviews/queue?scope=all&limit=100');
    check('scope=all includes unreviewed reportable findings', all.body.total === 13,
      `total=${all.body.total}`);
    const eligible = await req('/api/reviews/queue?scope=all&labelsOnly=1&limit=100');
    check('labelsOnly keeps only findings with an experiment',
      eligible.body.total === 1 && eligible.body.candidates[0].id === reportable.id,
      `total=${eligible.body.total}`);
    const queueEligible = await req('/api/reviews/queue?labelsOnly=1&limit=100');
    check('the suppression queue fixture has no label-eligible rows', queueEligible.body.total === 0,
      `total=${queueEligible.body.total}`);

    /* Reviewing a candidate removes it from the next page fetch. */
    const patched = await req(`/api/findings/${ids[0]}/review`, {
      method: 'PATCH',
      body: { technical_assessment: 'refuted', reporting_disposition: 'excluded', reason: 'fixture: not reproducible' },
    });
    check('the review is accepted', patched.status === 200 && patched.body.ok === true, `HTTP ${patched.status}`);
    const after = await req('/api/reviews/queue?limit=100');
    check('a judged candidate leaves the queue', after.body.total === 11 && !after.body.candidates.some((r) => r.id === ids[0]),
      `total=${after.body.total}`);

    const metrics = await req('/api/learning/metrics?days=365');
    check('metrics expose the label gate', metrics.status === 200 && metrics.body.gate && Array.isArray(metrics.body.gate.missing),
      JSON.stringify(metrics.body.gate || {}).slice(0, 120));
  } catch (err) {
    check('queue page test ran to completion', false, String(err.message || err).slice(0, 200));
  } finally {
    server.kill();
    await new Promise((resolve) => server.once('exit', resolve));
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exit(1);
});
