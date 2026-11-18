'use strict';

/**
 * Transport truth test for the HTTP/2 single-packet claim.
 *
 * This test answers one question only: does releasing every stream's final
 * frames in one synchronous pass actually put N requests inside each other's
 * check-then-act window, and does the same code stay clean against an atomic
 * handler?
 *
 * Both directions are required. A verifier that only fires on the vulnerable
 * fixture proves it can send requests; it does not prove it can send them
 * *together*.
 */

const assert = require('node:assert');
const { spawn } = require('node:child_process');
const path = require('node:path');
const fs = require('node:fs');

const ROOT = path.join(__dirname, '..');
const PORT = Number(process.env.H2_LAB_PORT || 8141);
const BASE = `https://127.0.0.1:${PORT}`;
const LAB = path.join(__dirname, 'lab-h2-server.js');
const { singlePacket, countSuccesses } = require('../lib/scripts/h2');
const engine = require('../lib/scripts/engine');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) {
    passed += 1;
    console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
  } else {
    failures.push(name);
    console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function startLab() {
  const child = spawn(process.execPath, [LAB, String(PORT)], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '';
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { child.kill(); reject(new Error(`h2 lab did not start: ${out.slice(0, 400)}`)); }, 8000);
    child.stdout.on('data', (d) => {
      out += d;
      if (out.includes('h2 lab listening')) { clearTimeout(timer); resolve(); }
    });
    child.stderr.on('data', (d) => { out += d; });
    child.on('exit', (code) => { if (code) reject(new Error(`h2 lab exited ${code}: ${out.slice(0, 400)}`)); });
  });
  return child;
}

(async () => {
  if (!fs.existsSync(path.join(__dirname, 'fixtures', 'lab-h2-cert.pem'))) {
    console.log('\n  SKIP  h2 fixture certificate missing - run the openssl command in docs/proof-contract.md');
    console.log('\n  0 passed, 0 failed');
    process.exit(0);
  }

  const lab = await startLab();
  try {
    await sleep(300);

    /* ---- the fixture answers over real HTTP/2 ------------------------- */
    const health = await singlePacket([{ url: `${BASE}/health`, method: 'GET' }], { base: BASE, insecure: true });
    check('the lab speaks HTTP/2', health[0]?.ok && health[0].status === 200 && /"h2"/.test(health[0].body || ''),
      `${health[0]?.status} ${String(health[0]?.body || '').slice(0, 60)}`);

    /* ---- sequential control: a one-use token commits exactly once ------ */
    const seqCode = `seq-${Date.now()}`;
    const seq = [];
    for (let i = 0; i < 2; i += 1) {
      /* eslint-disable no-await-in-loop */
      const r = await singlePacket(
        [{ url: `${BASE}/redeem-h2`, method: 'POST', body: { code: seqCode } }],
        { base: BASE, insecure: true },
      );
      seq.push(r[0]?.status);
    }
    check('sequential use of a one-use token commits exactly once',
      seq[0] === 200 && seq[1] === 409, `statuses ${seq.join('/')}`);

    /* ---- the actual claim: concurrent release beats the window -------- */
    const raceCode = `race-${Date.now()}`;
    const results = await singlePacket(
      Array.from({ length: 20 }, () => ({ url: `${BASE}/redeem-h2`, method: 'POST', body: { code: raceCode } })),
      { base: BASE, insecure: true, timeoutMs: 15_000 },
    );
    const successes = countSuccesses(results);
    const spread = results.filter((r) => r && r.ok).map((r) => r.timeMs);
    check('every stream got an answer', results.every((r) => r && r.ok), `${results.filter((r) => r && r.ok).length}/${results.length}`);
    check('a single-packet release commits more than once (the vulnerable fixture races)',
      successes > 1, `${successes} successes of ${results.length}`);

    /* ---- readback corroborates the commit count ----------------------- */
    const state = await singlePacket([{ url: `${BASE}/state/${raceCode}`, method: 'GET' }], { base: BASE, insecure: true });
    let stateBody = {};
    try { stateBody = JSON.parse(state[0]?.body || '{}'); } catch (_) { stateBody = {}; }
    check('the readback agrees the token was consumed more than once',
      Number(stateBody.commits) > 1, `commits=${stateBody.commits} uses=${stateBody.uses}`);

    /* ---- hardened sibling: same transport, atomic handler, one commit - */
    const safeCode = `safe-${Date.now()}`;
    const safeResults = await singlePacket(
      Array.from({ length: 20 }, () => ({ url: `${BASE}/redeem-h2-safe`, method: 'POST', body: { code: safeCode } })),
      { base: BASE, insecure: true, timeoutMs: 15_000 },
    );
    const safeSuccesses = countSuccesses(safeResults);
    check('the hardened handler commits exactly once under the same release',
      safeSuccesses === 1, `${safeSuccesses} successes of ${safeResults.length}`);

    /* ---- the negative direction that matters most ---------------------
     * A serial client must NOT be able to trigger the bug. If awaiting each
     * request one at a time also produced >1 commit, the fixture would be
     * broken and the earlier "success" would prove nothing about concurrency. */
    const serialCode = `serial-${Date.now()}`;
    const serial = [];
    for (let i = 0; i < 5; i += 1) {
      const r = await singlePacket(
        [{ url: `${BASE}/redeem-h2`, method: 'POST', body: { code: serialCode } }],
        { base: BASE, insecure: true },
      );
      serial.push(r[0]?.status);
    }
    check('a serial client cannot trigger the race (the fixture is a real TOCTOU)',
      serial.filter((s) => s === 200).length === 1, `statuses ${serial.join('/')}`);
  /* ---- the template: confirmed on the vulnerable route ---------------- */
    const vulnerable = await engine.runScript('race-single-packet', {
      target: `${BASE}/redeem-h2`,
      params: {
        path: '/redeem-h2',
        body: '{"code":"TPL-H2","email":"race@lab.test"}',
        readback: `${BASE}/state/{code}`,
        countField: 'commits',
        concurrency: 20,
        insecure: 'true',
      },
      maxRequests: 60,
      runTimeoutMs: 40_000,
    });
    check('race-single-packet confirms the race with a readback',
      vulnerable.ok && vulnerable.findings.length === 1
        && vulnerable.findings[0].confidence === 'confirmed'
        && vulnerable.findings[0].evidence?.readback?.after > 1,
      `${vulnerable.findings.length} finding(s) · ${vulnerable.logs.slice(-1)[0] || ''}`);

    /* ---- the template: silent on the hardened route -------------------- */
    const hardened = await engine.runScript('race-single-packet', {
      target: `${BASE}/redeem-h2-safe`,
      params: {
        path: '/redeem-h2-safe',
        body: '{"code":"TPL-H2S","email":"race@lab.test"}',
        readback: `${BASE}/state/{code}`,
        countField: 'commits',
        concurrency: 20,
        insecure: 'true',
      },
      maxRequests: 60,
      runTimeoutMs: 40_000,
    });
    check('race-single-packet reports nothing when the handler is atomic',
      hardened.ok && hardened.findings.length === 0,
      `${hardened.findings.length} finding(s) · ${hardened.logs.slice(-1)[0] || ''}`);

    /* ---- the template: does not claim a race without a readback -------- */
    const noReadback = await engine.runScript('race-single-packet', {
      target: `${BASE}/redeem-h2`,
      params: { path: '/redeem-h2', body: '{"code":"TPL-NR","email":"race@lab.test"}', concurrency: 20, insecure: 'true' },
      maxRequests: 60,
      runTimeoutMs: 40_000,
    });
    check('race-single-packet downgrades to a lead when the commit is unverified',
      noReadback.ok && noReadback.findings.length === 1
        && noReadback.findings[0].confidence === 'likely',
      `${noReadback.findings.length} finding(s) · ${noReadback.findings[0]?.confidence || '-'}`);

    /* ---- the template: refuses a plain-http target rather than lying --- */
    const plainHttp = await engine.runScript('race-single-packet', {
      target: 'http://127.0.0.1:8131/redeem',
      params: { path: '/redeem', body: '{"code":"X","email":"a@b.test"}' },
      maxRequests: 10,
      runTimeoutMs: 15_000,
    });
    check('race-single-packet refuses http:// instead of relabelling a burst',
      plainHttp.ok && plainHttp.findings.length === 0,
      `${plainHttp.findings.length} finding(s) · ${plainHttp.logs.slice(-1)[0] || ''}`);

  } finally {
    lab.kill();
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exit(1);
})();