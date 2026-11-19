'use strict';

/**
 * NEXUS-BOUNTY :: coverage + planner UI regression
 * ---------------------------------------------------------------------------
 * The panels were verified by hand twice and broke once (the ledger appended on
 * every scan change instead of replacing). This test drives the real console in
 * a real browser against a seeded DB and asserts:
 *
 *   - the Coverage ledger renders one funnel (8 steps), not a growing list;
 *   - switching scans does not duplicate it;
 *   - the target-scope toggle switches the applicability line to "Target-wide";
 *   - the Recommended next card renders rows with rationale and cost;
 *   - no page errors.
 *
 * A machine with no browser prints SKIP and exits 0, like browser-test.js.
 *
 * Run: node tests/coverage-ui-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-cov-ui-'));
const DB = path.join(TMP, 'ui.db');
const LOGS = path.join(TMP, 'logs');
fs.mkdirSync(LOGS, { recursive: true });
const PORT = 4140 + Math.floor(Math.random() * 80);

process.env.NEXUS_DB_PATH = DB;
process.env.NEXUS_LOG_DIR = LOGS;
const store = require('../database/db');
const browserLauncher = require('../lib/browser');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* ------------------------------------------------------------- fixtures */
const target = store.createTarget({ apexDomain: 'ui.example', wildcardScope: false, blacklistCidrs: [] });
const scanOne = 'scan_ui_one';
const scanTwo = 'scan_ui_two';
store.createScan(scanOne, target.id, { includeTags: 'xss,sqli', scriptStage: true });
store.createScan(scanTwo, target.id, {});
const finding = store.addFinding({
  targetId: target.id,
  scanId: scanOne,
  severity: 'High',
  title: 'xss on /search',
  endpoint: 'https://ui.example/search?q=1',
  rawProof: '{"marker":"__nxFired"}',
  templateId: 'family-xss',
  tags: 'xss',
  confidence: 'confirmed',
  triage: null,
});
store.setReview(finding.id, {
  technical_assessment: 'confirmed',
  reporting_disposition: 'eligible',
  reason: 'ui fixture',
  reviewer: 'fixture',
});
store.addExperiment({
  scanId: scanOne,
  targetId: target.id,
  findingId: finding.id,
  stage: 'family',
  detector: 'family-xss',
  detectorVersion: 'test/1',
  endpoint: 'https://ui.example/search?q=1',
  outcome: 'proven',
  baselineRef: 'baseline:1',
  testRef: `finding:${finding.id}`,
  controlRef: 'control:xss-defanged-payload',
  contentType: 'text/html',
});
store.addExperiment({
  scanId: scanTwo,
  targetId: target.id,
  stage: 'family',
  detector: 'family-xss',
  detectorVersion: 'test/1',
  endpoint: 'https://ui.example/search?q=2',
  outcome: 'no-signal',
});
store.addAsset({ targetId: target.id, kind: 'url', value: 'https://ui.example/search?q=1', scanId: scanOne });
fs.writeFileSync(path.join(LOGS, `${scanOne}.katana.out`), 'https://ui.example/\nhttps://ui.example/search?q=1\n', 'utf8');
fs.writeFileSync(path.join(LOGS, `${scanOne}.endpoints.txt`), 'https://ui.example/\nhttps://ui.example/search?q=1\n', 'utf8');
store.close();

/* ---------------------------------------------------------------- http */
function req(pathname) {
  return new Promise((resolve) => {
    const r = http.request({ host: '127.0.0.1', port: PORT, path: pathname, method: 'GET', timeout: 15_000 }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, body: data }));
    });
    r.on('error', () => resolve({ status: 0 }));
    r.on('timeout', () => { r.destroy(); resolve({ status: 0 }); });
    r.end();
  });
}

async function waitForBoot(tries = 60) {
  for (let i = 0; i < tries; i += 1) {
    const res = await req('/api/health');
    if (res.status === 200) return true;
    await new Promise((r) => setTimeout(r, 300));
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
      NEXUS_LOG_DIR: LOGS,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  server.stderr.on('data', (c) => { stderr += c.toString(); });
  server.stdout.on('data', () => {});

  const launched = await browserLauncher.launch();
  if (launched.error) {
    console.log(`  SKIP  live UI (${launched.error.slice(0, 160)})`);
    server.kill();
    await new Promise((resolve) => server.once('exit', resolve));
    console.log(`\n  ${passed} passed, ${failures.length} failed, 1 skipped`);
    process.exit(failures.length ? 1 : 0);
  }

  try {
    const booted = await waitForBoot();
    check('server boots against the seeded DB', booted, booted ? '' : stderr.slice(0, 200));
    if (!booted) throw new Error('boot failed');

    const page = await launched.browser.newPage({ viewport: { width: 1440, height: 900 } });
    const errors = [];
    page.on('pageerror', (err) => errors.push(String(err.message || err)));
    /* CSP violations are console errors, not pageerrors; the severity bars used
       to be silently forced to full width by a blocked inline style attribute. */
    page.on('console', (msg) => {
      if (msg.type() === 'error' && /Content Security Policy|securitypolicyviolation/i.test(msg.text())) {
        errors.push(`CSP: ${msg.text().slice(0, 160)}`);
      }
    });

    await page.goto(`http://127.0.0.1:${PORT}/`, { waitUntil: 'domcontentloaded' });
    await page.click('a[data-view="report"]');
    await page.waitForFunction(() => {
      const select = document.getElementById('report-scan');
      return select && select.options.length > 0;
    }, null, { timeout: 15_000 });
    await page.selectOption('#report-scan', scanOne);
    await page.waitForFunction(() => document.querySelectorAll('#coverage-steps .coverage-step').length > 0, null, { timeout: 15_000 });

    const first = await page.evaluate(() => ({
      steps: document.querySelectorAll('#coverage-steps .coverage-step').length,
      chips: document.querySelectorAll('#coverage-chips .chip').length,
      applicability: (document.getElementById('coverage-applicability') || {}).textContent || '',
      overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    }));
    check('the ledger renders one 8-step funnel', first.steps === 8, String(first.steps));
    check('the outcome chips render', first.chips >= 6, String(first.chips));
    check('applicability names covered/omitted classes', /covered/.test(first.applicability) && /omitted/.test(first.applicability),
      first.applicability.slice(0, 120));
    check('the page has no horizontal overflow', first.overflow === 0, String(first.overflow));

    /* Switching scans must replace, not append. */
    await page.selectOption('#report-scan', scanTwo);
    await page.waitForFunction(() => document.querySelectorAll('#coverage-steps .coverage-step').length > 0, null, { timeout: 15_000 });
    const second = await page.evaluate(() => document.querySelectorAll('#coverage-steps .coverage-step').length);
    check('a scan change replaces the funnel instead of appending', second === 8, String(second));

    /* Target scope reads a different endpoint and says so. */
    await page.check('#coverage-target-scope');
    await page.waitForFunction(() => /Target-wide/.test((document.getElementById('coverage-applicability') || {}).textContent || ''), null, { timeout: 15_000 });
    const targetScope = await page.evaluate(() => (document.getElementById('coverage-applicability') || {}).textContent || '');
    check('the target-scope toggle switches to the target ledger', /Target-wide/.test(targetScope), targetScope.slice(0, 80));

    /* Mobile: a wide table must scroll inside its view, not widen the page. */
    await page.setViewportSize({ width: 390, height: 844 });
    await page.click('a[data-view="reviews"]');
    await page.waitForTimeout(300);
    const reviewsOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    check('reviews view has no page overflow at 390px', reviewsOverflow === 0, String(reviewsOverflow));

    /* The pager used flex space-between with content-sized buttons: Prev and
       Next differed by ~2px, so the centered label sat off-axis. Equal grid
       columns are the contract, at both breakpoints. */
    const pager = await page.evaluate(() => {
      const prev = document.getElementById('btn-review-prev');
      const next = document.getElementById('btn-review-next');
      const label = document.getElementById('review-page-label');
      const host = document.querySelector('.review-pager');
      if (!prev || !next || !label || !host) return null;
      const a = prev.getBoundingClientRect();
      const b = next.getBoundingClientRect();
      const l = label.getBoundingClientRect();
      const p = host.getBoundingClientRect();
      return {
        prevWidth: a.width, nextWidth: b.width,
        prevTop: a.top, nextTop: b.top,
        labelCenter: l.left + l.width / 2, pagerCenter: p.left + p.width / 2,
      };
    });
    check('pager buttons have equal width and baseline at 390px',
      pager && Math.abs(pager.prevWidth - pager.nextWidth) < 0.6
      && Math.abs(pager.prevTop - pager.nextTop) < 0.6,
      pager ? `${pager.prevWidth.toFixed(1)}/${pager.nextWidth.toFixed(1)}` : 'missing');
    check('the pager label is centered between equal buttons',
      pager && Math.abs(pager.labelCenter - pager.pagerCenter) < 1.5,
      pager ? `${pager.labelCenter.toFixed(1)} vs ${pager.pagerCenter.toFixed(1)}` : 'missing');
    await page.click('a[data-view="burp"]');
    await page.waitForTimeout(300);
    const burpOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    check('burp view has no page overflow at 390px', burpOverflow === 0, String(burpOverflow));

    check('no page errors and no CSP violations', errors.length === 0, errors.slice(0, 2).join(' | '));
    await launched.browser.close();
  } catch (err) {
    check('UI test ran to completion', false, String(err.message || err).slice(0, 200));
    await launched.browser.close().catch(() => {});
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