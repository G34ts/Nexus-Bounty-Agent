'use strict';

/**
 * NEXUS-BOUNTY :: ARTEX page layout regression
 * ---------------------------------------------------------------------------
 * The first version inherited .agent-grid (a 360px rail + one wide card) and
 * .multi-row (first button fills the track). That produced a 360px setup form,
 * a 739px bridge card and a "Refresh state" button stretched across the card.
 *
 * This test drives the real page at desktop and narrow widths and fails if the
 * peer-column layout, the button sizing or the no-overflow rule regresses.
 *
 * A machine with no browser prints SKIP and exits 0.
 *
 * Run: node tests/artex-ui-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-artex-ui-'));
const DB = path.join(TMP, 'ui.db');
const LOGS = path.join(TMP, 'logs');
fs.mkdirSync(LOGS, { recursive: true });
const PORT = 4300 + Math.floor(Math.random() * 100);

const browserLauncher = require('../lib/browser');
let passed = 0;
const failures = [];
function check(name, condition, detail = '') {
  if (condition) {
    passed += 1;
    console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`);
  } else {
    failures.push(name);
    console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`);
  }
}

function req(pathname) {
  return new Promise((resolve) => {
    const r = http.request({ host: '127.0.0.1', port: PORT, path: pathname, method: 'GET', timeout: 10_000 }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    r.on('error', () => resolve(0));
    r.on('timeout', () => { r.destroy(); resolve(0); });
    r.end();
  });
}

async function waitForBoot(tries = 50) {
  for (let i = 0; i < tries; i += 1) {
    if (await req('/api/health') === 200) return true;
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  return false;
}

function measure() {
  const cards = [...document.querySelectorAll('#view-artex .card')];
  const rect = (el) => {
    const r = el.getBoundingClientRect();
    return { w: Math.round(r.width), h: Math.round(r.height), x: Math.round(r.x), y: Math.round(r.y) };
  };
  const grid = document.querySelector('#view-artex .artex-grid');
  const buttons = [...document.querySelectorAll('#view-artex .btn')].map((btn) => Math.round(btn.getBoundingClientRect().width));
  return {
    cards: cards.map((card) => ({ title: card.querySelector('h2')?.textContent || '', ...rect(card) })),
    columns: getComputedStyle(grid).gridTemplateColumns.split(' ').length,
    buttons,
    toolBackground: getComputedStyle(document.querySelector('#artex-tool-list .artex-tool')).backgroundColor,
    overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
    width: window.innerWidth,
  };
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
      ARTEX_BRIDGE_TOKEN: 'ui-test-token',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  server.stderr.on('data', (chunk) => { stderr += chunk.toString(); });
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
    check('server boots against a throwaway DB', await waitForBoot(), stderr.slice(0, 160));
    const page = await launched.browser.newPage({ viewport: { width: 1440, height: 900 } });
    await page.goto(`http://127.0.0.1:${PORT}/`, { waitUntil: 'domcontentloaded' });
    await page.click('a[data-view="artex"]');
    await page.waitForSelector('#view-artex:not([hidden])');
    await page.waitForSelector('#artex-tool-list .artex-tool');
    await page.waitForTimeout(250);

    const desktop = await page.evaluate(measure);
    check('desktop uses two peer columns', desktop.columns === 2, `${desktop.columns} track(s)`);
    check('desktop cards in a row have equal width', desktop.cards.length >= 2
      && Math.abs(desktop.cards[0].w - desktop.cards[1].w) <= 2,
    `${desktop.cards[0]?.w}px vs ${desktop.cards[1]?.w}px`);
    const chatIdx = desktop.cards.findIndex((c) => /ARTEX live terminal/i.test(c.title));
    check('live terminal card is placed in the middle (not bottom)',
      chatIdx >= 2 && chatIdx < desktop.cards.length - 1,
      `index ${chatIdx} of ${desktop.cards.length}`);
    check('desktop buttons are not stretched', desktop.buttons.every((w) => w > 0 && w < 220),
      desktop.buttons.join(','));
    check('desktop has no horizontal overflow', desktop.overflow === false);
    check('tool rows keep a visible surface', desktop.toolBackground !== 'rgba(0, 0, 0, 0)',
      desktop.toolBackground);

    await page.setViewportSize({ width: 760, height: 900 });
    await page.waitForTimeout(250);
    const narrow = await page.evaluate(measure);
    check('narrow viewport collapses to one column', narrow.columns === 1, `${narrow.columns} track(s)`);
    check('narrow viewport has no horizontal overflow', narrow.overflow === false);
    check('narrow buttons stay content-sized', narrow.buttons.every((w) => w > 0 && w < 220),
      narrow.buttons.join(','));

    await page.close();
  } catch (err) {
    check('layout test completed', false, String(err.message || err));
    if (stderr) console.log(stderr.slice(-1600));
  } finally {
    try { await launched.browser.close(); } catch (_) { /* already closed */ }
    server.kill();
    await Promise.race([
      new Promise((resolve) => server.once('exit', resolve)),
      new Promise((resolve) => setTimeout(resolve, 2000)),
    ]);
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})();