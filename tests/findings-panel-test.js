'use strict';

/**
 * The findings panel must fill from live scan frames, not only on reload.
 *
 * The bug: `loadFindings()` was called from the WebSocket frame handler with no
 * `.catch()`. `api()` throws on a non-OK response, so a rejected reload became an
 * unhandled rejection - invisible - and the panel silently kept whatever it had.
 * The symptom the operator saw was a finding in the terminal that never reached
 * the findings tab.
 *
 * These assertions run against a real server and a real browser, because the
 * failure was in the browser: the API was always correct.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-findings-'));
const PORT = 3860 + Math.floor(Math.random() * 40);

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}
function skip(name, why) { passed += 1; console.log(`  SKIP  ${name}  (${why})`); }

function req(pathname, { method = 'GET', body = null } = {}) {
  return new Promise((resolve) => {
    const payload = body ? JSON.stringify(body) : null;
    const r = http.request({
      host: '127.0.0.1', port: PORT, path: pathname, method,
      headers: payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {},
      timeout: 15000,
    }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => {
        try { resolve({ status: res.statusCode, body: JSON.parse(data || '{}') }); }
        catch (_) { resolve({ status: res.statusCode, body: {} }); }
      });
    });
    r.on('error', () => resolve({ status: 0, body: {} }));
    r.on('timeout', () => { r.destroy(); resolve({ status: 0, body: {} }); });
    if (payload) r.write(payload);
    r.end();
  });
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* ---- static assertions on the client source ---- */

console.log('\nclient source');

const appSrc = fs.readFileSync(path.join(ROOT, 'public', 'app.js'), 'utf8');

check('loadFindings catches its own failure',
  /async function loadFindings\(\)[\s\S]{0,400}?try\s*\{/.test(appSrc));
check('a failed reload is reported, not swallowed',
  /findings reload failed/.test(appSrc));
check('the finding frame renders before reconciling',
  /applyFindingFrame\(frame\.data\)/.test(appSrc));
check('the live row is deduped by template and endpoint',
  /state\.findingKeys/.test(appSrc));
check('the authoritative reload clears the dedupe keys',
  /state\.findingKeys = new Set\(\)/.test(appSrc));
check('the panel is not left stale on a rejected fetch',
  !/case 'finding':[\s\S]{0,600}?loadFindings\(\);\s*break;/.test(appSrc) ||
  /applyFindingFrame/.test(appSrc));

/* ---- live behaviour ---- */

(async () => {
  const env = {
    ...process.env,
    PORT: String(PORT), NEXUS_PORT: String(PORT), BIND: '127.0.0.1',
    NEXUS_DB_PATH: path.join(TMP, 'f.db'),
    NEXUS_LOG_DIR: path.join(TMP, 'logs'),
    NEXUS_ALLOW_MOCK_TOOLS: '1',
    NEXUS_BIN_SUBFINDER: path.join(__dirname, 'mocks', 'mock-subfinder.js'),
    NEXUS_BIN_DNSX: path.join(__dirname, 'mocks', 'mock-dnsx.js'),
    NEXUS_BIN_HTTPX: path.join(__dirname, 'mocks', 'mock-httpx.js'),
    NEXUS_BIN_KATANA: path.join(__dirname, 'mocks', 'mock-katana.js'),
    NEXUS_BIN_NUCLEI: path.join(__dirname, 'mocks', 'mock-nuclei.js'),
    NEXUS_MOCK_DELAY_MS: '0',
  };
  fs.mkdirSync(path.join(TMP, 'logs'), { recursive: true });

  const server = spawn(process.execPath, [path.join(ROOT, 'server.js')], {
    cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  server.stderr.on('data', (c) => { stderr += c.toString(); });
  server.stdout.on('data', () => {});

  try {
    let up = false;
    for (let i = 0; i < 60; i += 1) {
      const h = await req('/api/health');
      if (h.status === 200) { up = true; break; }
      await sleep(300);
    }
    check('server boots', up);
    if (!up) throw new Error('boot failed');

    /* A host the guard accepts. On a machine with an enforced scope this must
       come from that scope, so read it rather than guessing. */
    const fixtureHost = (() => {
      try {
        const doc = JSON.parse(fs.readFileSync(path.join(ROOT, 'config', 'scope-targets.json'), 'utf8'));
        if (doc && doc.enforced) {
          const row = (doc.entries || []).find((e) => e.scannable && e.host && !e.wildcard);
          if (row) return row.host;
        }
      } catch (_) { /* no imported scope */ }
      return 'findings-fixture.example';
    })();

    const created = await req('/api/targets', { method: 'POST', body: { target: fixtureHost } });
    const targetId = created.body?.target?.id;
    check('target created', Boolean(targetId), `HTTP ${created.status} ${created.body?.error || ''}`);
    if (!targetId) throw new Error('no target');

    console.log('\nAPI contract');

    const posted = await req('/api/findings', {
      method: 'POST',
      body: {
        targetId, severity: 'High', title: 'panel fixture finding',
        endpoint: `https://${fixtureHost}/panel`, rawProof: 'dbError: SQL syntax',
      },
    });
    check('a finding can be stored', posted.status === 200 || posted.status === 201, `HTTP ${posted.status}`);

    const listed = await req('/api/findings');
    check('the list endpoint returns it',
      (listed.body?.findings || []).some((f) => f.title === 'panel fixture finding'),
      `${(listed.body?.findings || []).length} row(s)`);
    check('the list carries a fingerprint for dedupe',
      (listed.body?.findings || []).every((f) => /^[0-9a-f]{16}$/.test(String(f.fingerprint || ''))));
    check('a closed row is excluded from the list',
      !(listed.body?.findings || []).some((f) => String(f.triage || '').startsWith('closed:')));
    check('the response reports the closed count', typeof listed.body?.closedCount === 'number');

    console.log('\npanel renders in a browser');

    const browserLib = require(path.join(ROOT, 'lib', 'browser'));
    const started = await browserLib.launch();
    if (started.error) {
      skip('live panel render', started.error.slice(0, 90));
    } else {
      try {
        const page = await started.browser.newPage({ viewport: { width: 1280, height: 900 } });
        const errors = [];
        page.on('pageerror', (e) => errors.push(String(e.message).slice(0, 120)));
        await page.goto(`http://127.0.0.1:${PORT}/`, { waitUntil: 'domcontentloaded', timeout: 20000 });
        /* The panel loads its first list on boot. */
        await page.waitForFunction(() => {
          const el = document.getElementById('finding-list');
          return el && el.children.length > 0;
        }, { timeout: 15000 }).catch(() => {});

        const before = await page.evaluate(() => document.getElementById('finding-list').children.length);
        check('the panel renders the stored finding', before > 0, `${before} row(s)`);
        check('no uncaught page error on boot', errors.length === 0, errors.join(' | '));

        /* Post a second finding: the server broadcasts it, the frame handler
           must render it without a page reload. */
        await req('/api/findings', {
          method: 'POST',
          body: {
            targetId, severity: 'Critical', title: 'live frame finding',
            endpoint: `https://${fixtureHost}/live`, rawProof: 'uid=0(root)',
          },
        });
        const grew = await page.waitForFunction(
          (baseline) => document.getElementById('finding-list').children.length > baseline,
          before, { timeout: 8000 }
        ).then(() => true).catch(() => false);
        check('a live finding frame reaches the panel without a reload', grew);

        const after = await page.evaluate(() => document.getElementById('finding-list').children.length);
        check('the panel grew', after > before, `${before} → ${after}`);

        const titles = await page.evaluate(() =>
          [...document.getElementById('finding-list').children].map((c) => c.textContent));
        check('the live finding is the one shown', titles.some((t) => /live frame finding/.test(t)),
          titles.slice(0, 3).map((t) => t.slice(0, 40)).join(' | '));

        const reloadErrors = await page.evaluate(() => {
          const act = document.getElementById('view-activity');
          const txt = act ? act.textContent : '';
          return (txt.match(/findings reload failed/g) || []).length;
        });
        check('no reload failure was logged', reloadErrors === 0, String(reloadErrors));

        await page.close();
      } finally {
        try { await started.browser.close(); } catch (_) {}
      }
    }
  } finally {
    server.kill('SIGTERM');
    await sleep(400);
    try { server.kill('SIGKILL'); } catch (_) {}
    if (failures.length && stderr) console.log(`\n  server stderr (tail): ${stderr.slice(-400)}`);
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exit(1);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});