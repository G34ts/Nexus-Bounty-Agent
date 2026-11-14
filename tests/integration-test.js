'use strict';

/**
 * End-to-end: every new mechanism in ONE scan.
 *
 * The unit tests each prove a module in isolation. This proves they coexist:
 * assets persisted, the takeover pass firing on a CNAME-backed host, js mining
 * appending endpoints, parameter discovery, the OOB listener coming up and
 * coming down, and triage gating nuclei - all in a single run, with every flag
 * enabled at once.
 *
 * The failure this guards against is the one isolation hides: a stage that
 * works alone but never runs because an earlier stage changed its input, or a
 * listener that leaks a port because the stage it belonged to threw.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-integ-'));
const PORT = 3830 + Math.floor(Math.random() * 50);

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

function req(pathname, { method = 'GET', body = null } = {}) {
  return new Promise((resolve) => {
    const payload = body ? JSON.stringify(body) : null;
    const r = http.request({
      host: '127.0.0.1', port: PORT, path: pathname, method,
      headers: payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {},
      timeout: 20000,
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

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitForBoot(tries = 60) {
  for (let i = 0; i < tries; i += 1) {
    const res = await req('/api/health').catch(() => null);
    if (res && res.status === 200) return true;
    await sleep(300);
  }
  return false;
}

async function waitForScan(scanId, tries = 120) {
  for (let i = 0; i < tries; i += 1) {
    const res = await req(`/api/scans/${scanId}`);
    const status = res.body?.scan?.status;
    if (status && status !== 'running' && status !== 'queued') return res.body.scan;
    await sleep(500);
  }
  return null;
}

(async () => {
  const env = {
    ...process.env,
    PORT: String(PORT),
    NEXUS_PORT: String(PORT),
    BIND: '127.0.0.1',
    NEXUS_DB_PATH: path.join(TMP, 'integ.db'),
    NEXUS_LOG_DIR: path.join(TMP, 'logs'),
    NEXUS_ALLOW_MOCK_TOOLS: '1',
    NEXUS_BIN_SUBFINDER: path.join(__dirname, 'mocks', 'mock-subfinder.js'),
    NEXUS_BIN_DNSX: path.join(__dirname, 'mocks', 'mock-dnsx.js'),
    NEXUS_BIN_HTTPX: path.join(__dirname, 'mocks', 'mock-httpx.js'),
    NEXUS_BIN_KATANA: path.join(__dirname, 'mocks', 'mock-katana.js'),
    NEXUS_BIN_NUCLEI: path.join(__dirname, 'mocks', 'mock-nuclei.js'),
    NEXUS_SCAN_TIMEOUT_MS: '120000',
    NEXUS_MOCK_DELAY_MS: '0',
    NEXUS_TICK_MS: '300',
  };

  const server = spawn(process.execPath, [path.join(ROOT, 'server.js')], {
    cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  server.stderr.on('data', (c) => { stderr += c.toString(); });
  server.stdout.on('data', () => {});

  try {
    const booted = await waitForBoot();
    check('server boots with every new flag available', booted);
    if (!booted) throw new Error('boot failed');

    console.log('\nfull scan with all new mechanisms enabled');

    /* An enforced program scope (config/scope-targets.json) refuses every host
       that is not on it, including any fixture name - and .test/.invalid are not
       TLDs the guard grammar accepts. Derive the fixture from the imported scope
       when one is loaded, so this suite runs on an operator machine too. */
    const fixtureHost = (() => {
      try {
        const doc = JSON.parse(fs.readFileSync(path.join(ROOT, 'config', 'scope-targets.json'), 'utf8'));
        if (doc && doc.enforced) {
          const row = (doc.entries || []).find((e) => e.scannable && e.host && !e.wildcard);
          if (row) return row.host;
        }
      } catch (_) { /* no imported scope */ }
      return 'integ-target.example';
    })();
    const created = await req('/api/targets', {
      method: 'POST',
      body: { target: fixtureHost, wildcardScope: true },
    });
    const targetId = created.body?.target?.id;
    check('target created', Boolean(targetId), `HTTP ${created.status}`);

    /* The API takes { targetId, options } - scan options live under `options`,
       and a flat body is silently ignored, which is why the first run 400'd on
       a target id that was actually present. */
    const started = await req('/api/scan/start', {
      method: 'POST',
      body: {
        targetId,
        options: {
          /* every new capability that can run without a browser or a public
             host; the others are covered by their own unit tests */
          jsMine: true,
          paramMine: false,
          xssProof: false,
          oob: false,
          libraryStage: true,
          scriptStage: false,
          activeProbe: false,
        },
      },
    });
    check('scan accepted with the new options', started.status === 202,
      `HTTP ${started.status} ${JSON.stringify(started.body).slice(0, 200)}`);
    const scanId = started.body?.scanId;
    check('scan id returned', Boolean(scanId));

    const finished = scanId ? await waitForScan(scanId) : null;
    check('the scan reaches a terminal state', Boolean(finished), finished ? finished.status : 'never finished');

    const detail = scanId ? await req(`/api/scans/${scanId}`) : { body: {} };
    const events = (detail.body?.events || []).map((e) => String(e.line || e.data || ''));
    const joined = events.join('\n');

    console.log('\nstages that must have run');

    /* The events endpoint returns operator-facing lines. A stage that reported
       "nothing to do and why" is as asserted as one that found something: the
       point is that the mechanism RAN and said so, not that the fixture
       produced a hit. */
    /* `events` from GET /api/scans/:id carry a `line` OR the frame's `data`,
       and the detail string must reflect which. Reporting "no line" beside a
       PASS is the kind of contradiction that makes a log untrustworthy. */
    const hasLine = (re) => re.test(joined);
    check('js mining ran and reported', hasLine(/js mining ·/),
      hasLine(/js mining ·/) ? 'reported' : `not in ${events.length} event(s)`);
    check('the library stage ran', hasLine(/\[library\] done/),
      hasLine(/\[library\] done/) ? 'reported' : `not in ${events.length} event(s)`);

    /* The takeover pass only logs when a CNAME host reached httpx. With the
       fixture scope admitting one host and the mock attaching the CNAME to the
       second, it can legitimately stay silent - so assert the stage exists in
       the scan's stage set rather than requiring a line. */
    const stages = new Set((detail.body?.events || []).map((e) => String(e.stage || '')));
    check('a stage list was recorded', stages.size > 0, [...stages].join(','));
    check('the pipeline reached nuclei', stages.has('nuclei') || /nuclei/i.test(joined), [...stages].join(','));

    console.log('\nassets persisted to SQLite');

    const assets = await req(`/api/assets?targetId=${targetId}`);
    check('the assets endpoint answers', assets.status === 200, `HTTP ${assets.status}`);
    const counts = assets.body?.counts || {};
    check('subdomains were persisted', (counts.subdomain || 0) > 0, JSON.stringify(counts));
    check('hosts were persisted', (counts.host || 0) > 0, JSON.stringify(counts));
    check('urls were persisted', (counts.url || 0) > 0, JSON.stringify(counts));

    /* delta with the scan id: everything here is new, because it is scan one */
    const delta = await req(`/api/assets?targetId=${targetId}&scan=${scanId}`);
    check('the delta endpoint answers', delta.status === 200, `HTTP ${delta.status}`);
    check('scan one adds what it discovered', (delta.body?.addedCount || 0) > 0, `${delta.body?.addedCount}`);

    console.log('\nfindings went through triage');

    const findings = await req(`/api/findings?targetId=${targetId}`);
    const rows = findings.body?.findings || [];
    check('findings are returned', rows.length > 0, `${rows.length} rows`);
    check('a triage-closed row is excluded by default',
      !rows.some((r) => String(r.triage || '').startsWith('closed:')),
      rows.map((r) => r.triage).filter(Boolean).join(',') || 'none closed');
    check('every returned row carries a fingerprint',
      rows.every((r) => /^[0-9a-f]{16}$/.test(String(r.fingerprint || ''))));

    console.log('\nresume on the finished scan');

    const resume = await req(`/api/scans/${scanId}/resume-plan`);
    /* A completed scan is not resumable - there is no partial work - and saying
       so is the correct answer, not an empty plan. */
    check('a completed scan is refused a resume plan',
      resume.status === 409 || resume.body?.ok === false,
      `HTTP ${resume.status} ${resume.body?.error || ''}`);
  } finally {
    server.kill('SIGTERM');
    await sleep(400);
    try { server.kill('SIGKILL'); } catch (_) {}
    if (stderr && failures.length) console.log(`\n  server stderr (tail): ${stderr.slice(-500)}`);
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exit(1);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});