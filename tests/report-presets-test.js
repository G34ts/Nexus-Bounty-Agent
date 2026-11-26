'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.7 Platform Export Presets + CVSS 3.1 / CWE tests
 * ---------------------------------------------------------------------------
 * Verifies:
 *   1. Exact FIRST.org CVSS 3.1 Base Score calculation across reference vectors
 *      (including Scope Unchanged, Scope Changed, None/Low/Medium/High/Critical).
 *   2. Deterministic CWE & suggested CVSS 3.1 tagging across major vuln classes.
 *   3. All 4 platform presets (YesWeHack, HackerOne, Bugcrowd, Intigriti) render
 *      cleanly through lib/writeup-export.js with CWE + CVSS 3.1 metadata.
 *   4. Pre-export program exclusion gate detects excluded finding classes.
 *   5. Live HTTP GET /api/report/cvss returns exact CVSS 3.1 calculation.
 *
 * Run: node tests/report-presets-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-report-presets-'));
const DB = path.join(TMP, 'presets.db');
const LOGS = path.join(TMP, 'logs');
fs.mkdirSync(LOGS, { recursive: true });

const reportPresets = require('../lib/report-presets');
const writeupExport = require('../lib/writeup-export');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

function reqJson(port, pathname) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: pathname, method: 'GET' }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(text); } catch (_) { json = null; }
        resolve({ status: res.statusCode, text, json });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

function waitHealth(port) {
  return new Promise((resolve, reject) => {
    let n = 0;
    const tick = () => {
      n += 1;
      reqJson(port, '/api/health').then((r) => {
        if (r.status === 200) return resolve();
        if (n > 60) return reject(new Error('nexus server did not become healthy'));
        setTimeout(tick, 150);
      }).catch(() => {
        if (n > 60) return reject(new Error('nexus server did not become healthy'));
        setTimeout(tick, 150);
      });
    };
    tick();
  });
}

(async () => {
  /* -------------------------------- 1. Official FIRST.org CVSS 3.1 reference vectors */
  const FIRST_VECTORS = [
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8, 'Critical'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0, 'Critical'],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1, 'Medium'], // classic reflected XSS
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N', 7.1, 'High'],   // BOLA / IDOR
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0.0, 'None'],
    ['CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N', 1.8, 'Low'],
  ];
  for (const [vec, expectedScore, expectedRating] of FIRST_VECTORS) {
    const r = reportPresets.scoreCvss31(vec);
    check(`CVSS 3.1 matches FIRST.org (${vec} -> ${expectedScore} ${expectedRating})`,
      r.ok && r.score === expectedScore && r.rating === expectedRating,
      `got ${r.score} ${r.rating}`,
    );
  }

  const badVec = reportPresets.scoreCvss31('CVSS:3.1/AV:Z/AC:L');
  check('rejects malformed CVSS 3.1 vector cleanly', !badVec.ok);

  /* -------------------------------- 2. CWE auto-tagging */
  const tBola = reportPresets.tagFinding({ title: 'Cross-Tenant Order BOLA', template_id: 'artex:bola' });
  const tSsrf = reportPresets.tagFinding({ title: 'Blind SSRF via PDF', template_id: 'script:ssrf' });
  const tSqli = reportPresets.tagFinding({ title: 'SQL Injection on search', template_id: 'script:sqli' });
  check('maps BOLA/SSRF/SQLi to exact CWE IDs and CVSS 3.1 vectors',
    tBola.cweId === 'CWE-639' && tBola.cvssScore === 7.1
    && tSsrf.cweId === 'CWE-918' && tSsrf.cvssScore >= 8.0
    && tSqli.cweId === 'CWE-89' && tSqli.cvssScore === 9.8,
  );

  /* -------------------------------- 3. All 4 platform presets + exclusion gate */
  const sampleReport = {
    scan: { id: 'scan_preset_1', status: 'completed' },
    target: { apex_domain: 'shop.example.test' },
    counts: { Critical: 0, High: 1, Med: 1, Low: 0, Info: 0 },
    findings: [
      {
        id: 101,
        title: 'Cross-Tenant Order Read (BOLA)',
        severity: 'High',
        endpoint: 'https://shop.example.test/api/v1/orders/42',
        template_id: 'artex:bola',
        verified: 1,
        technical_assessment: 'confirmed',
        reporting_disposition: 'eligible',
        raw_proof: JSON.stringify({ description: 'User B retrieved User A order JSON.' }),
      },
      {
        id: 102,
        title: 'Missing CSRF Token on Logout',
        severity: 'Med',
        endpoint: 'https://shop.example.test/logout',
        template_id: 'script:csrf-token-absent',
        verified: 1,
        technical_assessment: 'confirmed',
        reporting_disposition: 'eligible',
        raw_proof: JSON.stringify({ description: 'Logout endpoint lacks anti-CSRF token.' }),
      },
    ],
  };

  const programWithExcl = {
    name: 'Shop Bug Bounty',
    exclusions: [{ id: 'csrf', label: 'Logout CSRF' }],
  };

  for (const plat of ['yeswehack', 'hackerone', 'bugcrowd', 'intigriti']) {
    const md = writeupExport.renderMarkdown(sampleReport, { program: programWithExcl, platform: plat });
    check(`renders ${plat} platform preset with CWE, CVSS 3.1 & exclusion warning`,
      md.includes('**Platform Preset:**')
      && md.includes('CWE-639')
      && md.includes('CVSS:3.1/')
      && md.includes('PRE-EXPORT EXCLUSION WARNING'),
    );
  }

  const exclCheck = reportPresets.checkProgramExclusions(sampleReport.findings, programWithExcl);
  check('pre-export exclusion gate flags excluded CSRF finding cleanly',
    !exclCheck.ok
    && exclCheck.violations.length === 1
    && exclCheck.violations[0].findingId === 102
    && exclCheck.violations[0].matchedExclusion === 'csrf',
  );

  /* -------------------------------- 4. Live HTTP /api/report/cvss test */
  const port = 40500 + Math.floor(Math.random() * 400);
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      NEXUS_DB_PATH: DB,
      NEXUS_LOG_DIR: LOGS,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    await waitHealth(port);
    const cvssRes = await reqJson(port, '/api/report/cvss?vector=CVSS%3A3.1%2FAV%3AN%2FAC%3AL%2FPR%3AN%2FUI%3AR%2FS%3AC%2FC%3AL%2FI%3AL%2FA%3AN');
    check('GET /api/report/cvss computes exact 6.1 Medium score',
      cvssRes.status === 200 && cvssRes.json?.ok === true && cvssRes.json?.score === 6.1 && cvssRes.json?.rating === 'Medium',
    );
  } finally {
    try { child.kill(); } catch (_) {}
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
  }

  console.log(`\nReport presets & CVSS 3.1: ${passed} passed, ${failures.length} failed.`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
