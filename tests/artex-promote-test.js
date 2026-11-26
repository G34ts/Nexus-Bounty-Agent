'use strict';

/**
 * NEXUS-BOUNTY :: Phase 2 One-Click ARTEX -> Nexus Proof Lab Promotion tests
 * ---------------------------------------------------------------------------
 * Offline verification (local 127.0.0.1 stub servers only, zero external traffic):
 *   1. Unit tests for lib/artex-promote.js (severity map, traffic secret scrubbing,
 *      planPromotion conflict/existing/create).
 *   2. POST .../promote enforces X-Nexus-Token (401 without token).
 *   3. Promoted finding is ALWAYS stored unreviewed / not_assessed and fails
 *      proofGate.isReportable() (epistemic authority remains in Nexus).
 *   4. Re-promoting the same finding is idempotent (HTTP 200, created: false).
 *   5. Promoting a finding that matches a Nexus `refuted` row returns 409
 *      CONFLICT_REFUTED with the prior Nexus ID; explicit forceConflict creates
 *      an unreviewed candidate tagged conflictOverride: true.
 *   6. Promoting a private/metadata CIDR or .gov out-of-scope URL returns 403
 *      OUT_OF_SCOPE without creating any DB row.
 *   7. Bound traffic headers/cookies/tokens are scrubbed via lib/redact.js.
 *
 * Run: node tests/artex-promote-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-artex-promote-'));
const DB = path.join(TMP, 'promote.db');
const LOGS = path.join(TMP, 'logs');
const LINKS = path.join(TMP, 'artex-links.json');
const SCOPE_FILE = path.join(TMP, 'scope-targets.json');
fs.mkdirSync(LOGS, { recursive: true });

process.env.NEXUS_DB_PATH = DB;
process.env.NEXUS_LOG_DIR = LOGS;
process.env.NEXUS_ARTEX_LINKS = LINKS;
process.env.NEXUS_SCOPE_TARGETS = SCOPE_FILE;

const artexPromote = require('../lib/artex-promote');
const proofGate = require('../lib/proof-gate');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

function reqJson(port, method, pathname, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const payload = typeof body === 'string' ? body : (body === undefined ? null : JSON.stringify(body));
    const hdrs = { ...headers };
    if (payload !== null) {
      if (!hdrs['content-type']) hdrs['content-type'] = 'application/json';
      hdrs['content-length'] = Buffer.byteLength(payload);
    }
    const req = http.request({ host: '127.0.0.1', port, path: pathname, method, headers: hdrs }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => {
        let json = null;
        try { json = JSON.parse(text); } catch (_) { json = null; }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function waitHealth(port) {
  return new Promise((resolve, reject) => {
    let n = 0;
    const tick = () => {
      n += 1;
      reqJson(port, 'GET', '/api/health').then((r) => {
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
  /* -------------------------------------------- 1. Unit tests */
  check('mapArtexSeverity maps critical/high/medium/low/info',
    artexPromote.mapArtexSeverity('critical') === 'Critical'
    && artexPromote.mapArtexSeverity('HIGH') === 'High'
    && artexPromote.mapArtexSeverity('medium') === 'Med'
    && artexPromote.mapArtexSeverity('low') === 'Low'
    && artexPromote.mapArtexSeverity('unknown') === 'Info',
  );

  const unitDraft = artexPromote.extractReplayDraft({
    traffic: [{
      request: {
        method: 'POST',
        url: 'https://api.example.com/v1/orders/42',
        headers: {
          Cookie: 'session=TOPSECRET_COOKIE_VALUE',
          Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.sig',
          'Content-Type': 'application/json',
        },
        body: '{"orderId":42,"token":"Bearer supersecret123"}',
      },
      response: { status: 200 },
    }],
  }, {});
  check('extractReplayDraft redacts Cookie, Authorization, and body bearer tokens',
    unitDraft.method === 'POST'
    && unitDraft.headers.Cookie === '[REDACTED]'
    && unitDraft.headers.Authorization === '[REDACTED]'
    && unitDraft.headers['Content-Type'] === 'application/json'
    && !JSON.stringify(unitDraft).includes('TOPSECRET_COOKIE_VALUE')
    && !JSON.stringify(unitDraft).includes('secretpayload'),
  );

  const refutedPlan = artexPromote.planPromotion({
    nexusFindings: [{
      id: 7,
      endpoint: 'https://api.example.com/v1/orders/42',
      template_id: 'script:idor',
      technical_assessment: 'refuted',
      review_reason: 'Public catalog item, not user-owned',
    }],
    artexFinding: {
      id: '353',
      endpoint: 'https://api.example.com/v1/orders/42',
      vulnclass: 'idor',
    },
  });
  check('planPromotion returns conflict when matching a refuted Nexus finding',
    refutedPlan.action === 'conflict' && refutedPlan.conflictingFinding.id === 7,
  );

  const overridePlan = artexPromote.planPromotion({
    nexusFindings: [{
      id: 7,
      endpoint: 'https://api.example.com/v1/orders/42',
      template_id: 'script:idor',
      technical_assessment: 'refuted',
    }],
    artexFinding: {
      id: '353',
      endpoint: 'https://api.example.com/v1/orders/42',
      vulnclass: 'idor',
    },
    forceConflict: true,
  });
  check('planPromotion permits explicit forceConflict override tagged conflictOverride',
    overridePlan.action === 'create' && overridePlan.conflictOverride === true,
  );

  /* -------------------------------------------- 2. Live HTTP tests */
  const ARTEX_FINDINGS = {
    353: {
      id: 353,
      name: 'Cross-Tenant Order Read (BOLA)',
      vulnclass: 'bola',
      severity: 'high',
      status: 'open',
      verification_status: 'verified',
      poe_level: 3,
      endpoint: 'https://app.target-lab.test/api/v1/orders/991',
      summary: 'User B retrieved User A order JSON without ownership check.',
      evidence: JSON.stringify({ poc: 'GET https://app.target-lab.test/api/v1/orders/991 HTTP/1.1\nCookie: sid=LEAK_ME_NOT' }),
    },
    364: {
      id: 364,
      name: 'Reflected XSS on Search',
      vulnclass: 'xss',
      severity: 'medium',
      status: 'open',
      endpoint: 'https://app.target-lab.test/search?q=test',
      summary: 'Candidate XSS',
    },
    901: {
      id: 901,
      name: 'Cloud Metadata SSRF',
      vulnclass: 'ssrf',
      severity: 'critical',
      status: 'open',
      endpoint: 'http://169.254.169.254/latest/meta-data/',
      summary: 'Internal metadata endpoint',
    },
    902: {
      id: 902,
      name: 'Gov Out-of-Scope Finding',
      vulnclass: 'idor',
      severity: 'high',
      status: 'open',
      endpoint: 'https://portal.agency.gov/admin',
      summary: 'Out of scope .gov host',
    },
  };

  const ARTEX_TRAFFIC = {
    353: {
      traffic: [{
        request: {
          method: 'GET',
          url: 'https://app.target-lab.test/api/v1/orders/991',
          headers: {
            Cookie: 'session=ARTEX_LIVE_COOKIE_999',
            Authorization: 'Bearer ARTEX_LIVE_JWT_SECRET_TOKEN',
            Accept: 'application/json',
          },
          body: '',
        },
        response: {
          status: 200,
          headers: { 'Content-Type': 'application/json', 'Set-Cookie': 'sid=RESP_COOKIE_SECRET' },
          body: '{"orderId":991,"owner":"victim@target-lab.test"}',
        },
      }],
    },
  };

  const fakeArtex = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'GET' && u.pathname === '/api/exploration/findings') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ findings: Object.values(ARTEX_FINDINGS) }));
    }
    const mTraffic = u.pathname.match(/^\/api\/exploration\/findings\/(\d+)\/traffic$/);
    if (req.method === 'GET' && mTraffic) {
      const t = ARTEX_TRAFFIC[mTraffic[1]];
      if (!t) {
        res.writeHead(404, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ error: 'no traffic' }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify(t));
    }
    const mDetail = u.pathname.match(/^\/api\/exploration\/findings\/(\d+)$/);
    if (req.method === 'GET' && mDetail) {
      const f = ARTEX_FINDINGS[mDetail[1]];
      if (!f) {
        res.writeHead(404, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ error: 'not found' }));
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ finding: f }));
    }
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'not found' }));
  });

  await new Promise((r) => fakeArtex.listen(0, '127.0.0.1', r));
  const artexPort = fakeArtex.address().port;

  /* Seed a refuted Nexus finding on https://app.target-lab.test/search + xss BEFORE starting server */
  const store = require('../database/db');
  const target = store.createTarget({ apexDomain: 'target-lab.test' });
  const refutedSeed = store.addFinding({
    targetId: target.id,
    severity: 'Med',
    title: 'Prior Refuted XSS',
    endpoint: 'https://app.target-lab.test/search',
    verified: false,
    templateId: 'script:xss',
    rawProof: 'Prior test showed HTML-encoded output.',
  });
  store.setReview(refutedSeed.id, {
    technical_assessment: 'refuted',
    reporting_disposition: 'excluded',
    reason: 'Properly HTML-encoded in response',
    reviewer: 'operator',
  });

  const TOKEN = 'promote-test-token-777';
  const nexusPort = 39700 + Math.floor(Math.random() * 500);
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(nexusPort),
      NEXUS_API_TOKEN: TOKEN,
      NEXUS_DB_PATH: DB,
      NEXUS_LOG_DIR: LOGS,
      NEXUS_ARTEX_LINKS: LINKS,
      NEXUS_SCOPE_TARGETS: SCOPE_FILE,
      ARTEX_URL: `http://127.0.0.1:${artexPort}`,
      ARTEX_TOKEN: 'fake-artex-jwt',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    await waitHealth(nexusPort);
    const authHdr = { 'X-Nexus-Token': TOKEN };

    const unauth = await reqJson(nexusPort, 'POST', '/api/artex/tasks/14/findings/353/promote', {});
    check('POST .../promote enforces X-Nexus-Token (401)', unauth.status === 401, `HTTP ${unauth.status}`);

    const listRes = await reqJson(nexusPort, 'GET', '/api/artex/tasks/14/findings', undefined, authHdr);
    check('GET /api/artex/tasks/14/findings returns sanitized findings list',
      listRes.status === 200 && listRes.json?.ok && listRes.json.count === 4,
    );

    const trafRes = await reqJson(nexusPort, 'GET', '/api/artex/tasks/14/findings/353/traffic', undefined, authHdr);
    check('GET .../traffic returns scrubbed exchanges without leaking cookies/JWT',
      trafRes.status === 200
      && trafRes.json?.available === true
      && !trafRes.text.includes('ARTEX_LIVE_COOKIE_999')
      && !trafRes.text.includes('ARTEX_LIVE_JWT_SECRET_TOKEN')
      && !trafRes.text.includes('RESP_COOKIE_SECRET'),
    );

    const promoted = await reqJson(nexusPort, 'POST', '/api/artex/tasks/14/findings/353/promote', {}, authHdr);
    const pf = promoted.json?.finding || {};
    const reportable = proofGate.isReportable(pf);
    check('POST .../promote creates unreviewed, non-reportable Nexus candidate (HTTP 201)',
      promoted.status === 201
      && promoted.json?.ok === true
      && promoted.json?.created === true
      && pf.technical_assessment === 'unreviewed'
      && pf.reporting_disposition === 'not_assessed'
      && !pf.verified
      && reportable === false
      && !promoted.text.includes('ARTEX_LIVE_COOKIE_999')
      && !promoted.text.includes('ARTEX_LIVE_JWT_SECRET_TOKEN'),
      `id=${pf.id} assessment=${pf.technical_assessment} reportable=${reportable}`,
    );

    const second = await reqJson(nexusPort, 'POST', '/api/artex/tasks/14/findings/353/promote', {}, authHdr);
    check('Re-promoting same finding is idempotent (HTTP 200, created: false, same id)',
      second.status === 200
      && second.json?.ok === true
      && second.json?.created === false
      && second.json?.finding?.id === pf.id,
      `first=${pf.id} second=${second.json?.finding?.id}`,
    );

    const conflict = await reqJson(nexusPort, 'POST', '/api/artex/tasks/14/findings/364/promote', {}, authHdr);
    check('Promoting finding matching refuted Nexus row returns 409 CONFLICT_REFUTED',
      conflict.status === 409
      && conflict.json?.error === 'CONFLICT_REFUTED'
      && conflict.json?.conflictingFinding?.id === refutedSeed.id,
      `HTTP ${conflict.status} conflictId=${conflict.json?.conflictingFinding?.id}`,
    );

    const forced = await reqJson(nexusPort, 'POST', '/api/artex/tasks/14/findings/364/promote', { forceConflict: true }, authHdr);
    const ff = forced.json?.finding || {};
    const forcedProof = ff.raw_proof ? JSON.parse(ff.raw_proof) : {};
    check('Explicit forceConflict creates unreviewed candidate tagged conflictOverride: true',
      forced.status === 201
      && forced.json?.created === true
      && ff.technical_assessment === 'unreviewed'
      && proofGate.isReportable(ff) === false
      && forcedProof.conflictOverride === true
      && forcedProof.conflictingFindingId === refutedSeed.id,
    );

    const ssrfBlock = await reqJson(nexusPort, 'POST', '/api/artex/tasks/14/findings/901/promote', {}, authHdr);
    check('Promoting private/metadata CIDR URL is rejected with 403 OUT_OF_SCOPE',
      ssrfBlock.status === 403 && ssrfBlock.json?.error === 'OUT_OF_SCOPE',
      `HTTP ${ssrfBlock.status} ${ssrfBlock.json?.error || ''}`,
    );

    const govBlock = await reqJson(nexusPort, 'POST', '/api/artex/tasks/14/findings/902/promote', {}, authHdr);
    check('Promoting out-of-scope .gov URL is rejected with 403 OUT_OF_SCOPE',
      govBlock.status === 403 && govBlock.json?.error === 'OUT_OF_SCOPE',
      `HTTP ${govBlock.status} ${govBlock.json?.error || ''}`,
    );
  } finally {
    try { child.kill(); } catch (_) {}
    try { fakeArtex.close(); } catch (_) {}
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
  }

  console.log(`\nARTEX -> Proof Lab promotion: ${passed} passed, ${failures.length} failed.`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
