'use strict';

/**
 * NEXUS-BOUNTY :: Phase 1 Private Egress Profiles & Auth-Traffic OPSEC Guard tests
 * ---------------------------------------------------------------------------
 * Offline verification (local 127.0.0.1 stub servers only, zero external traffic):
 *   1. lib/egress-profiles.js validates schemes, hosts, ports, authEnv grammar,
 *      rejects inline credentials, and resolves authEnv in memory without leaking.
 *   2. hasAuthenticatedTraffic() flags Cookie, Authorization, roles, and browserSession.
 *   3. REST CRUD enforces X-Nexus-Token and never leaks secret env values.
 *   4. POST /api/scan/start & POST /api/scripts/run return 422 PUBLIC_PROXY_AUTH_BLOCKED
 *      when proxyMode === 'auto' is combined with authenticated traffic, while
 *      allowing proxyMode === 'profile' with a valid private profile.
 *   5. POST /api/artex/proxy/sync { mode: 'profile', profileId } pushes the resolved
 *      private proxy to ARTEX PUT /api/settings, disables auto-rotation, reports
 *      egressClass: 'private', and never leaks credentials in GET/POST responses.
 *
 * Run: node tests/egress-profiles-test.js
 */

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-egress-profiles-'));
const DB = path.join(TMP, 'egress.db');
const LOGS = path.join(TMP, 'logs');
const LINKS = path.join(TMP, 'artex-links.json');
const PROFILES_FILE = path.join(TMP, 'egress-profiles.json');
fs.mkdirSync(LOGS, { recursive: true });

process.env.NEXUS_EGRESS_PROFILES = PROFILES_FILE;
process.env.NEXUS_EGRESS_TEST_AUTH = 'opuser:s3cr3tP4ss!';

const egressProfiles = require('../lib/egress-profiles');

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
  /* -------------------------------- 1. Pure lib/egress-profiles.js checks */
  const inlineBad = egressProfiles.save({ name: 'Bad inline', url: 'socks5://alice:secret@127.0.0.1:1080' });
  check('rejects inline credentials in URL', !inlineBad.ok && inlineBad.error === 'INLINE_CREDENTIALS_FORBIDDEN', inlineBad.error);

  const schemeBad = egressProfiles.save({ name: 'Bad scheme', url: 'ftp://127.0.0.1:21' });
  check('rejects disallowed scheme', !schemeBad.ok && schemeBad.error === 'BAD_SCHEME', schemeBad.error);

  const envBad = egressProfiles.save({ name: 'Bad env', url: 'socks5://127.0.0.1:1080', authEnv: 'lowercase_bad' });
  check('rejects malformed authEnv name', !envBad.ok && envBad.error === 'BAD_AUTH_ENV', envBad.error);

  const saved = egressProfiles.save({
    name: 'SG WireGuard SOCKS5',
    url: 'socks5://127.0.0.1:1080',
    authEnv: 'NEXUS_EGRESS_TEST_AUTH',
    notes: 'Local tunnel',
  });
  check('saves valid loopback SOCKS5 profile with authEnv', saved.ok && saved.profile.hasAuth === true && saved.profile.displayUrl === 'socks5://127.0.0.1:1080');

  const rawDisk = fs.readFileSync(PROFILES_FILE, 'utf8');
  check('never persists authEnv secret value to disk', !rawDisk.includes('s3cr3tP4ss!') && rawDisk.includes('NEXUS_EGRESS_TEST_AUTH'));

  const resolved = egressProfiles.resolveProxyUrl(saved.profile.id);
  check('resolveProxyUrl injects authEnv credentials in memory only',
    resolved.ok
    && resolved.proxyUrl === 'socks5://opuser:s3cr3tP4ss!@127.0.0.1:1080'
    && resolved.displayUrl === 'socks5://127.0.0.1:1080',
  );

  check('hasAuthenticatedTraffic detects Cookie header', egressProfiles.hasAuthenticatedTraffic({ headers: ['Cookie: sid=123'] }) === true);
  check('hasAuthenticatedTraffic detects Authorization header', egressProfiles.hasAuthenticatedTraffic({ headers: ['Authorization: Bearer tok'] }) === true);
  check('hasAuthenticatedTraffic detects roles object', egressProfiles.hasAuthenticatedTraffic({ roles: { userA: { cookie: 'a=1' } } }) === true);
  check('hasAuthenticatedTraffic detects browserSession', egressProfiles.hasAuthenticatedTraffic({ browserSession: true }) === true);
  check('hasAuthenticatedTraffic is false for plain recon options', egressProfiles.hasAuthenticatedTraffic({ headers: ['X-Custom: 1'], proxyMode: 'auto' }) === false);

  /* Clean temp profile before live HTTP test so HTTP CRUD creates its own */
  egressProfiles.remove(saved.profile.id);

  /* ------------------------------ 2. Fake ARTEX + live Nexus server tests */
  const artexSettingsLog = [];
  let artexGlobalProxy = '';
  const fakeArtex = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      let json = null;
      try { json = body ? JSON.parse(body) : null; } catch (_) { json = null; }
      if (req.method === 'GET' && req.url === '/api/settings') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ global_proxy_set: Boolean(artexGlobalProxy), noise_profile: 'balanced' }));
      }
      if (req.method === 'PUT' && req.url === '/api/settings') {
        artexSettingsLog.push(json);
        if (json && typeof json.global_proxy === 'string') artexGlobalProxy = json.global_proxy;
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, global_proxy_set: Boolean(artexGlobalProxy) }));
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'not found' }));
    });
  });

  await new Promise((r) => fakeArtex.listen(0, '127.0.0.1', r));
  const artexPort = fakeArtex.address().port;

  const TOKEN = 'egress-test-token-999';
  const nexusPort = 39200 + Math.floor(Math.random() * 500);
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(nexusPort),
      NEXUS_API_TOKEN: TOKEN,
      NEXUS_DB_PATH: DB,
      NEXUS_LOG_DIR: LOGS,
      NEXUS_ARTEX_LINKS: LINKS,
      NEXUS_EGRESS_PROFILES: PROFILES_FILE,
      NEXUS_EGRESS_TEST_AUTH: 'opuser:s3cr3tP4ss!',
      ARTEX_URL: `http://127.0.0.1:${artexPort}`,
      ARTEX_TOKEN: 'fake-artex-jwt',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  try {
    await waitHealth(nexusPort);
    const authHdr = { 'X-Nexus-Token': TOKEN };

    const unauth = await reqJson(nexusPort, 'POST', '/api/egress/profiles', { name: 'No auth', url: 'socks5://127.0.0.1:1080' });
    check('POST /api/egress/profiles enforces X-Nexus-Token', unauth.status === 401, `HTTP ${unauth.status}`);

    const created = await reqJson(nexusPort, 'POST', '/api/egress/profiles', {
      name: 'SG Tunnel',
      url: 'socks5://127.0.0.1:1080',
      authEnv: 'NEXUS_EGRESS_TEST_AUTH',
    }, authHdr);
    check('POST /api/egress/profiles creates profile (HTTP 201)', created.status === 201 && created.json?.ok && created.json.profile.hasAuth === true);
    const pid = created.json.profile.id;

    const listed = await reqJson(nexusPort, 'GET', '/api/egress/profiles');
    check('GET /api/egress/profiles lists profile without leaking credentials',
      listed.status === 200
      && listed.json?.profiles?.length === 1
      && !listed.text.includes('s3cr3tP4ss!'),
    );

    const blockedCookie = await reqJson(nexusPort, 'POST', '/api/scan/start', {
      targetId: 999999,
      options: {
        proxyMode: 'auto',
        headers: ['Cookie: session=supersecret'],
      },
    }, authHdr);
    check('POST /api/scan/start rejects proxyMode=auto + Cookie with 422 PUBLIC_PROXY_AUTH_BLOCKED',
      blockedCookie.status === 422 && blockedCookie.json?.error === 'PUBLIC_PROXY_AUTH_BLOCKED',
      `HTTP ${blockedCookie.status} ${blockedCookie.json?.error || ''}`,
    );

    const blockedRoles = await reqJson(nexusPort, 'POST', '/api/scan/start', {
      targetId: 999999,
      options: {
        proxyMode: 'auto',
        roles: { userA: { cookie: 'sid=aaa' } },
      },
    }, authHdr);
    check('POST /api/scan/start rejects proxyMode=auto + roles with 422 PUBLIC_PROXY_AUTH_BLOCKED',
      blockedRoles.status === 422 && blockedRoles.json?.error === 'PUBLIC_PROXY_AUTH_BLOCKED',
      `HTTP ${blockedRoles.status} ${blockedRoles.json?.error || ''}`,
    );

    const allowedPrivate = await reqJson(nexusPort, 'POST', '/api/scan/start', {
      targetId: 999999,
      options: {
        proxyMode: 'profile',
        proxyProfileId: pid,
        headers: ['Cookie: session=supersecret'],
      },
    }, authHdr);
    check('POST /api/scan/start allows proxyMode=profile + Cookie past OPSEC guard',
      allowedPrivate.status === 404 && allowedPrivate.json?.error === 'TARGET_NOT_FOUND',
      `HTTP ${allowedPrivate.status} ${allowedPrivate.json?.error || ''}`,
    );

    const synced = await reqJson(nexusPort, 'POST', '/api/artex/proxy/sync', {
      mode: 'profile',
      profileId: pid,
      skipCheck: true,
    }, authHdr);
    check('POST /api/artex/proxy/sync mode=profile pushes resolved private proxy to ARTEX & sets egressClass=private',
      synced.status === 200
      && synced.json?.ok === true
      && synced.json?.egressClass === 'private'
      && synced.json?.state?.autoRotate === false
      && artexGlobalProxy === 'socks5://opuser:s3cr3tP4ss!@127.0.0.1:1080'
      && !synced.text.includes('s3cr3tP4ss!'),
      `status=${synced.status} class=${synced.json?.egressClass}`,
    );

    const proxyGet = await reqJson(nexusPort, 'GET', '/api/artex/proxy', undefined, authHdr);
    check('GET /api/artex/proxy reports egressClass=private and profiles without leaking credentials',
      proxyGet.status === 200
      && proxyGet.json?.egressClass === 'private'
      && proxyGet.json?.state?.profileId === pid
      && Array.isArray(proxyGet.json?.profiles) && proxyGet.json.profiles.length === 1
      && !proxyGet.text.includes('s3cr3tP4ss!'),
    );

    const del = await reqJson(nexusPort, 'DELETE', `/api/egress/profiles/${encodeURIComponent(pid)}`, undefined, authHdr);
    check('DELETE /api/egress/profiles/:id removes profile', del.status === 200 && del.json?.ok === true);
  } finally {
    try { child.kill(); } catch (_) {}
    try { fakeArtex.close(); } catch (_) {}
    try { fs.rmSync(TMP, { recursive: true, force: true }); } catch (_) {}
  }

  console.log(`\nEgress profiles & OPSEC guard: ${passed} passed, ${failures.length} failed.`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
