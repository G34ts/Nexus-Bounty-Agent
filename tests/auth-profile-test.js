'use strict';

/**
 * Authenticated scan profiles.
 *
 * Two things are protected: the secret never leaves the module, and an expired
 * session is never silently treated as valid. A scan that quietly goes
 * anonymous reports "no signal" for classes it stopped testing, which is the
 * exact false negative this feature exists to prevent.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-auth-'));
/* Point the module at a throwaway file before it is required. */
const auth = require('../lib/auth-profile');
const REAL_FILE = auth.FILE;
const TEST_FILE = path.join(TMP, 'auth-profiles.json');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* Redirect storage by copying the real file aside and swapping the path. */
const origRead = fs.readFileSync;
const origWrite = fs.writeFileSync;
const origMkdir = fs.mkdirSync;
fs.readFileSync = function (p, ...rest) { return origRead.call(fs, p === REAL_FILE ? TEST_FILE : p, ...rest); };
fs.writeFileSync = function (p, ...rest) { return origWrite.call(fs, p === REAL_FILE ? TEST_FILE : p, ...rest); };

const SECRET = 'sup3r-s3cret-do-not-leak';

(async () => {
  try {
    /* ---- create ---- */
    const saved = auth.put({
      name: 'lab', loginUrl: 'https://app.nexus.test/login', username: 'alice',
      password: SECRET, verifyUrl: 'https://app.nexus.test/api/me',
    });
    check('a profile is created', saved.name === 'lab' && saved.host === 'app.nexus.test');
    check('the describe shape reports hasSecret, not the secret',
      saved.hasSecret === true && !JSON.stringify(saved).includes(SECRET), JSON.stringify(saved));
    check('list never exposes the password', !JSON.stringify(auth.list()).includes(SECRET));
    check('the stored file does contain it (it must, to log in)',
      origRead.call(fs, TEST_FILE, 'utf8').includes(SECRET));

    /* ---- validation ---- */
    let threw = null;
    try { auth.put({ name: 'bad name!', loginUrl: 'https://x.test/l', username: 'a', password: 'b' }); } catch (e) { threw = e; }
    check('an invalid name is rejected', threw?.code === 'INVALID_NAME');
    threw = null;
    try { auth.put({ name: 'ok', loginUrl: 'not-a-url', username: 'a', password: 'b' }); } catch (e) { threw = e; }
    check('a relative loginUrl is rejected', threw?.code === 'INVALID_LOGIN_URL');
    threw = null;
    try { auth.put({ name: 'ok', loginUrl: 'https://x.test/l', username: 'a' }); } catch (e) { threw = e; }
    check('a missing password is rejected', threw?.code === 'NO_PASSWORD');

    /* ---- verify: the states that matter ---- */
    const profile = auth.get('lab');
    const v = async (res) => auth.verify(profile, { http: async () => res });

    check('no verifyUrl is unknown, never valid',
      (await auth.verify({ name: 'x' }, { http: async () => ({ ok: true, status: 200 }) })).state === 'unknown');
    check('a 401 means expired', (await v({ ok: true, status: 401 })).state === 'expired');
    check('a redirect to login means expired',
      (await v({ ok: true, status: 302, location: '/login?next=/me' })).state === 'expired');
    check('a 200 rendering a login form means expired',
      (await v({ ok: true, status: 200, body: '<form action="/login"><input name="password"></form>' })).state === 'expired');
    check('a 200 with account data means valid',
      (await v({ ok: true, status: 200, body: '{"id":1,"email":"a@b.c"}' })).state === 'valid');
    check('a transport failure is unknown, not expired',
      (await v({ ok: false, error: 'ECONNRESET' })).state === 'unknown');

    const patterned = { ...profile, successPattern: '"role"\\s*:\\s*"user"' };
    check('a success pattern that matches means valid',
      (await auth.verify(patterned, { http: async () => ({ ok: true, status: 200, body: '{"role":"user"}' }) })).state === 'valid');
    check('a success pattern that is absent means expired',
      (await auth.verify(patterned, { http: async () => ({ ok: true, status: 200, body: '{"ok":true}' }) })).state === 'expired');

    /* ---- re-auth wrapper ---- */
    let calls = 0;
    let logins = 0;
    const flaky = async () => { calls += 1; return calls === 1 ? { ok: true, status: 401 } : { ok: true, status: 200, body: 'ok' }; };
    const wrapped = auth.withReauth({
      http: flaky, profile, login: async () => { logins += 1; return { ok: true, cookies: [1, 2] }; },
    });
    const first = await wrapped('https://app.nexus.test/api/me');
    check('a 401 triggers one re-auth and a retry', first.status === 200 && logins === 1 && calls === 2, `status=${first.status} logins=${logins}`);

    /* bounded: a permanently-401 endpoint must not loop */
    let alwaysCalls = 0; let alwaysLogins = 0; let expiredEvents = 0;
    const dead = auth.withReauth({
      http: async () => { alwaysCalls += 1; return { ok: true, status: 401 }; },
      profile,
      login: async () => { alwaysLogins += 1; return { ok: false }; },
      onExpire: () => { expiredEvents += 1; },
    });
    await dead('https://app.nexus.test/a');
    await dead('https://app.nexus.test/b');
    await dead('https://app.nexus.test/c');
    check('a failed re-auth is attempted at most once', alwaysLogins === 1, `logins=${alwaysLogins}`);
    check('the scan is told it went anonymous', expiredEvents === 1, `events=${expiredEvents}`);
    check('the original response is returned, not a fabricated success', alwaysCalls === 3);

    let renewEvents = 0;
    let n = 0;
    const renewing = auth.withReauth({
      http: async () => { n += 1; return n === 1 ? { ok: true, status: 403 } : { ok: true, status: 200 }; },
      profile, login: async () => ({ ok: true, cookies: [1] }), onRenew: () => { renewEvents += 1; },
    });
    await renewing('https://app.nexus.test/x');
    check('a successful renewal is reported', renewEvents === 1);

    /* ---- noteUse never records the secret ---- */
    auth.noteUse('lab', { ok: true, signedIn: true });
    check('noteUse records the outcome only', !origRead.call(fs, TEST_FILE, 'utf8').split('"lastResult"')[1].includes(SECRET));

    /* ---- removal ---- */
    check('removal works', auth.remove('lab') === true && auth.get('lab') === null);
    check('removing an unknown profile is false', auth.remove('nope') === false);

    /* ---- wiring ---- */
    const serverSrc = origRead.call(fs, path.join(ROOT, 'server.js'), 'utf8');
    check('the scan accepts authProfile', /options\.authProfile = body\.authProfile/.test(serverSrc));
    check('the scan resolves the profile into credentials', /authProfile\.get\(options\.authProfile\)/.test(serverSrc));
    check('explicit credentials still win over a profile', /options\.credentials \|\| null/.test(serverSrc));
    check('profile routes exist', /app\.put\('\/api\/auth\/profiles\/:name'/.test(serverSrc));
    const ignore = origRead.call(fs, path.join(ROOT, '.gitignore'), 'utf8');
    check('the profile file is gitignored', /config\/auth-profiles\.json/.test(ignore));
  } catch (err) {
    failures.push(`harness: ${err.message}`);
    console.log(`  FAIL  harness: ${err.message}`);
  } finally {
    fs.readFileSync = origRead;
    fs.writeFileSync = origWrite;
    fs.mkdirSync = origMkdir;
    fs.rmSync(TMP, { recursive: true, force: true });
  }

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})();