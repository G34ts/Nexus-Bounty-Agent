'use strict';

/**
 * NEXUS-BOUNTY :: browser launcher proxy wiring
 * ---------------------------------------------------------------------------
 * The browser is a request source like any other: a scan with a proxy must not
 * open the one page that solves a challenge from the operator's own address.
 * Two places have to agree for that to hold:
 *
 *   1. `lib/browser.launch({ proxy })` must pass `{ server }` to Playwright;
 *   2. every browserSession caller must hand the scan proxy in. The form-login
 *      call in server.js used to omit it while harvest() passed it, so a
 *      credentialed proxied scan logged in direct.
 *
 * Playwright is replaced in the module cache with a recorder, so this test
 * proves the wiring without launching a browser and without network.
 *
 * Run: node tests/browser-proxy-test.js
 */

const fs = require('node:fs');
const path = require('node:path');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* --------------------------------------------------- fake playwright */
const launched = [];
const fakePage = {
  goto: async () => ({ status: () => 200 }),
  locator: () => ({
    first: () => ({ count: async () => 0 }),
    count: async () => 0,
  }),
  waitForTimeout: async () => {},
  waitForLoadState: async () => {},
  title: async () => 'ok',
  evaluate: async () => 'test-agent',
  url: () => 'http://127.0.0.1/',
  content: async () => '<html></html>',
};
const fakeContext = {
  newPage: async () => fakePage,
  cookies: async () => [],
};
const fakeBrowser = {
  newContext: async () => fakeContext,
  close: async () => {},
};
const fakePlaywright = {
  chromium: {
    launch: async (opts) => {
      launched.push(opts);
      return fakeBrowser;
    },
  },
};

const pwPath = require.resolve('playwright');
require.cache[pwPath] = {
  id: pwPath,
  filename: pwPath,
  loaded: true,
  exports: fakePlaywright,
  children: [],
  paths: [],
};

const launcher = require('../lib/browser');
const browserSession = require('../lib/browser-session');

(async () => {
  /* ------------------------------------------- launcher option mapping */
  launched.length = 0;
  await launcher.launch({ proxy: 'socks5://127.0.0.1:1080' });
  check('the launcher passes the proxy to Playwright',
    launched[0] && launched[0].proxy && launched[0].proxy.server === 'socks5://127.0.0.1:1080',
    JSON.stringify(launched[0] && launched[0].proxy));
  check('the browser stays headless', launched[0] && launched[0].headless === true);

  launched.length = 0;
  await launcher.launch({});
  check('a run without a proxy does not invent one',
    launched[0] && launched[0].proxy === undefined, JSON.stringify(launched[0] && launched[0].proxy));

  /* ------------------------------------- login forwards the scan proxy */
  launched.length = 0;
  const login = await browserSession.login('http://127.0.0.1/login', 'operator', 'secret', { proxy: 'socks5://127.0.0.1:1081' });
  check('the form login carries the proxy into the launch',
    launched[0] && launched[0].proxy && launched[0].proxy.server === 'socks5://127.0.0.1:1081',
    JSON.stringify(launched[0] && launched[0].proxy));
  check('the login proceeds past launch (no password field fixture)',
    login && login.code === 'NO_LOGIN_FORM', String(login && login.code));

  /* ------------------------------------------- the server call site pin */
  /* This call lives inside the scan closure: exercising it needs a full scan
     against a login form. A source assertion is the cheap way to keep the
     argument from being dropped again. */
  const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'server.js'), 'utf8');
  check('the scan login call passes options.proxy',
    /browserSession\.login\(loginUrl,[^;]*\{ proxy: options\.proxy \}/.test(serverSrc));
  check('the scan harvest calls pass options.proxy',
    (serverSrc.match(/browserSession\.harvest\(bootHost, \{ proxy: options\.proxy \}\)/g) || []).length >= 2,
    `${(serverSrc.match(/browserSession\.harvest\(bootHost, \{ proxy: options\.proxy \}\)/g) || []).length} call(s)`);

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  process.exit(failures.length ? 1 : 0);
})().catch((err) => {
  console.error(err.stack || err.message);
  process.exit(1);
});
