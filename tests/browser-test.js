'use strict';

/**
 * Browser launcher.
 *
 * The bug this prevents: Playwright pins a Chromium build number, so a machine
 * with an older download (or none) fails every browser-backed feature with
 *
 *   Executable doesn't exist at …chromium_headless_shell-1255/…
 *
 * even though a perfectly good Chrome or Edge is installed at the OS level. Two
 * modules each rolled their own launch chain, which is how one of them stayed
 * broken while the other worked.
 *
 * The assertions here are about the CHAIN, not about any one browser: a missing
 * candidate must be skipped without spending a launch attempt, and the failure
 * message must name what to do.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const browser = require('../lib/browser');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}  ${detail}`); }
}

(async () => {
  console.log('\ncandidate chain');

  const list = browser.candidates();
  check('there is more than one candidate', list.length > 1, `${list.length}`);
  check('the list has no duplicates', new Set(list).size === list.length);
  check('the bundled build is last', list[list.length - 1] === '',
    `last=${JSON.stringify(list[list.length - 1])}`);
  check('a system browser is preferred over the bundled build',
    list.slice(0, -1).some((p) => /chrome|chromium|msedge/i.test(p)));
  check('the override is honoured first when set', (() => {
    const before = process.env.NEXUS_BROWSER_PATH;
    process.env.NEXUS_BROWSER_PATH = 'C:/custom/browser.exe';
    const first = browser.candidates()[0];
    if (before === undefined) delete process.env.NEXUS_BROWSER_PATH;
    else process.env.NEXUS_BROWSER_PATH = before;
    return first === 'C:/custom/browser.exe';
  })());

  console.log('\nexistence check');

  check('an empty path counts as the bundled build', browser.exists('') === true);
  check('a real file exists', browser.exists(__filename) === true);
  check('a missing file does not', browser.exists(path.join(os.tmpdir(), 'no-such-browser-xyz.exe')) === false);

  console.log('\nreporting');

  const desc = browser.describe();
  check('describe reports whether playwright loaded', typeof desc.playwright === 'boolean');
  check('describe lists only real candidates', Array.isArray(desc.candidates));
  check('every listed candidate is a real path or the bundled build',
    desc.candidates.every((p) => p === '' || fs.existsSync(p)), desc.candidates.join(','));

  const why = browser.reason();
  check('reason is null when a browser is usable, or explains why not',
    why === null || /NEXUS_BROWSER_PATH|playwright install/.test(why), String(why).slice(0, 80));

  console.log('\nlaunch');

  const started = await browser.launch();
  if (started.error) {
    /* A machine with no browser at all: the message must be actionable, not a
       raw Playwright stack. */
    check('a failed launch names the fix', /NEXUS_BROWSER_PATH|playwright install/.test(started.error),
      started.error.slice(0, 120));
    check('a failed launch lists what was tried', /Tried:/.test(started.error));
    console.log('  SKIP  live launch (no browser on this machine)');
  } else {
    check('a browser launched', Boolean(started.browser));
    check('the executable is reported', typeof started.executable === 'string' && started.executable.length > 0,
      started.executable);
    const page = await started.browser.newPage();
    await page.setContent('<h1 id="t">nexus</h1>');
    const text = await page.textContent('#t');
    check('the launched browser renders a page', text === 'nexus', text);
    await started.browser.close();
  }

  console.log('\nboth modules share one launcher');

  const sessionSrc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'browser-session.js'), 'utf8');
  const proofSrc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'xss-proof.js'), 'utf8');
  /* The regression is a second copy of the chain, so the assertion is that no
     module calls playwright.chromium.launch directly. */
  check('browser-session does not launch chromium itself',
    !/playwright\.chromium\.launch/.test(sessionSrc));
  check('xss-proof does not launch chromium itself',
    !/playwright\.chromium\.launch/.test(proofSrc));
  check('both import the shared launcher',
    /require\('\.\/browser'\)/.test(sessionSrc) && /require\('\.\/browser'\)/.test(proofSrc));

  /* A hardcoded pair let report-export.js and payload-prover.js keep their own
     `chromium.launch` and fail on a machine with no `npx playwright install`
     while this suite stayed green. Sweep every module instead. */
  console.log('\nno module rolls its own launch chain');

  const LIB = path.join(__dirname, '..', 'lib');
  const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) return walk(full);
    return entry.name.endsWith('.js') ? [full] : [];
  });
  const LAUNCHER = path.join(LIB, 'browser.js');
  const offenders = [...walk(LIB), path.join(__dirname, 'payload-prover.js')]
    .filter((file) => file !== LAUNCHER)
    .filter((file) => /\bchromium\.launch\b/.test(fs.readFileSync(file, 'utf8')))
    .map((file) => path.relative(path.join(__dirname, '..'), file));
  check('only lib/browser.js launches a browser', offenders.length === 0,
    offenders.length ? offenders.join(', ') : `${walk(LIB).length} lib modules scanned`);

  console.log(`\n  ${passed} passed, ${failures.length} failed`);
  if (failures.length) process.exit(1);
})().catch((err) => {
  console.error(err);
  process.exit(1);
});