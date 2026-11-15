'use strict';

/**
 * NEXUS-BOUNTY :: browser launcher
 * ---------------------------------------------------------------------------
 * One place that knows how to start a browser on this machine.
 *
 * The problem this exists to solve: Playwright's bundled Chromium is versioned.
 * `npm install playwright` pins a build number (chromium_headless_shell-1255),
 * and a machine that already has an older download (…-1248) or none at all gets
 *
 *   browserType.launch: Executable doesn't exist at
 *   …/chromium_headless_shell-1255/chrome-headless-shell-win64/chrome-headless-shell.exe
 *
 * which is a hard failure for every browser-backed feature - challenge solving,
 * XSS proof, screenshots - even though a perfectly good Chrome or Edge is
 * installed at the OS level. Asking the operator to download 150 MB when they
 * already have a browser is the wrong answer.
 *
 * So the order is: an explicit override, then the OS browsers, then Playwright's
 * own build. A system browser is not a downgrade - it is the same engine with a
 * different build stamp, and it is what the operator actually browses with.
 *
 * Every caller gets the same behaviour by calling `launch()`. Two modules that
 * each rolled their own chain is how one of them ended up broken while the other
 * worked.
 */

const fs = require('node:fs');

let playwright = null;
let loadError = null;
try {
  // eslint-disable-next-line global-require
  playwright = require('playwright');
} catch (err) {
  loadError = String(err.message || err).split('\n')[0];
}

/**
 * Candidate executables, in order of preference.
 *
 * `NEXUS_BROWSER_PATH` wins when set: an operator who names a binary means it.
 * The OS browsers come next because they are already installed and updated by
 * the system. The empty string means "let Playwright pick its bundled build",
 * which is last because on a machine without `npx playwright install` it throws.
 */
function candidates() {
  const list = [
    process.env.NEXUS_BROWSER_PATH || '',
    'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    /* … OS browsers … the bundled build is appended after the dedupe below, so
       the empty string cannot be swallowed by `indexOf('')`. */
    'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
    'C:/Program Files/Google/Chrome/Application/chrome.exe',
    'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
  ];
  /* Dedupe that does not eat the trailing empty string: `indexOf('')` matches
     the first empty slot, so a plain filter dropped the bundled-build fallback
     entirely and the chain ended on a macOS path. */
  const seen = new Set();
  const unique = list.filter((v) => {
    if (!v) return false;           // an unset override is not a candidate
    if (seen.has(v)) return false;
    seen.add(v);
    return true;
  });
  /* Playwright's bundled build is always last: it is the fallback that fails on
     a machine without `npx playwright install`, so it must never outrank a real
     browser. */
  unique.push('');
  return unique;
}

/** Does this path look like a browser we can actually exec? */
function exists(p) {
  if (!p) return true; // the bundled build: existence is Playwright's problem
  try {
    return fs.statSync(p).isFile();
  } catch (_) {
    return false;
  }
}

function available() {
  return Boolean(playwright);
}

/** Why no browser can be started, or null when one probably can. */
function reason() {
  if (!playwright) {
    return loadError
      ? `Playwright is not installed (${loadError}). Run: npm install playwright, or set NEXUS_BROWSER_PATH to a Chrome/Edge binary.`
      : 'Playwright is not installed. Run: npm install playwright, or set NEXUS_BROWSER_PATH.';
  }
  const usable = candidates().filter(exists);
  if (!usable.length) {
    return 'no browser found: set NEXUS_BROWSER_PATH to a Chrome/Edge binary, or run: npx playwright install chromium';
  }
  return null;
}

/**
 * Launch a browser, trying each candidate until one works.
 *
 * @param {object} [opts]
 * @param {object} [opts.proxy]   { server } — passed straight to Playwright
 * @param {object} [opts.context] extra launch options (args, headless, …)
 * @returns {Promise<{browser, executable}|{error}>}
 */
async function launch(opts = {}) {
  if (!playwright) {
    return { error: reason() || 'Playwright is not installed' };
  }
  const tried = [];
  for (const exec of candidates()) {
    /* Skip a path that is not there without spending a launch attempt on it:
       the failure message for a missing file is long and buries the real one. */
    if (!exists(exec)) {
      tried.push(`${exec}: not found`);
      continue;
    }
    const launchOpts = {
      headless: true,
      args: ['--disable-blink-features=AutomationControlled', '--no-sandbox'],
      ...(opts.context || {}),
    };
    if (exec) launchOpts.executablePath = exec;
    if (opts.proxy) launchOpts.proxy = { server: String(opts.proxy) };
    try {
      const browser = await playwright.chromium.launch(launchOpts);
      return { browser, executable: exec || 'bundled' };
    } catch (err) {
      tried.push(`${exec || 'bundled'}: ${String(err.message || err).split('\n')[0].slice(0, 120)}`);
    }
  }
  return {
    error:
      'no browser could be started. Tried: ' + tried.join(' | ') +
      '. Fix: set NEXUS_BROWSER_PATH to a Chrome/Edge binary, or run: npx playwright install chromium',
  };
}

/** The browser Playwright would use, for reporting without launching. */
function describe() {
  const usable = candidates().filter(exists);
  return {
    playwright: Boolean(playwright),
    loadError,
    candidates: usable,
    chosen: usable[0] || null,
  };
}

module.exports = { launch, available, reason, candidates, describe, exists };