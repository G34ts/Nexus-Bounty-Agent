'use strict';

/**
 * NEXUS-BOUNTY :: rendered XSS proof
 * ---------------------------------------------------------------------------
 * A reflected-XSS finding that says "the payload is in the body" is the single
 * most-closed report class in bounty work, because the response containing the
 * payload proves nothing about whether a browser would *run* it. The triager
 * opens the URL, sees a script tag rendered as text, and closes as N/A.
 *
 * This module produces the two things that turn that into an accepted report:
 *
 *   1. **Execution**, not reflection. The payload calls a function that records
 *      `window.__nxFired`. If the hook did not run, the payload did not execute -
 *      no interpretation needed.
 *   2. **A screenshot showing the effect.** Pixels of an injected banner are
 *      what a triager looks at first.
 *
 * Bounded and opt-in: a browser launch per scan is expensive, so the caller
 * says when. One page, one navigation, a hard timeout, and the browser always
 * closes - a leaked headless browser keeps a profile lock and the next run
 * fails.
 *
 * Honest limit, stated in the return value rather than hidden: this proves
 * execution in THIS browser with THIS payload. It does not prove the vector
 * works for a victim's browser with a different CSP, and it cannot prove
 * stored XSS without the stored value existing first.
 */

const fs = require('node:fs');
const path = require('node:path');

/** Browsers we try, in order. Playwright's bundled build is last. */
const BROWSERS = [
  process.env.NEXUS_BROWSER_PATH || '',
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '',
].filter((v, i, arr) => arr.indexOf(v) === i);

let playwright = null;
function loadPlaywright() {
  if (playwright === null) {
    try { playwright = require('playwright'); } catch (_) { playwright = false; }
  }
  return playwright || null;
}

/**
 * Launch a browser, trying each candidate path plus the bundled build.
 * Returns { browser, executable } or { error }.
 */
async function launch() {
  const pw = loadPlaywright();
  if (!pw) return { error: 'playwright is not installed' };
  const tried = [];
  for (const exec of BROWSERS) {
    try {
      const browser = await pw.chromium.launch(exec ? { headless: true, executablePath: exec } : { headless: true });
      return { browser, executable: exec || 'bundled' };
    } catch (err) {
      tried.push(`${exec || 'bundled'}: ${String(err.message || err).slice(0, 70)}`);
    }
  }
  return { error: `no usable browser (${tried.join('; ')})` };
}

/** A payload that records its own execution, independent of any output. */
function proofPayload(marker) {
  const token = String(marker || 'nx').replace(/[^a-z0-9]/gi, '').slice(0, 24) || 'nx';
  return `"><img src=x onerror="window.__nxFired='${token}';document.title='NX-'+'${token}'">`;
}

/**
 * Load a URL in a real browser and decide whether the payload executed.
 *
 * @param {object} input
 * @param {string} input.url        the URL carrying the payload
 * @param {string} [input.marker]   the token the payload sets
 * @param {string} [input.evidenceDir] where to write the screenshot
 * @param {string} [input.label]    filename stem
 * @param {number} [input.timeoutMs]
 * @returns {Promise<object>}
 */
async function prove({ url, marker, evidenceDir, label = 'xss', timeoutMs = 15000 } = {}) {
  const token = String(marker || '').replace(/[^a-z0-9]/gi, '').slice(0, 24);
  if (!token) return { ok: false, error: 'no marker to look for' };

  const started = Date.now();
  const { browser, executable, error } = await launch();
  if (error) return { ok: false, error };

  let page = null;
  try {
    page = await browser.newPage({
      /* A realistic viewport: a 800x600 default crops a banner out of frame and
         the screenshot then proves nothing to look at. */
      viewport: { width: 1280, height: 800 },
      ignoreHTTPSErrors: true,
    });

    /* A popup or alert is itself proof of execution; record it instead of
       letting an unhandled dialog hang the page. */
    let dialogFired = false;
    page.on('dialog', async (dialog) => {
      dialogFired = true;
      try { await dialog.dismiss(); } catch (_) { /* already gone */ }
    });

    const response = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: timeoutMs }).catch(() => null);
    /* A short settle: onerror fires after the image 404s, which is a network
       round trip and is not done at domcontentloaded. */
    await page.waitForTimeout(1200);

    const state = await page.evaluate((wantToken) => {
      const fired = typeof window.__nxFired === 'string' ? window.__nxFired : '';
      return {
        fired,
        title: document.title || '',
        titleHasToken: (document.title || '').includes(wantToken),
        /* The script tag existing in the DOM is NOT proof; report it separately
           so a caller can see the difference between inserted and executed. */
        hasInjectedTag: Boolean(document.querySelector('img[src="x"], img[src="X"]')),
      };
    }, token).catch(() => ({ fired: '', title: '', titleHasToken: false, hasInjectedTag: false }));

    const executed = state.fired === token || state.titleHasToken || dialogFired;

    let screenshot = null;
    if (evidenceDir) {
      try {
        fs.mkdirSync(evidenceDir, { recursive: true });
        const file = path.join(evidenceDir, `${String(label).replace(/[^a-z0-9_-]/gi, '_').slice(0, 60)}.png`);
        await page.screenshot({ path: file, fullPage: false });
        screenshot = file;
      } catch (_) { screenshot = null; }
    }

    return {
      ok: true,
      executed,
      /* The line a report needs. */
      proof: executed
        ? `payload executed in a real browser: window.__nxFired was set to "${token}"`
        : 'payload did NOT execute in a real browser - it is reflected, not exploitable as-is',
      confidence: executed ? 'confirmed' : 'likely',
      status: response ? response.status() : 0,
      finalUrl: page.url(),
      title: state.title,
      dialogFired,
      screenshot,
      browser: executable,
      durationMs: Date.now() - started,
      /* Stated explicitly so nobody reads more into this than it proves. */
      limits: 'proves execution in this browser with this payload; does not account for a victim browser CSP or for stored delivery',
    };
  } catch (err) {
    return { ok: false, error: String(err.message || err).slice(0, 200), durationMs: Date.now() - started };
  } finally {
    /* Always close: a leaked headless browser holds a profile lock and the next
       run fails with a misleading "browser is already running". */
    try { await browser.close(); } catch (_) { /* already gone */ }
  }
}

module.exports = { prove, proofPayload, launch, BROWSERS };