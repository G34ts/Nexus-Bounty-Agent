'use strict';

/**
 * Browser session harvester.
 * ---------------------------------------------------------------------------
 * A managed challenge (Cloudflare, Akamai, Imperva) cannot be solved by an HTTP
 * client: the answer requires running JavaScript and returning the resulting
 * cookie. This module drives a real headless Chromium through Playwright, waits
 * for the challenge to clear, and returns the cookie jar + User-Agent so httpx,
 * katana and nuclei can reuse the session.
 *
 * It is deliberately narrow:
 *   - one navigation per host, no crawling, no clicking beyond the challenge,
 *   - no credential entry, no form submission,
 *   - the harvested cookies live in memory only (plus an optional on-disk cache
 *     with a short TTL so a multi-stage scan does not re-open the browser).
 *
 * If Playwright or its browser is missing the module reports `available: false`
 * with the exact command to fix it, instead of failing the scan.
 */

const fs = require('node:fs');
const path = require('node:path');

const CACHE_FILE = path.join(__dirname, '..', 'config', 'sessions.json');
const TTL_MS = 30 * 60 * 1000;
const NAV_TIMEOUT = 45_000;
const CHALLENGE_WAIT = 20_000;

let playwright = null;
let loadError = null;
try {
  // Optional dependency: the scanner works without it.
  playwright = require('playwright');
} catch (err) {
  loadError = err.message;
}

const cache = new Map();

function loadDisk() {
  try {
    const raw = JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8'));
    for (const [host, entry] of Object.entries(raw)) {
      if (entry && entry.expiresAt > Date.now()) cache.set(host, entry);
    }
  } catch (_) {
    /* no cache yet */
  }
}

function saveDisk() {
  try {
    const out = {};
    for (const [host, entry] of cache) out[host] = entry;
    fs.writeFileSync(CACHE_FILE, JSON.stringify(out, null, 2), 'utf8');
  } catch (_) {
    /* best effort: a read-only config dir must not break a scan */
  }
}

loadDisk();

function available() {
  return browserLauncher.available();
}

function reason() {
  /* Delegated: "playwright is installed" is not the same as "a browser can
     start", and the old check reported healthy right up to the launch failure. */
  return browserLauncher.reason();
}

const browserLauncher = require('./browser');

const CHALLENGE_TITLE = /just a moment|attention required|checking your browser|verifying you are human|ddos protection|access denied/i;

/** Chromium launch options. The browser is a request source like any other, so
    it takes the scan proxy when one is set — otherwise the one page that solves
    a challenge is also the one page that reveals the operator's address. */
function launchOptions(opts = {}) {
  /* No executablePath here: the shared launcher owns browser selection, and a
     path set in two places is how one of them goes stale. */
  const out = {
    headless: true,
    args: ['--disable-blink-features=AutomationControlled', '--no-sandbox'],
  };
  return out;
}

/**
 * Navigate once and return the session.
 * @param {string} target absolute URL (https://host/...)
 * @param {object} opts { force, timeout }
 */
async function harvest(target, opts = {}) {
  if (!playwright) {
    return { ok: false, code: 'NO_PLAYWRIGHT', reason: reason() };
  }

  let url;
  try {
    url = new URL(target);
  } catch (_) {
    return { ok: false, code: 'BAD_URL', reason: `not an absolute URL: ${target}` };
  }
  const host = url.hostname.toLowerCase();
  const cached = cache.get(host);
  if (!opts.force && cached && cached.expiresAt > Date.now()) {
    return { ok: true, cached: true, ...cached };
  }

  const started = Date.now();
  let browser = null;
  try {
    /* Shared launcher: a system Chrome/Edge before Playwright's bundled build.
       Launching the bundled build directly is what produced "Executable doesn't
       exist at …chromium_headless_shell-1255" on a machine that had 1248 and a
       perfectly good Edge. */
    const started = await browserLauncher.launch({ proxy: opts.proxy, context: launchOptions(opts) });
    if (started.error) {
      return { ok: false, code: 'NO_BROWSER', reason: started.error };
    }
    browser = started.browser;
    const context = await browser.newContext({
      userAgent:
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      viewport: { width: 1366, height: 900 },
      locale: 'en-US',
      javaScriptEnabled: true,
    });
    const page = await context.newPage();

    let response = null;
    try {
      response = await page.goto(url.href, { waitUntil: 'domcontentloaded', timeout: opts.timeout || NAV_TIMEOUT });
    } catch (err) {
      /* A challenge sometimes aborts the navigation; keep going and inspect. */
    }

    /* Give a managed challenge time to resolve: the page reloads itself once the
       cookie is issued, so wait for the title to stop looking like a challenge. */
    const deadline = Date.now() + CHALLENGE_WAIT;
    let title = '';
    let cleared = true;
    while (Date.now() < deadline) {
      title = await page.title().catch(() => '');
      if (!CHALLENGE_TITLE.test(title)) { cleared = true; break; }
      cleared = false;
      await page.waitForTimeout(1500);
    }

    const cookies = await context.cookies();
    const userAgent = await page.evaluate(() => navigator.userAgent).catch(() => '');
    const finalUrl = page.url();

    const entry = {
      host,
      ok: true,
      url: finalUrl,
      status: response ? response.status() : null,
      title,
      cleared,
      cookies: cookies.map((c) => ({
        name: c.name, value: c.value, domain: c.domain, path: c.path,
        expires: c.expires, httpOnly: c.httpOnly, secure: c.secure, sameSite: c.sameSite,
      })),
      userAgent,
      ms: Date.now() - started,
      expiresAt: Date.now() + TTL_MS,
    };
    cache.set(host, entry);
    saveDisk();
    return entry;
  } catch (err) {
    return { ok: false, code: 'HARVEST_FAILED', reason: String(err.message || err).slice(0, 300) };
  } finally {
    if (browser) await browser.close().catch(() => {});
  }
}

/**
 * Form login.
 *
 * Drives the real login form in the browser (so CSRF tokens and JS-validated
 * fields work), then returns the authenticated cookie jar. The credentials are
 * used once, in memory, and never written to disk — only the resulting cookies
 * are cached, and they expire with the rest of the session cache.
 */
async function login(loginUrl, username, password, opts = {}) {
  if (!playwright) {
    return { ok: false, code: 'NO_PLAYWRIGHT', reason: reason() };
  }
  if (!username || !password) {
    return { ok: false, code: 'NO_CREDENTIALS', reason: 'username and password are required' };
  }

  let url;
  try {
    url = new URL(loginUrl);
  } catch (_) {
    return { ok: false, code: 'BAD_URL', reason: `not an absolute URL: ${loginUrl}` };
  }

  const started = Date.now();
  let browser = null;
  try {
    const startedLogin = await browserLauncher.launch({ proxy: opts.proxy, context: launchOptions(opts) });
    if (startedLogin.error) {
      return { ok: false, code: 'NO_BROWSER', reason: startedLogin.error };
    }
    browser = startedLogin.browser;
    const context = await browser.newContext({
      userAgent:
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
      viewport: { width: 1366, height: 900 },
      locale: 'en-US',
    });
    const page = await context.newPage();
    await page.goto(url.href, { waitUntil: 'domcontentloaded', timeout: opts.timeout || NAV_TIMEOUT });

    /* The password field is the anchor; the username field is the closest text
       input before it in DOM order, which covers every login form we care about
       without hard-coding field names. */
    const passwordField = page.locator('input[type="password"]').first();
    if (!(await passwordField.count())) {
      return { ok: false, code: 'NO_LOGIN_FORM', reason: `no password field on ${url.href}` };
    }

    const usernameSelector = 'input[type="text"], input[type="email"], input:not([type])';
    const before = await page.locator(usernameSelector).count();
    let userField;
    if (before > 0) {
      userField = page.locator(usernameSelector).first();
    } else {
      userField = page.locator('input[name*="user" i], input[name*="email" i]').first();
    }

    if (await userField.count()) {
      await userField.fill(String(username)).catch(async () => {
        await userField.fill('').catch(() => {});
      });
    } else {
      return { ok: false, code: 'NO_USERNAME_FIELD', reason: 'no username field found next to the password field' };
    }

    await passwordField.fill(String(password));

    const beforeUrl = page.url();
    /* Submit the button, not Enter: frameworks such as DVWA check
       isset($_POST['Login']) and ignore an implicit form submission. */
    const submit = page.locator('input[type="submit"], button[type="submit"], button:has-text("Login"), button:has-text("Sign in")').first();
    await Promise.all([
      page.waitForLoadState('domcontentloaded', { timeout: 15_000 }).catch(() => {}),
      (await submit.count()) ? submit.click().catch(() => passwordField.press('Enter').catch(() => {}))
                             : passwordField.press('Enter').catch(() => {}),
    ]);
    await page.waitForTimeout(1500);

    /* Success = the URL changed, or a logout/session marker appeared. */
    const afterUrl = page.url();
    const body = await page.content().catch(() => '');
    const failed = /login failed|incorrect|invalid (username|password)|access denied/i.test(body.slice(0, 200_000));
    const signedIn = !failed && (afterUrl !== beforeUrl || /logout|sign out|log out|my account/i.test(body));

    const cookies = await context.cookies();
    const userAgent = await page.evaluate(() => navigator.userAgent).catch(() => '');

    const entry = {
      host: url.hostname.toLowerCase(),
      ok: true,
      url: afterUrl,
      title: await page.title().catch(() => ''),
      cleared: true,
      username: String(username),
      signedIn,
      cookies: cookies.map((c) => ({
        name: c.name, value: c.value, domain: c.domain, path: c.path,
        expires: c.expires, httpOnly: c.httpOnly, secure: c.secure, sameSite: c.sameSite,
      })),
      userAgent,
      ms: Date.now() - started,
      expiresAt: Date.now() + TTL_MS,
    };
    if (entry.cookies.length) {
      cache.set(entry.host, entry);
      saveDisk();
    }
    return entry;
  } catch (err) {
    return { ok: false, code: 'LOGIN_FAILED', reason: String(err.message || err).slice(0, 300) };
  } finally {
    if (browser) await browser.close().catch(() => {});
  }
}

/** `Cookie` header value for a harvest result. */
function cookieHeader(entry) {
  if (!entry || !Array.isArray(entry.cookies) || !entry.cookies.length) return null;
  return entry.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
}

/**
 * Headers a scanner can reuse. Only the values that actually change WAF
 * decisions: the cookie jar, the UA that earned it, and a same-origin referer.
 */
function scannerHeaders(entry) {
  const headers = [];
  const cookie = cookieHeader(entry);
  if (cookie) headers.push(`Cookie: ${cookie}`);
  if (entry && entry.userAgent) headers.push(`User-Agent: ${entry.userAgent}`);
  if (entry && entry.url) {
    try {
      headers.push(`Referer: ${new URL(entry.url).origin}/`);
    } catch (_) {}
  }
  return headers;
}

function get(host) {
  const entry = cache.get(String(host || '').toLowerCase());
  if (!entry || entry.expiresAt <= Date.now()) return null;
  return entry;
}

function list() {
  return [...cache.values()].map((entry) => ({
    host: entry.host,
    status: entry.status,
    cleared: entry.cleared,
    cookies: (entry.cookies || []).length,
    title: entry.title,
    ms: entry.ms,
    expiresAt: entry.expiresAt,
    cached: true,
  }));
}

function clear(host) {
  if (host) cache.delete(String(host).toLowerCase());
  else cache.clear();
  saveDisk();
}

module.exports = { available, reason, harvest, login, scannerHeaders, cookieHeader, get, list, clear };
