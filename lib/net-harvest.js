'use strict';

/**
 * NEXUS-BOUNTY :: headless network harvest
 * ---------------------------------------------------------------------------
 * The crawler sees links. A modern SPA hides its API in XHR/fetch calls that
 * never appear in the HTML. This module opens a real browser, records the
 * network requests a page actually makes, and returns the parameterized
 * endpoints the crawler missed.
 *
 * It is discovery, not scanning: no payload is sent, no finding is written.
 * Every captured URL is passed through the caller's scope gate before it is
 * returned, and the budget is bounded (pages, requests, wall-clock).
 */

const STATIC = /\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp4|webm|mp3|wav)(?:$|[?])/i;
const CAPTURE_TYPES = new Set(['xhr', 'fetch', 'document']);
const paramSurface = require('./param-surface');

function captureable(url, resourceType) {
  if (!CAPTURE_TYPES.has(String(resourceType || ''))) return false;
  let parsed;
  try { parsed = new URL(String(url)); } catch (_) { return false; }
  if (!/^https?:$/.test(parsed.protocol)) return false;
  if (STATIC.test(parsed.pathname)) return false;
  if (/\/(?:cdn-cgi|challenge-platform|__cf_chl_)/i.test(parsed.pathname)) return false;
  return true;
}

function normalize(url) {
  const parsed = new URL(String(url));
  parsed.hash = '';
  return parsed.href;
}

/**
 * @param {object} input
 * @param {string[]} input.urls           page URLs to open (already live)
 * @param {Function} input.launch         () => { browser } | { error }
 * @param {Function} [input.allowUrl]     scope gate; false drops the request
 * @param {number} [input.maxPages]
 * @param {number} [input.maxRequests]
 * @param {number} [input.timeoutMs]      navigation timeout
 * @param {number} [input.waitMs]         settle time for late XHR
 * @param {object} [input.headers]
 */
async function harvest({
  urls = [],
  launch,
  allowUrl = null,
  maxPages = 3,
  maxRequests = 200,
  timeoutMs = 12_000,
  waitMs = 3500,
  headers = {},
} = {}) {
  const pages = [...new Set(urls.filter(Boolean))].slice(0, Math.max(1, Number(maxPages) || 3));
  if (!pages.length) return { ok: true, skipped: 'no page URL', endpoints: [], requests: 0, errors: [] };
  if (typeof launch !== 'function') return { ok: false, skipped: 'no browser launcher', endpoints: [], requests: 0, errors: [] };

  const launched = await launch();
  if (!launched || launched.error || !launched.browser) {
    return { ok: false, skipped: launched?.error || 'browser unavailable', endpoints: [], requests: 0, errors: [] };
  }

  const browser = launched.browser;
    const seen = new Set();
    const endpoints = [];
    /* The URL alone loses the injectable surface: a POST's parameters live in
       its body, and a form the crawl never submitted is still an injection
       point. Capture the method, body and content type alongside the URL, and
       the page HTML afterwards, so param-surface can mine them. */
    const captured = [];
    const pageHtml = [];
    const errors = [];
    let requests = 0;
    let context;
    try {
      context = await browser.newContext({
        ignoreHTTPSErrors: true,
        extraHTTPHeaders: headers && typeof headers === 'object' ? headers : {},
        userAgent: 'Mozilla/5.0 (compatible; NexusBounty/0.7; +authorized-security-test)',
      });
      const page = await context.newPage();
      page.on('request', (req) => {
        if (requests >= maxRequests) return;
        const url = req.url();
        if (!captureable(url, req.resourceType())) return;
        if (allowUrl && !allowUrl(url)) return;
        let norm;
        try { norm = normalize(url); } catch (_) { return; }
        const method = String(req.method() || 'GET').toUpperCase();
        let postData = '';
        try { postData = req.postData() || ''; } catch (_) { postData = ''; }
        /* Dedupe on method+url+body: two POSTs to the same API with different
           payloads are the same endpoint, but a GET and a POST are not. */
        const key = `${method} ${norm} ${postData ? postData.length : 0}`;
        if (seen.has(key)) return;
        seen.add(key);
        if (!endpoints.includes(norm)) endpoints.push(norm);
        let contentType = '';
        try { contentType = String(req.headers()['content-type'] || ''); } catch (_) { contentType = ''; }
        captured.push({ url: norm, method, postData: postData.slice(0, 64 * 1024), contentType });
        requests += 1;
      });

      for (const url of pages) {
        try {
          await page.goto(url, { waitUntil: 'domcontentloaded', timeout: timeoutMs });
          await page.waitForTimeout(waitMs);
          let html = '';
          try { html = await page.content(); } catch (_) { html = ''; }
          if (html) pageHtml.push({ url, html: html.slice(0, 512 * 1024) });
        } catch (err) {
          errors.push({ url, error: String(err.message || err).slice(0, 160) });
        }
      }
    } catch (err) {
      errors.push({ error: String(err.message || err).slice(0, 200) });
    } finally {
      try { if (context) await context.close(); } catch (_) { /* ignore */ }
      try { await browser.close(); } catch (_) { /* ignore */ }
    }

    /* Mine the captured traffic for injection points. Discovery only: nothing
       here sends a payload, and the same scope gate is applied again. */
    let mined = { points: [], urls: [], extraUrls: [], byUrl: {}, counts: {} };
    try {
      mined = paramSurface.surface({ requests: captured, pages: pageHtml, allowUrl });
    } catch (err) {
      errors.push({ error: `surface extraction: ${String(err.message || err).slice(0, 140)}` });
    }

    return {
      ok: true,
      endpoints,
      requests,
      errors,
      pages: pages.length,
      captured,
      surface: mined,
    };
  }

  module.exports = { harvest, captureable, normalize };