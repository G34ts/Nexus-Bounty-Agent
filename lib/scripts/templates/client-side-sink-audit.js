'use strict';

/**
 * What the application ships to the browser, read for the three client-side
 * bugs a server-side scanner cannot see by requesting a page:
 *
 *   1. a DOM sink fed by a URL-controlled source (location.hash/search,
 *      document.referrer, a decoded fragment) - DOM XSS with no server echo;
 *   2. a `message` event listener that never validates `event.origin`, which
 *      lets any framed-in page drive the handler;
 *   3. access tokens written to localStorage/sessionStorage, which turns any
 *      XSS into a persistent credential theft.
 *
 * It only fetches same-origin bundles (no third-party CDN noise) and reports a
 * file and line offset for each match, so the claim can be checked by opening
 * the file rather than trusting a regex hit.
 */

const util = require('../util');

const SINKS = [
  { name: 'innerHTML', re: /\.innerHTML\s*(?:\+?=)/g },
  { name: 'outerHTML', re: /\.outerHTML\s*(?:\+?=)/g },
  { name: 'insertAdjacentHTML', re: /insertAdjacentHTML\s*\(/g },
  { name: 'document.write', re: /document\.write(?:ln)?\s*\(/g },
  { name: 'eval', re: /\beval\s*\(/g },
  { name: 'Function constructor', re: /new\s+Function\s*\(/g },
  { name: 'jQuery html()', re: /\.html\s*\(\s*[^)]/g },
];

const SOURCES = [
  { name: 'location.hash', re: /location\.hash/ },
  { name: 'location.search', re: /location\.search/ },
  { name: 'document.referrer', re: /document\.referrer/ },
  { name: 'window.name', re: /window\.name/ },
  { name: 'postMessage data', re: /(?:event|e|msg|data)\.data\b/ },
];

function lineOf(text, index) {
  return text.slice(0, index).split('\n').length;
}

module.exports = {
  id: 'client-side-sink-audit',
  name: 'Client-side sinks, unvalidated message listeners and stored tokens',
  category: 'Browser',
  severity: 'High',
  description: 'Fetches the same-origin JavaScript bundles and reports DOM sinks reachable from URL-controlled sources (location.hash, location.search, document.referrer), message listeners that never check event.origin, and credentials written to web storage. Each hit carries the file and line offset.',
  tags: ['dom-xss', 'postmessage', 'client-side', 'javascript', 'storage'],
  params: [
    { name: 'path', label: 'Page to read bundles from', default: '/', placeholder: '/' },
    { name: 'limit', label: 'Scripts to fetch', type: 'number', default: 12, help: '2–40 same-origin bundles' },
  ],
  async run(ctx) {
    const path = String(ctx.params.path || '/');
    const limit = Math.max(2, Math.min(40, Number(ctx.params.limit) || 12));

    const page = await ctx.http(path);
    if (!page.ok) { ctx.log(`page request failed: ${page.error}`); return; }
    const scripts = util.extractScripts(String(page.body || ''), page.url).slice(0, limit);
    ctx.log(`page ${page.status} · ${scripts.length} same-origin script(s)`);

    const domHits = [];
    const listenerHits = [];
    const storageHits = [];

    for (const url of scripts) {
      const res = await ctx.http(url);
      if (!res.ok) { ctx.log(`${url} → ${res.error}`); continue; }
      const code = String(res.body || '');
      ctx.log(`${url} → ${res.status} · ${code.length} B`);

      const usedSources = SOURCES.filter((source) => source.re.test(code));
      if (usedSources.length) {
        for (const sink of SINKS) {
          const match = sink.re.exec(code);
          if (!match) continue;
          domHits.push({ file: url, sink: sink.name, line: lineOf(code, match.index), sources: usedSources.map((s) => s.name) });
          break;
        }
      }

      /* A listener with no `origin` mention in the same neighbourhood is the
         signal; a file that checks origin anywhere in the vicinity is skipped. */
      const listenerRe = /addEventListener\s*\(\s*['"]message['"]/g;
      let listener;
      while ((listener = listenerRe.exec(code))) {
        const window = code.slice(listener.index, listener.index + 600);
        if (/\.origin\b/.test(window)) continue;
        listenerHits.push({ file: url, line: lineOf(code, listener.index), snippet: window.slice(0, 160) });
      }

      const storageRe = /(?:localStorage|sessionStorage)\.setItem\s*\(\s*['"]([^'"]+)['"]\s*,\s*([^)]{0,120})/g;
      let store;
      while ((store = storageRe.exec(code))) {
        const key = store[1];
        const value = store[2];
        if (!/token|jwt|auth|bearer|session|credential|secret|password|key/i.test(`${key} ${value}`)) continue;
        storageHits.push({ file: url, key, line: lineOf(code, store.index), snippet: store[0].slice(0, 160) });
      }
    }

    if (!domHits.length && !listenerHits.length && !storageHits.length) {
      ctx.log('no DOM sink from a URL source, no unvalidated message listener, no credential in web storage');
      return;
    }

    ctx.finding({
      severity: domHits.length ? 'High' : 'Med',
      title: [
        domHits.length ? `${domHits.length} DOM sink(s) reachable from a URL source` : '',
        listenerHits.length ? `${listenerHits.length} unvalidated message listener(s)` : '',
        storageHits.length ? `${storageHits.length} credential(s) in web storage` : '',
      ].filter(Boolean).join(' · '),
      endpoint: page.url,
      confidence: domHits.length ? 'likely' : 'heuristic',
      evidence: { domHits: domHits.slice(0, 10), listenerHits: listenerHits.slice(0, 10), storageHits: storageHits.slice(0, 10), scripts },
      note: 'This is static reading, not execution: confirm a DOM hit by driving the page with the crafted fragment before reporting it as XSS.',
    });
  },
};
