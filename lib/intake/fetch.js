'use strict';

/**
 * NEXUS-BOUNTY :: Program Intake — SSRF-Hardened Multi-Platform Program URL Fetcher
 * Extracted from lib/program-intake-llm.js (Phase 3A) and expanded to support
 * HackerOne, YesWeHack, Bugcrowd, Intigriti, Immunefi, Federacy, HackenProof,
 * Yogosha, OpenBugBounty, Cantina, Huntr, security.txt, and any HTTPS policy URL.
 */

const net = require('node:net');
const redactor = require('../redact');
const {
  MAX_FETCH_BYTES,
  DEFAULT_FETCH_TIMEOUT_MS,
  MAX_REDIRECTS,
} = require('./scope-filter');
const {
  stripHtml,
  parseYesWeHackProgramJson,
} = require('./yeswehack');
const {
  platformLabel,
  parsePlatformProgramUrl,
  parseIntigritiProgramJson,
  parseHackerOneCsv,
  extractEmbeddedJsonPolicy,
  parseSecurityTxt,
  lookupBountyTargetsFeed,
} = require('./platforms');

/* ----------------------------------------------------- safe URL fetching */

function looksLikeChallengeOrLogin(status, contentType, bodyText) {
  if (status === 401 || status === 403 || status === 429) {
    return { blocked: true, reason: `HTTP ${status} (private program, authentication required, or rate limited)` };
  }
  const sample = String(bodyText || '').slice(0, 4000).toLowerCase();
  if (/cf-browser-verification|just a moment\.\.\.|turnstile|recaptcha|hcaptcha|verify you are human|attention required!\s*\|\s*cloudflare/i.test(sample)) {
    return { blocked: true, reason: 'Anti-bot / CAPTCHA challenge detected' };
  }
  if (contentType.includes('text/html') && /<input[^>]+type=["']password["']/i.test(sample) && !/in\s*scope|out\s*of\s*scope/i.test(sample)) {
    return { blocked: true, reason: 'Login wall detected (private program)' };
  }
  return { blocked: false, reason: null };
}

async function readBoundedText(res, maxBytes = MAX_FETCH_BYTES) {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const t = await res.text();
    return t.slice(0, maxBytes);
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        chunks.push(value.subarray(0, Math.max(0, value.byteLength - (total - maxBytes))));
        try { await reader.cancel(); } catch (_) { /* best effort */ }
        break;
      }
      chunks.push(value);
    }
  } finally {
    try { reader.releaseLock(); } catch (_) { /* best effort */ }
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
}

async function safeHttpsGet(rawUrl, {
  assertPublicHost,
  fetchImpl = global.fetch,
  accept = 'application/json, text/html;q=0.9',
  timeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
  maxBytes = MAX_FETCH_BYTES,
} = {}) {
  let current = String(rawUrl || '').trim();
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    let parsed;
    try { parsed = new URL(current); } catch (_) {
      return { ok: false, status: 400, error: 'INVALID_URL', detail: 'URL is malformed' };
    }
    if (parsed.protocol !== 'https:') {
      return { ok: false, status: 400, error: 'HTTPS_REQUIRED', detail: 'Only https:// URLs are allowed for program intake' };
    }
    if (parsed.username || parsed.password) {
      return { ok: false, status: 400, error: 'CREDENTIALS_FORBIDDEN', detail: 'URL must not contain embedded credentials' };
    }
    if (typeof assertPublicHost === 'function') {
      const check = await assertPublicHost(parsed.hostname);
      if (!check || !check.ok) {
        return {
          ok: false,
          status: 403,
          error: 'SSRF_BLOCKED',
          detail: (check && check.reason) || `Host ${parsed.hostname} is not a public host`,
        };
      }
    } else if (net.isIP(parsed.hostname) || parsed.hostname === 'localhost' || parsed.hostname.endsWith('.local')) {
      return { ok: false, status: 403, error: 'SSRF_BLOCKED', detail: `Host ${parsed.hostname} is not permitted` };
    }

    let res;
    try {
      res = await fetchImpl(parsed.toString(), {
        method: 'GET',
        redirect: 'manual',
        headers: {
          Accept: accept,
          'User-Agent': 'Nexus-Bounty-Agent/ProgramIntake (compliant-scope-reader)',
        },
        signal: AbortSignal.timeout(Math.max(2000, Math.min(30_000, Number(timeoutMs) || DEFAULT_FETCH_TIMEOUT_MS))),
      });
    } catch (err) {
      return {
        ok: false,
        status: 502,
        error: 'FETCH_FAILED',
        detail: redactor.scrub(err && err.message ? err.message : String(err)).slice(0, 300),
      };
    }

    if (res.status >= 300 && res.status < 400 && res.headers && res.headers.get('location')) {
      if (hop === MAX_REDIRECTS) {
        return { ok: false, status: 502, error: 'TOO_MANY_REDIRECTS', detail: 'Program URL exceeded redirect cap' };
      }
      current = new URL(res.headers.get('location'), parsed).toString();
      continue;
    }

    const contentType = String((res.headers && res.headers.get('content-type')) || '').toLowerCase();
    const bodyText = await readBoundedText(res, maxBytes);
    return { ok: res.ok, status: res.status, finalUrl: parsed.toString(), contentType, bodyText };
  }
  return { ok: false, status: 502, error: 'TOO_MANY_REDIRECTS', detail: 'Program URL exceeded redirect cap' };
}

function isFatalUrlError(res) {
  return Boolean(res && (res.error === 'SSRF_BLOCKED' || res.error === 'HTTPS_REQUIRED' || res.error === 'INVALID_URL' || res.error === 'CREDENTIALS_FORBIDDEN'));
}

function buildFeedSuccess(info, feedHit) {
  const s = feedHit.structured;
  const label = platformLabel(info.platform);
  const inCount = s.inScopeAssets.length;
  const outCount = s.outOfScope.hosts.length + s.outOfScope.paths.length;
  return {
    ok: true,
    platform: info.platform,
    sourceUrl: info.webUrl,
    fetchedFrom: feedHit.feedUrl,
    structured: s,
    policyText: s.policyText,
    fetchNote: `Fetched ${label} public program scope for "${s.programName}" (${inCount} in-scope, ${outCount} out-of-scope target(s)) via public bounty-targets dataset. Paste any extra program rules into chat if needed.`,
  };
}

async function fetchHtmlOrEmbedded(targetUrl, info, { assertPublicHost, fetchImpl, timeoutMs }) {
  const label = platformLabel(info.platform);
  const res = await safeHttpsGet(targetUrl, {
    assertPublicHost,
    fetchImpl,
    accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.5',
    timeoutMs,
  });
  if (isFatalUrlError(res)) return res;
  if (!res.ok) {
    const gate = looksLikeChallengeOrLogin(res.status, res.contentType || '', res.bodyText || '');
    return {
      ok: false,
      error: gate.blocked ? 'AUTH_OR_CHALLENGE_REQUIRED' : (res.error || `HTTP_${res.status}`),
      status: res.status,
      needsPaste: true,
      detail: gate.blocked
        ? `${label} returned ${gate.reason} for "${info.slug}". Private or protected programs cannot be fetched unauthenticated — copy the program scope & rules from your browser and paste them directly into this chat.`
        : `Could not fetch ${label} program (${res.detail || `HTTP ${res.status}`}). Copy the scope & rules from your browser and paste them directly into this chat.`,
    };
  }
  const gate = looksLikeChallengeOrLogin(res.status, res.contentType || '', res.bodyText || '');
  if (gate.blocked) {
    return {
      ok: false,
      error: 'AUTH_OR_CHALLENGE_REQUIRED',
      status: res.status,
      needsPaste: true,
      detail: `${label} page showed ${gate.reason}. Copy the program scope & rules from your browser and paste them directly into this chat.`,
    };
  }

  /* JSON payload directly returned */
  if ((res.contentType || '').includes('application/json')) {
    try {
      const json = JSON.parse(res.bodyText);
      const structured = info.platform === 'intigriti'
        ? parseIntigritiProgramJson(json, info.webUrl)
        : parseYesWeHackProgramJson(json, res.finalUrl || targetUrl);
      const policyText = structured ? structured.policyText : JSON.stringify(json, null, 2).slice(0, 60_000);
      return {
        ok: true,
        platform: structured ? structured.platform : info.platform,
        sourceUrl: res.finalUrl || targetUrl,
        fetchedFrom: res.finalUrl || targetUrl,
        structured,
        policyText,
        fetchNote: `Fetched ${label} JSON from ${res.finalUrl || targetUrl} (${policyText.length} chars).`,
      };
    } catch (_) {
      const policyText = res.bodyText.slice(0, 60_000);
      return {
        ok: true,
        platform: info.platform,
        sourceUrl: res.finalUrl || targetUrl,
        fetchedFrom: res.finalUrl || targetUrl,
        structured: null,
        policyText,
        fetchNote: `Fetched ${label} text from ${res.finalUrl || targetUrl} (${policyText.length} chars).`,
      };
    }
  }

  /* Check for Next.js __NEXT_DATA__ embedded structured JSON (Immunefi, Cantina, Bugcrowd, etc.) */
  const embedded = extractEmbeddedJsonPolicy(res.bodyText, info);
  if (embedded) {
    const inCount = embedded.inScopeAssets.length;
    const outCount = embedded.outOfScope.hosts.length + embedded.outOfScope.paths.length;
    return {
      ok: true,
      platform: info.platform,
      sourceUrl: info.webUrl || res.finalUrl || targetUrl,
      fetchedFrom: res.finalUrl || targetUrl,
      structured: embedded,
      policyText: embedded.policyText,
      fetchNote: `Fetched ${label} program "${embedded.programName}" (${inCount} in-scope, ${outCount} out-of-scope target(s)).`,
    };
  }

  const stripped = stripHtml(res.bodyText).slice(0, 60_000);
  if (stripped.length < 100 && info.isPlatform) {
    return {
      ok: false,
      error: 'SPA_EMPTY_BODY',
      needsPaste: true,
      detail: `${label} returned a client-rendered shell with no readable scope text for "${info.slug}". Copy the scope & rules from your browser and paste them directly into the chat.`,
    };
  }

  return {
    ok: true,
    platform: info.platform,
    sourceUrl: res.finalUrl || targetUrl,
    fetchedFrom: res.finalUrl || targetUrl,
    structured: null,
    policyText: stripped,
    fetchNote: `Fetched ${label} policy from ${res.finalUrl || targetUrl} (${stripped.length} chars).`,
  };
}

/**
 * Fetch ANY bug bounty platform URL (HackerOne, YesWeHack, Bugcrowd, Intigriti,
 * Immunefi, Federacy, HackenProof, Yogosha, OpenBugBounty, Cantina, Huntr,
 * security.txt, or any public HTTPS policy URL) safely.
 *
 * Returns { ok, sourceUrl, platform, structured, policyText, fetchNote }
 * or { ok: false, error, detail, needsPaste: boolean }.
 */
async function fetchProgramUrl(rawUrl, { assertPublicHost, fetchImpl = global.fetch, timeoutMs = DEFAULT_FETCH_TIMEOUT_MS, _depth = 0 } = {}) {
  const url = String(rawUrl || '').trim();
  if (!url) return { ok: false, error: 'MISSING_URL', detail: 'Provide a program URL' };

  /* Validate the user-supplied URL strictly BEFORE any platform URL rewriting */
  let parsedOriginal;
  try { parsedOriginal = new URL(url); } catch (_) {
    return { ok: false, status: 400, error: 'INVALID_URL', detail: 'URL is malformed' };
  }
  if (parsedOriginal.protocol !== 'https:') {
    return { ok: false, status: 400, error: 'HTTPS_REQUIRED', detail: 'Only https:// URLs are allowed for program intake' };
  }
  if (parsedOriginal.username || parsedOriginal.password) {
    return { ok: false, status: 400, error: 'CREDENTIALS_FORBIDDEN', detail: 'URL must not contain embedded credentials' };
  }
  /* Pre-check SSRF on the original host before consulting any external mirror/API */
  if (typeof assertPublicHost === 'function') {
    const check = await assertPublicHost(parsedOriginal.hostname);
    if (!check || !check.ok) {
      return {
        ok: false,
        status: 403,
        error: 'SSRF_BLOCKED',
        detail: (check && check.reason) || `Host ${parsedOriginal.hostname} is not a public host`,
      };
    }
  } else if (net.isIP(parsedOriginal.hostname) || parsedOriginal.hostname === 'localhost' || parsedOriginal.hostname.endsWith('.local')) {
    return { ok: false, status: 403, error: 'SSRF_BLOCKED', detail: `Host ${parsedOriginal.hostname} is not permitted` };
  }

  const info = parsePlatformProgramUrl(url);
  if (!info) {
    return { ok: false, status: 400, error: 'INVALID_URL', detail: 'URL is malformed' };
  }

  /* ----------------------------------------------------------- YesWeHack */
  if (info.platform === 'yeswehack') {
    /* 1. Try YesWeHack's public JSON API first */
    const apiRes = await safeHttpsGet(info.apiUrl, {
      assertPublicHost,
      fetchImpl,
      accept: 'application/json',
      timeoutMs,
    });
    if (isFatalUrlError(apiRes)) return apiRes;
    if (apiRes.ok && apiRes.bodyText) {
      try {
        const json = JSON.parse(apiRes.bodyText);
        const structured = parseYesWeHackProgramJson(json, info.webUrl);
        if (structured) {
          return {
            ok: true,
            platform: 'yeswehack',
            sourceUrl: info.webUrl,
            fetchedFrom: info.apiUrl,
            structured,
            policyText: structured.policyText,
            fetchNote: `Fetched YesWeHack public program JSON for "${structured.programName}" (${structured.inScopeAssets.length} in-scope, ${structured.outOfScope.hosts.length + structured.outOfScope.paths.length} out-of-scope target(s)).`,
          };
        }
      } catch (_) { /* fall through */ }
    }
    const apiGate = looksLikeChallengeOrLogin(apiRes.status, apiRes.contentType || '', apiRes.bodyText || '');
    if (apiGate.blocked && apiRes.status !== 429) {
      return {
        ok: false,
        error: 'AUTH_OR_CHALLENGE_REQUIRED',
        status: apiRes.status,
        needsPaste: true,
        detail: `YesWeHack returned ${apiGate.reason} for "${info.slug}". Private/authenticated programs cannot be fetched unauthenticated — copy the program scope & rules from your browser and paste them directly into this chat.`,
      };
    }

    /* 2. If API was rate-limited / down, try public bounty-targets dataset */
    const feedHit = await lookupBountyTargetsFeed(info, { safeHttpsGet, assertPublicHost, fetchImpl, timeoutMs });
    if (feedHit && feedHit.ok) return buildFeedSuccess(info, feedHit);

    /* 3. Fall back to the public YesWeHack HTML page */
    return fetchHtmlOrEmbedded(info.webUrl, info, { assertPublicHost, fetchImpl, timeoutMs });
  }

  /* ----------------------------------------------------------- HackerOne */
  if (info.platform === 'hackerone') {
    /* 1. Public HackerOne directory dataset (reliable even when hackerone.com HTML is Cloudflare/SPA gated) */
    const feedHit = await lookupBountyTargetsFeed(info, { safeHttpsGet, assertPublicHost, fetchImpl, timeoutMs });
    if (feedHit && feedHit.ok) return buildFeedSuccess(info, feedHit);

    /* 2. HackerOne official scope CSV endpoint (catches brand-new programs not yet in hourly dump) */
    if (info.csvUrl) {
      const csvRes = await safeHttpsGet(info.csvUrl, {
        assertPublicHost,
        fetchImpl,
        accept: 'text/csv,text/plain;q=0.9',
        timeoutMs,
      });
      if (isFatalUrlError(csvRes)) return csvRes;
      if (csvRes.ok && csvRes.bodyText && !looksLikeChallengeOrLogin(csvRes.status, csvRes.contentType || '', csvRes.bodyText).blocked) {
        const structured = parseHackerOneCsv(csvRes.bodyText, info.slug, info.webUrl);
        if (structured) {
          return {
            ok: true,
            platform: 'hackerone',
            sourceUrl: info.webUrl,
            fetchedFrom: info.csvUrl,
            structured,
            policyText: structured.policyText,
            fetchNote: `Fetched HackerOne scope CSV for "${structured.programName}" (${structured.inScopeAssets.length} in-scope, ${structured.outOfScope.hosts.length + structured.outOfScope.paths.length} out-of-scope target(s)). Paste any extra policy rules into chat if needed.`,
          };
        }
      }
    }

    /* 3. Public HackerOne web page fallback (if accessible & readable) */
    const webResult = await fetchHtmlOrEmbedded(info.webUrl, info, { assertPublicHost, fetchImpl, timeoutMs });
    if (webResult.ok) return webResult;
    return {
      ok: false,
      error: webResult.error || 'AUTH_OR_CHALLENGE_REQUIRED',
      status: webResult.status,
      needsPaste: true,
      detail: `HackerOne program "${info.slug}" was not found in the public HackerOne scope directory and the web page could not be read unauthenticated (${webResult.detail || 'private or anti-bot protected'}). Copy the scope & policy from HackerOne and paste it directly into this chat.`,
    };
  }

  /* ----------------------------------------------------------- Intigriti */
  if (info.platform === 'intigriti') {
    /* 1. Try Intigriti's official public program JSON API first */
    if (info.apiUrl) {
      const apiRes = await safeHttpsGet(info.apiUrl, {
        assertPublicHost,
        fetchImpl,
        accept: 'application/json',
        timeoutMs,
      });
      if (isFatalUrlError(apiRes)) return apiRes;
      if (apiRes.ok && apiRes.bodyText) {
        try {
          const json = JSON.parse(apiRes.bodyText);
          const structured = parseIntigritiProgramJson(json, info.webUrl);
          if (structured && (structured.inScopeAssets.length || structured.policyText.length > 80)) {
            return {
              ok: true,
              platform: 'intigriti',
              sourceUrl: info.webUrl,
              fetchedFrom: info.apiUrl,
              structured,
              policyText: structured.policyText,
              fetchNote: `Fetched Intigriti public program JSON for "${structured.programName}" (${structured.inScopeAssets.length} in-scope, ${structured.outOfScope.hosts.length + structured.outOfScope.paths.length} out-of-scope target(s)).`,
            };
          }
        } catch (_) { /* fall through */ }
      }
    }

    /* 2. Public bounty-targets dataset fallback */
    const feedHit = await lookupBountyTargetsFeed(info, { safeHttpsGet, assertPublicHost, fetchImpl, timeoutMs });
    if (feedHit && feedHit.ok) return buildFeedSuccess(info, feedHit);

    /* 3. Web page fallback */
    return fetchHtmlOrEmbedded(info.webUrl, info, { assertPublicHost, fetchImpl, timeoutMs });
  }

  /* ------------------------------------------------ Bugcrowd & Federacy */
  if (info.platform === 'bugcrowd' || info.platform === 'federacy') {
    const feedHit = await lookupBountyTargetsFeed(info, { safeHttpsGet, assertPublicHost, fetchImpl, timeoutMs });
    if (feedHit && feedHit.ok) return buildFeedSuccess(info, feedHit);
    return fetchHtmlOrEmbedded(info.webUrl, info, { assertPublicHost, fetchImpl, timeoutMs });
  }

  /* ------------------------------------------------------------ Immunefi */
  if (info.platform === 'immunefi') {
    const primary = await fetchHtmlOrEmbedded(info.webUrl, info, { assertPublicHost, fetchImpl, timeoutMs });
    if (primary.ok) return primary;
    if (url !== info.webUrl) {
      const alt = await fetchHtmlOrEmbedded(url, info, { assertPublicHost, fetchImpl, timeoutMs });
      if (alt.ok) return alt;
    }
    return primary;
  }

  /* -------------------------------------------------------- security.txt */
  if (info.platform === 'security-txt') {
    const res = await safeHttpsGet(url, {
      assertPublicHost,
      fetchImpl,
      accept: 'text/plain, text/html;q=0.5',
      timeoutMs,
    });
    if (isFatalUrlError(res)) return res;
    if (!res.ok) {
      return {
        ok: false,
        error: res.error || `HTTP_${res.status}`,
        status: res.status,
        needsPaste: true,
        detail: `Could not fetch security.txt (${res.detail || `HTTP ${res.status}`}). Paste the program scope & rules directly into this chat.`,
      };
    }
    const sec = parseSecurityTxt(res.bodyText, res.finalUrl || url);
    if (_depth < 1 && sec.policies.length && sec.policies[0] !== (res.finalUrl || url)) {
      const policyRes = await fetchProgramUrl(sec.policies[0], { assertPublicHost, fetchImpl, timeoutMs, _depth: _depth + 1 });
      if (policyRes.ok) {
        return {
          ...policyRes,
          fetchNote: `Followed security.txt Policy link → ${policyRes.fetchNote}`,
          policyText: `${policyRes.policyText}\n\n--- security.txt (${res.finalUrl || url}) ---\n${sec.rawText}`.slice(0, 60_000),
        };
      }
    }
    return {
      ok: true,
      platform: 'security-txt',
      sourceUrl: res.finalUrl || url,
      fetchedFrom: res.finalUrl || url,
      structured: null,
      policyText: sec.rawText,
      fetchNote: `Fetched RFC 9116 security.txt from ${res.finalUrl || url} (${sec.rawText.length} chars).`,
    };
  }

  /* -------- HackenProof, Yogosha, OpenBugBounty, Cantina, Huntr, Custom */
  return fetchHtmlOrEmbedded(url, info, { assertPublicHost, fetchImpl, timeoutMs });
}

module.exports = {
  looksLikeChallengeOrLogin,
  readBoundedText,
  safeHttpsGet,
  fetchProgramUrl,
};
