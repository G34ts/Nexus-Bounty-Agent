'use strict';

/**
 * NEXUS-BOUNTY :: Program Intake — SSRF-Hardened Program URL Fetcher
 * Extracted from lib/program-intake-llm.js (Phase 3A).
 */

const {
  MAX_FETCH_BYTES,
  DEFAULT_FETCH_TIMEOUT_MS,
  MAX_REDIRECTS,
} = require('./scope-filter');
const {
  stripHtml,
  parseYesWeHackUrl,
  parseYesWeHackProgramJson,
} = require('./yeswehack');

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

async function safeHttpsGet(rawUrl, { assertPublicHost, fetchImpl = global.fetch, accept = 'application/json, text/html;q=0.9', timeoutMs = DEFAULT_FETCH_TIMEOUT_MS } = {}) {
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
    const bodyText = await readBoundedText(res, MAX_FETCH_BYTES);
    return { ok: res.ok, status: res.status, finalUrl: parsed.toString(), contentType, bodyText };
  }
  return { ok: false, status: 502, error: 'TOO_MANY_REDIRECTS', detail: 'Program URL exceeded redirect cap' };
}

/**
 * Fetch a YesWeHack (or general HTTPS) program URL safely.
 * Returns { ok, sourceUrl, platform, structured, policyText, fetchNote }
 * or { ok: false, error, detail, needsPaste: boolean }.
 */
async function fetchProgramUrl(rawUrl, { assertPublicHost, fetchImpl = global.fetch, timeoutMs = DEFAULT_FETCH_TIMEOUT_MS } = {}) {
  const url = String(rawUrl || '').trim();
  if (!url) return { ok: false, error: 'MISSING_URL', detail: 'Provide a program URL' };

  /* Validate the user-supplied URL strictly BEFORE rewriting YesWeHack URLs */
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

  const ywh = parseYesWeHackUrl(url);
  if (ywh) {
    /* 1. Try YesWeHack's public JSON API first */
    const apiRes = await safeHttpsGet(ywh.apiUrl, {
      assertPublicHost,
      fetchImpl,
      accept: 'application/json',
      timeoutMs,
    });
    if (apiRes.error === 'SSRF_BLOCKED' || apiRes.error === 'HTTPS_REQUIRED' || apiRes.error === 'INVALID_URL') {
      return apiRes;
    }
    if (apiRes.ok && apiRes.bodyText) {
      try {
        const json = JSON.parse(apiRes.bodyText);
        const structured = parseYesWeHackProgramJson(json, ywh.webUrl);
        if (structured) {
          return {
            ok: true,
            platform: 'yeswehack',
            sourceUrl: ywh.webUrl,
            fetchedFrom: ywh.apiUrl,
            structured,
            policyText: structured.policyText,
            fetchNote: `Fetched YesWeHack public program JSON for "${structured.programName}" (${structured.inScopeAssets.length} in-scope, ${structured.outOfScope.hosts.length + structured.outOfScope.paths.length} out-of-scope target(s)).`,
          };
        }
      } catch (_) { /* fall through to web page */ }
    }
    const apiGate = looksLikeChallengeOrLogin(apiRes.status, apiRes.contentType || '', apiRes.bodyText || '');
    if (apiGate.blocked) {
      return {
        ok: false,
        error: 'AUTH_OR_CHALLENGE_REQUIRED',
        status: apiRes.status,
        needsPaste: true,
        detail: `YesWeHack returned ${apiGate.reason} for "${ywh.slug}". Private/authenticated programs cannot be fetched unauthenticated — copy the program scope & rules from your browser and paste them directly into this chat.`,
      };
    }

    /* 2. Fall back to the public YesWeHack HTML page */
    const webRes = await safeHttpsGet(ywh.webUrl, {
      assertPublicHost,
      fetchImpl,
      accept: 'text/html,application/xhtml+xml;q=0.9',
      timeoutMs,
    });
    if (!webRes.ok) {
      const gate = looksLikeChallengeOrLogin(webRes.status, webRes.contentType || '', webRes.bodyText || '');
      return {
        ok: false,
        error: gate.blocked ? 'AUTH_OR_CHALLENGE_REQUIRED' : (webRes.error || `HTTP_${webRes.status}`),
        status: webRes.status,
        needsPaste: true,
        detail: gate.blocked
          ? `YesWeHack page requires login or verification (${gate.reason}). Paste the program's scope & rules text directly into the chat.`
          : `Could not fetch YesWeHack program (${webRes.detail || `HTTP ${webRes.status}`}). Paste the scope & rules text directly into the chat.`,
      };
    }
    const webGate = looksLikeChallengeOrLogin(webRes.status, webRes.contentType || '', webRes.bodyText || '');
    if (webGate.blocked) {
      return {
        ok: false,
        error: 'AUTH_OR_CHALLENGE_REQUIRED',
        status: webRes.status,
        needsPaste: true,
        detail: `YesWeHack page showed ${webGate.reason}. Paste the program scope & rules text directly into the chat.`,
      };
    }
    const stripped = stripHtml(webRes.bodyText).slice(0, 60_000);
    if (stripped.length < 100) {
      return {
        ok: false,
        error: 'SPA_EMPTY_BODY',
        needsPaste: true,
        detail: 'YesWeHack returned a client-rendered shell with no readable scope text. Copy the scope & rules from your browser and paste them directly into the chat.',
      };
    }
    return {
      ok: true,
      platform: 'yeswehack',
      sourceUrl: ywh.webUrl,
      fetchedFrom: webRes.finalUrl || ywh.webUrl,
      structured: null,
      policyText: stripped,
      fetchNote: `Fetched YesWeHack public page (${stripped.length} chars).`,
    };
  }

  /* Non-YesWeHack public HTTPS policy URL */
  const res = await safeHttpsGet(url, { assertPublicHost, fetchImpl, timeoutMs });
  if (!res.ok) {
    return {
      ok: false,
      error: res.error || `HTTP_${res.status}`,
      status: res.status,
      needsPaste: res.error !== 'SSRF_BLOCKED' && res.error !== 'HTTPS_REQUIRED' && res.error !== 'INVALID_URL',
      detail: res.detail || `HTTP ${res.status}`,
    };
  }
  const gate = looksLikeChallengeOrLogin(res.status, res.contentType || '', res.bodyText || '');
  if (gate.blocked) {
    return {
      ok: false,
      error: 'AUTH_OR_CHALLENGE_REQUIRED',
      status: res.status,
      needsPaste: true,
      detail: `${gate.reason}. Copy the policy text and paste it into the chat instead.`,
    };
  }

  let policyText = '';
  let structured = null;
  if ((res.contentType || '').includes('application/json')) {
    try {
      const json = JSON.parse(res.bodyText);
      structured = parseYesWeHackProgramJson(json, res.finalUrl || url);
      policyText = structured ? structured.policyText : JSON.stringify(json, null, 2).slice(0, 60_000);
    } catch (_) {
      policyText = res.bodyText.slice(0, 60_000);
    }
  } else {
    policyText = stripHtml(res.bodyText).slice(0, 60_000);
  }

  return {
    ok: true,
    platform: structured ? structured.platform : 'custom',
    sourceUrl: res.finalUrl || url,
    fetchedFrom: res.finalUrl || url,
    structured,
    policyText,
    fetchNote: `Fetched policy from ${res.finalUrl || url} (${policyText.length} chars).`,
  };
}

module.exports = {
  looksLikeChallengeOrLogin,
  readBoundedText,
  safeHttpsGet,
  fetchProgramUrl,
};
