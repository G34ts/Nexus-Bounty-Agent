'use strict';

/**
 * NEXUS-BOUNTY :: Phase 2 ARTEX -> Nexus Proof Lab Promotion Planner
 * ---------------------------------------------------------------------------
 * Pure planning, normalization, and traffic-scrubbing helpers for promoting an
 * ARTEX exploration finding into a Nexus unreviewed candidate for Proof Lab
 * verification.
 *
 * Epistemic contract:
 *   - Promoted findings ALWAYS enter Nexus unverified (`verified: false`,
 *     `technical_assessment: 'unreviewed'`, `reporting_disposition: 'not_assessed'`),
 *     so `proofGate.isReportable(finding)` is ALWAYS `false` until proven in
 *     Nexus Proof Lab or confirmed by the operator.
 *   - Never silently creates a duplicate behind a Nexus `refuted` or `closed:*`
 *     verdict (`planPromotion` returns `action: 'conflict'` unless the operator
 *     passes `forceConflict: true`).
 *   - Every traffic header, cookie, token, and body is passed through
 *     `lib/redact.js` before returning a replay draft or persisting `raw_proof`.
 */

const { scrub } = require('./redact');
const artexClient = require('./artex-client');

const SENSITIVE_HEADER_RE = /^(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token)$/i;

function mapArtexSeverity(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'critical' || s === 'crit') return 'Critical';
  if (s === 'high') return 'High';
  if (s === 'medium' || s === 'med' || s === 'moderate') return 'Med';
  if (s === 'low') return 'Low';
  return 'Info';
}

function scrubText(text, maxLen = 4000) {
  const s = String(text || '');
  if (!s) return '';
  return scrub(s).slice(0, maxLen);
}

function scrubHeaders(rawHeaders) {
  const out = {};
  if (!rawHeaders) return out;
  if (Array.isArray(rawHeaders)) {
    for (const entry of rawHeaders) {
      if (typeof entry === 'string') {
        const idx = entry.indexOf(':');
        if (idx <= 0) continue;
        const k = entry.slice(0, idx).trim();
        const v = entry.slice(idx + 1).trim();
        if (!k) continue;
        out[k] = SENSITIVE_HEADER_RE.test(k) ? '[REDACTED]' : scrubText(v, 500);
      } else if (entry && typeof entry === 'object') {
        const k = String(entry.name || entry.key || '').trim();
        const v = String(entry.value ?? '');
        if (!k) continue;
        out[k] = SENSITIVE_HEADER_RE.test(k) ? '[REDACTED]' : scrubText(v, 500);
      }
    }
    return out;
  }
  if (typeof rawHeaders === 'object') {
    for (const [k, v] of Object.entries(rawHeaders)) {
      const key = String(k || '').trim();
      if (!key) continue;
      const val = Array.isArray(v) ? v.join(', ') : String(v ?? '');
      out[key] = SENSITIVE_HEADER_RE.test(key) ? '[REDACTED]' : scrubText(val, 500);
    }
  }
  return out;
}

function firstUrlInText(text) {
  const m = String(text || '').match(/https?:\/\/[^\s"'<>)\]]+/i);
  return m ? m[0].replace(/[.,;]+$/, '') : '';
}

function extractTrafficItems(trafficData) {
  if (!trafficData) return [];
  if (Array.isArray(trafficData)) return trafficData;
  if (Array.isArray(trafficData.traffic)) return trafficData.traffic;
  if (Array.isArray(trafficData.exchanges)) return trafficData.exchanges;
  if (Array.isArray(trafficData.items)) return trafficData.items;
  if (Array.isArray(trafficData.records)) return trafficData.records;
  if (trafficData.request || trafficData.url || trafficData.req) return [trafficData];
  return [];
}

function extractEndpointFromFinding(artexFinding = {}, trafficData = null) {
  const direct = String(artexFinding.endpoint || artexFinding.url || artexFinding.target || '').trim();
  if (/^https?:\/\//i.test(direct)) return direct;

  const items = extractTrafficItems(trafficData);
  for (const it of items) {
    const req = it && (it.request || it.req || it);
    const u = String((req && (req.url || req.uri)) || it?.url || '').trim();
    if (/^https?:\/\//i.test(u)) return u;
  }

  const fromEvidence = firstUrlInText(
    typeof artexFinding.evidence === 'string'
      ? artexFinding.evidence
      : JSON.stringify(artexFinding.evidence || ''),
  );
  if (fromEvidence) return fromEvidence;

  const fromSummary = firstUrlInText(artexFinding.summary || artexFinding.description || '');
  if (fromSummary) return fromSummary;

  return direct;
}

/**
 * Extract a scrubbed, Proof-Lab-ready replay draft from ARTEX bound traffic
 * (falling back gracefully to the finding's endpoint if no traffic was bound).
 */
function extractReplayDraft(trafficData, artexFinding = {}) {
  const items = extractTrafficItems(trafficData);
  const first = items[0] || null;
  const reqObj = first && (first.request || first.req || first);
  const resObj = first && (first.response || first.res || null);

  const rawUrl = String(
    (reqObj && (reqObj.url || reqObj.uri))
    || first?.url
    || extractEndpointFromFinding(artexFinding, trafficData)
    || '',
  ).trim();

  const method = String((reqObj && reqObj.method) || first?.method || 'GET').trim().toUpperCase().slice(0, 12) || 'GET';
  const headers = scrubHeaders((reqObj && reqObj.headers) || first?.request_headers || first?.headers || {});
  const rawBody = (reqObj && (reqObj.body ?? reqObj.data)) ?? first?.request_body ?? first?.body ?? '';
  const body = rawBody
    ? scrubText(typeof rawBody === 'string' ? rawBody : JSON.stringify(rawBody), 4000)
    : '';
  const status = Number((resObj && (resObj.status || resObj.status_code)) ?? first?.status_code ?? first?.status ?? 0) || null;

  let pathname = '/';
  let scrubbedUrl = scrubText(rawUrl, 2048);
  try {
    const parsed = new URL(rawUrl);
    pathname = parsed.pathname + (parsed.search ? parsed.search : '');
    /* Scrub query param values that look like secrets while preserving path */
    scrubbedUrl = scrubText(parsed.toString(), 2048);
  } catch (_) {
    /* keep best-effort string */
  }

  return {
    method,
    url: scrubbedUrl,
    path: scrubText(pathname, 1024),
    headers,
    body,
    status,
    exchangesCount: items.length,
    source: first ? 'artex-traffic' : 'artex-finding',
  };
}

function scrubTrafficPreview(trafficData, maxItems = 5) {
  const items = extractTrafficItems(trafficData).slice(0, maxItems);
  return items.map((it, idx) => {
    const reqObj = it && (it.request || it.req || it);
    const resObj = it && (it.response || it.res || null);
    const rawReqBody = (reqObj && (reqObj.body ?? reqObj.data)) ?? it?.request_body ?? '';
    const rawResBody = (resObj && (resObj.body ?? resObj.data)) ?? it?.response_body ?? '';
    return {
      index: idx,
      method: String((reqObj && reqObj.method) || it?.method || 'GET').toUpperCase().slice(0, 12),
      url: scrubText((reqObj && (reqObj.url || reqObj.uri)) || it?.url || '', 2048),
      requestHeaders: scrubHeaders((reqObj && reqObj.headers) || it?.request_headers || {}),
      requestBody: rawReqBody ? scrubText(typeof rawReqBody === 'string' ? rawReqBody : JSON.stringify(rawReqBody), 2000) : '',
      status: Number((resObj && (resObj.status || resObj.status_code)) ?? it?.status_code ?? it?.status ?? 0) || null,
      responseHeaders: scrubHeaders((resObj && resObj.headers) || it?.response_headers || {}),
      responseBody: rawResBody ? scrubText(typeof rawResBody === 'string' ? rawResBody : JSON.stringify(rawResBody), 2000) : '',
    };
  });
}

function isNexusRefuted(nf) {
  if (!nf || typeof nf !== 'object') return false;
  if (String(nf.technical_assessment || '').toLowerCase() === 'refuted') return true;
  if (String(nf.triage || '').toLowerCase().startsWith('closed:')) return true;
  return false;
}

function matchesArtexProvenance(nf, taskId, findingId) {
  if (!nf || !nf.raw_proof || !findingId) return false;
  try {
    const parsed = JSON.parse(nf.raw_proof);
    if (!parsed || parsed.source !== 'artex') return false;
    const sameFinding = String(parsed.artexFindingId || '') === String(findingId);
    const sameTask = !taskId || String(parsed.artexTaskId || '') === String(taskId);
    return sameFinding && sameTask;
  } catch (_) {
    return false;
  }
}

/**
 * Deterministic promotion verdict against Nexus's finding ledger:
 *   - 'conflict': matches a Nexus `refuted` or `closed:*` row and `!forceConflict`
 *   - 'existing': matches an open/confirmed Nexus row on the same identity key or ARTEX provenance
 *   - 'create':   new unreviewed candidate (or explicit override of a refuted row)
 */
function planPromotion({
  nexusFindings = [],
  artexFinding = {},
  taskId = null,
  forceConflict = false,
} = {}) {
  const key = artexClient.findingIdentityKey(artexFinding);
  const fid = artexFinding.id ?? artexFinding.finding_id ?? null;

  const hits = [];
  for (const nf of Array.isArray(nexusFindings) ? nexusFindings : []) {
    if (!nf) continue;
    const nKey = artexClient.findingIdentityKey(nf);
    if (nKey === key || matchesArtexProvenance(nf, taskId, fid)) {
      hits.push(nf);
    }
  }

  const refutedHit = hits.find(isNexusRefuted) || null;
  const openHit = hits.find((nf) => !isNexusRefuted(nf)) || null;

  if (refutedHit && !forceConflict) {
    return {
      action: 'conflict',
      key,
      conflictingFinding: refutedHit,
      detail: `Matches refuted/closed Nexus finding #${refutedHit.id} (${refutedHit.technical_assessment || refutedHit.triage || 'refuted'}${refutedHit.review_reason ? `: ${refutedHit.review_reason}` : ''}). Review prior reconstruction or explicitly override as an unverified candidate.`,
    };
  }

  if (openHit) {
    return {
      action: 'existing',
      key,
      existingFinding: openHit,
    };
  }

  return {
    action: 'create',
    key,
    conflictOverride: Boolean(refutedHit && forceConflict),
    conflictingFinding: refutedHit || null,
  };
}

function normalizeArtexFindingForNexus(artexFinding = {}, {
  taskId = null,
  scanId = null,
  traffic = null,
  conflictOverride = false,
  conflictingFindingId = null,
} = {}) {
  const endpoint = extractEndpointFromFinding(artexFinding, traffic);
  const replayDraft = extractReplayDraft(traffic, { ...artexFinding, endpoint });
  const vulnclass = String(artexFinding.vulnclass || artexFinding.category || artexFinding.type || 'general')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .slice(0, 64) || 'general';
  const findingId = String(artexFinding.id || artexFinding.finding_id || '');
  const title = scrubText(artexFinding.name || artexFinding.title || `ARTEX ${vulnclass} candidate`, 450);
  const severity = mapArtexSeverity(artexFinding.severity);

  const evidenceStr = artexFinding.evidence
    ? scrubText(typeof artexFinding.evidence === 'string' ? artexFinding.evidence : JSON.stringify(artexFinding.evidence), 6000)
    : '';

  const proofPayload = {
    source: 'artex',
    artexTaskId: taskId !== null && taskId !== undefined ? String(taskId) : null,
    artexFindingId: findingId || null,
    scanId: scanId ? String(scanId) : null,
    vulnclass,
    poeLevel: Number(artexFinding.poe_level ?? artexFinding.poeLevel) || 0,
    verificationStatus: String(artexFinding.verification_status || artexFinding.verificationStatus || artexFinding.status || 'unverified').slice(0, 40),
    summary: scrubText(artexFinding.summary || artexFinding.description || '', 2000),
    evidence: evidenceStr || null,
    replayRequest: replayDraft,
    conflictOverride: Boolean(conflictOverride),
    conflictingFindingId: conflictingFindingId || null,
    promotedAt: new Date().toISOString(),
  };

  return {
    title,
    severity,
    endpoint: scrubText(endpoint, 2048),
    templateId: `artex:${vulnclass}`,
    tags: `artex,${vulnclass}${conflictOverride ? ',conflict-override' : ''}`,
    rawProof: JSON.stringify(proofPayload, null, 2),
    identityKey: artexClient.findingIdentityKey({ ...artexFinding, endpoint }),
    replayDraft,
  };
}

module.exports = {
  mapArtexSeverity,
  extractEndpointFromFinding,
  extractReplayDraft,
  scrubTrafficPreview,
  planPromotion,
  normalizeArtexFindingForNexus,
  isNexusRefuted,
};
