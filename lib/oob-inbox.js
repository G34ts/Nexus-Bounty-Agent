'use strict';

/**
 * NEXUS-BOUNTY :: Phase 4.6 Correlated OOB Callback Inbox
 * ---------------------------------------------------------------------------
 * Issues DNS/HTTP-safe correlation nonces (`nx<14-hex>`) mapped back to
 * `(scanId, target, endpoint, param, artexTaskId, artexIntentId)`, and ingests
 * incoming OOB callbacks (from a self-hosted forwarder or Interactsh poller)
 * with strict secret redaction via `lib/redact.js`.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const redactor = require('./redact');

const ROOT = path.join(__dirname, '..');
const DEFAULT_STORE = path.join(ROOT, 'config', '.cache', 'oob-events.json');
const MAX_TOKENS = 500;
const MAX_EVENTS = 500;
const TOKEN_RE = /\b(nx[0-9a-f]{12,24})\b/i;

function storePath() {
  return process.env.NEXUS_OOB_STORE
    ? path.resolve(process.env.NEXUS_OOB_STORE)
    : DEFAULT_STORE;
}

function readState() {
  try {
    const doc = JSON.parse(fs.readFileSync(storePath(), 'utf8'));
    return {
      tokens: Array.isArray(doc && doc.tokens) ? doc.tokens : [],
      events: Array.isArray(doc && doc.events) ? doc.events : [],
    };
  } catch (_) {
    return { tokens: [], events: [] };
  }
}

function writeState(state) {
  const file = storePath();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  const payload = {
    tokens: (state.tokens || []).slice(-MAX_TOKENS),
    events: (state.events || []).slice(-MAX_EVENTS),
  };
  fs.writeFileSync(tmp, JSON.stringify(payload, null, 2), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, file);
}

function extractToken(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  const m = s.match(TOKEN_RE);
  return m ? m[1].toLowerCase() : '';
}

function cleanDomain(raw) {
  return String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/[^a-z0-9.-]/g, '')
    .slice(0, 180);
}

function issueToken({
  scanId = null,
  target = null,
  endpoint = null,
  param = null,
  artexTaskId = null,
  artexIntentId = null,
  note = null,
  oobDomain = null,
} = {}) {
  const token = `nx${crypto.randomBytes(7).toString('hex')}`;
  const domain = cleanDomain(oobDomain || process.env.NEXUS_OOB_DOMAIN || '');
  const record = {
    token,
    scanId: scanId ? String(scanId).slice(0, 80) : null,
    target: target ? redactor.scrub(String(target)).slice(0, 180) : null,
    endpoint: endpoint ? redactor.scrub(String(endpoint)).slice(0, 1024) : null,
    param: param ? redactor.scrub(String(param)).slice(0, 120) : null,
    artexTaskId: artexTaskId !== null && artexTaskId !== undefined ? String(artexTaskId).slice(0, 60) : null,
    artexIntentId: artexIntentId !== null && artexIntentId !== undefined ? String(artexIntentId).slice(0, 60) : null,
    note: note ? redactor.scrub(String(note)).slice(0, 400) : null,
    callbackHost: domain ? `${token}.${domain}` : null,
    callbackUrl: domain ? `https://${token}.${domain}/` : null,
    createdAt: new Date().toISOString(),
  };

  const state = readState();
  state.tokens.push(record);
  writeState(state);
  return { ok: true, ...record };
}

function recordCallback(input = {}) {
  const rawTokenCandidate = input.token || input.host || input.fullId || input.qname || input.path || input.url || '';
  const token = extractToken(rawTokenCandidate)
    || extractToken(input.path)
    || extractToken(input.host)
    || '';

  const state = readState();
  const correlation = token ? state.tokens.find((t) => t.token === token) || null : null;

  const cleanedHeaders = input.headers && typeof input.headers === 'object'
    ? redactor.headers(input.headers).headers
    : {};
  const rawBody = input.body !== undefined && input.body !== null
    ? (typeof input.body === 'string' ? input.body : JSON.stringify(input.body))
    : '';
  const cleanedBody = rawBody ? redactor.scrub(rawBody).slice(0, 1500) : '';

  const event = {
    id: `oob_${crypto.randomBytes(6).toString('hex')}`,
    token: token || null,
    correlated: Boolean(correlation),
    protocol: String(input.protocol || 'http').toLowerCase().slice(0, 16),
    method: input.method ? String(input.method).toUpperCase().slice(0, 12) : null,
    host: input.host ? redactor.scrub(String(input.host)).slice(0, 255) : null,
    path: input.path ? redactor.scrub(String(input.path)).slice(0, 500) : null,
    sourceIp: input.sourceIp || input.remoteAddress ? String(input.sourceIp || input.remoteAddress).slice(0, 64) : null,
    headers: cleanedHeaders,
    body: cleanedBody,
    receivedAt: input.receivedAt ? String(input.receivedAt).slice(0, 40) : new Date().toISOString(),
    correlation: correlation ? {
      scanId: correlation.scanId,
      target: correlation.target,
      endpoint: correlation.endpoint,
      param: correlation.param,
      artexTaskId: correlation.artexTaskId,
      artexIntentId: correlation.artexIntentId,
    } : null,
  };

  state.events.push(event);
  writeState(state);
  return { ok: true, event };
}

function listEvents({ scanId = '', correlatedOnly = false, limit = 100 } = {}) {
  const cap = Math.max(1, Math.min(MAX_EVENTS, Number(limit) || 100));
  const state = readState();
  let rows = [...state.events].reverse();
  if (correlatedOnly) rows = rows.filter((e) => e.correlated);
  if (scanId) rows = rows.filter((e) => e.correlation && e.correlation.scanId === String(scanId));
  return rows.slice(0, cap);
}

function listTokens({ scanId = '', limit = 100 } = {}) {
  const cap = Math.max(1, Math.min(MAX_TOKENS, Number(limit) || 100));
  const state = readState();
  let rows = [...state.tokens].reverse();
  if (scanId) rows = rows.filter((t) => t.scanId === String(scanId));
  return rows.slice(0, cap);
}

function summary() {
  const state = readState();
  return {
    oobDomain: cleanDomain(process.env.NEXUS_OOB_DOMAIN || '') || null,
    tokensIssued: state.tokens.length,
    totalEvents: state.events.length,
    correlatedEvents: state.events.filter((e) => e.correlated).length,
    uncorrelatedEvents: state.events.filter((e) => !e.correlated).length,
  };
}

module.exports = {
  storePath,
  extractToken,
  issueToken,
  recordCallback,
  listEvents,
  listTokens,
  summary,
};
