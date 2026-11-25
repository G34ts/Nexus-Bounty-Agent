'use strict';

/**
 * NEXUS-BOUNTY :: Staged script improvement proposals (ARTEX -> Operator review)
 * ---------------------------------------------------------------------------
 * Per docs/research-intake.md, an LLM never writes executable code directly
 * into lib/scripts/templates/*.js (untrusted target output could otherwise
 * become prompt-injection -> arbitrary Node.js execution).
 *
 * Instead, ARTEX submits structured, redacted, non-executable improvement
 * proposals here (`config/research/proposals.json`). The operator inspects,
 * approves/rejects, and promotes vetted changes alongside a fixture test.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const redactor = require('./redact');

const DEFAULT_PATH = path.join(__dirname, '..', 'config', 'research', 'proposals.json');
const SCRIPT_ID_RE = /^(?:new:)?[a-z0-9][a-z0-9-]{1,63}$/;
const CVE_RE = /^CVE-\d{4}-\d{4,7}$/i;
const ALLOWED_KINDS = new Set([
  'improve_matcher',
  'false_positive_guard',
  'waf_bypass',
  'new_check',
  'kev_mapping',
]);
const ALLOWED_STATUS = new Set(['pending_review', 'approved', 'rejected', 'applied']);
const MAX_PROPOSALS = 200;

function storePath() {
  return process.env.NEXUS_SCRIPT_PROPOSALS_PATH
    ? path.resolve(process.env.NEXUS_SCRIPT_PROPOSALS_PATH)
    : DEFAULT_PATH;
}

function readAll() {
  try {
    const raw = fs.readFileSync(storePath(), 'utf8');
    const doc = JSON.parse(raw);
    return Array.isArray(doc && doc.proposals) ? doc.proposals : [];
  } catch (_) {
    return [];
  }
}

function writeAll(proposals) {
  const file = storePath();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify({ proposals: proposals.slice(0, MAX_PROPOSALS) }, null, 2), 'utf8');
  fs.renameSync(tmp, file);
}

function list({ status = '', scriptId = '', limit = 50 } = {}) {
  let rows = readAll();
  const st = String(status || '').trim().toLowerCase();
  const sid = String(scriptId || '').trim().toLowerCase();
  if (st) rows = rows.filter((r) => String(r.status || '').toLowerCase() === st);
  if (sid) rows = rows.filter((r) => String(r.scriptId || '').toLowerCase() === sid);
  const n = Math.max(1, Math.min(200, Number(limit) || 50));
  return rows.slice(0, n);
}

function get(id) {
  const target = String(id || '').trim();
  if (!target) return null;
  return readAll().find((r) => r.id === target) || null;
}

function create(input = {}, { scriptRegistry = null } = {}) {
  const scriptId = String(input.scriptId || '').trim().toLowerCase();
  if (!SCRIPT_ID_RE.test(scriptId)) {
    return { ok: false, error: 'INVALID_SCRIPT_ID', detail: 'scriptId must be lowercase kebab-case (or new:<slug>)' };
  }
  const kind = String(input.kind || 'improve_matcher').trim().toLowerCase();
  if (!ALLOWED_KINDS.has(kind)) {
    return {
      ok: false,
      error: 'INVALID_KIND',
      detail: `kind must be one of: ${[...ALLOWED_KINDS].join(', ')}`,
    };
  }
  const title = redactor.scrub(String(input.title || '').trim()).slice(0, 160);
  if (title.length < 4) {
    return { ok: false, error: 'INVALID_TITLE', detail: 'title must be at least 4 characters' };
  }
  const rationale = redactor.scrub(String(input.rationale || '').trim()).slice(0, 2000);
  if (rationale.length < 10) {
    return { ok: false, error: 'INVALID_RATIONALE', detail: 'rationale must be at least 10 characters' };
  }
  const suggestedChange = redactor.scrub(String(input.suggestedChange || '').trim()).slice(0, 6000);
  if (suggestedChange.length < 10) {
    return { ok: false, error: 'INVALID_CHANGE', detail: 'suggestedChange must be at least 10 characters' };
  }

  const rawEvidence = input.evidence === undefined || input.evidence === null
    ? ''
    : (typeof input.evidence === 'string' ? input.evidence : JSON.stringify(input.evidence));
  const evidence = redactor.scrub(rawEvidence.trim()).slice(0, 2000);

  const cves = Array.isArray(input.cves)
    ? [...new Set(input.cves.map((c) => String(c || '').trim().toUpperCase()).filter((c) => CVE_RE.test(c)))].slice(0, 20)
    : [];

  const existingScript = (!scriptId.startsWith('new:') && scriptRegistry && typeof scriptRegistry.get === 'function')
    ? scriptRegistry.get(scriptId)
    : null;

  const now = new Date().toISOString();
  const proposal = {
    id: `prop_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`,
    scriptId,
    existingScript: Boolean(existingScript),
    existingProofVersion: existingScript ? existingScript.proofVersion : null,
    kind,
    title,
    rationale,
    suggestedChange,
    evidence: evidence || null,
    cves,
    sourceTaskId: input.taskId ? String(input.taskId).slice(0, 64) : null,
    sourceScanId: input.scanId ? String(input.scanId).slice(0, 80) : null,
    status: 'pending_review',
    reviewNote: null,
    createdAt: now,
    updatedAt: now,
  };

  const all = readAll();
  all.unshift(proposal);
  writeAll(all);
  return { ok: true, proposal };
}

function review(id, { status, note = '' } = {}) {
  const st = String(status || '').trim().toLowerCase();
  if (!ALLOWED_STATUS.has(st)) {
    return { ok: false, error: 'INVALID_STATUS', detail: `status must be one of: ${[...ALLOWED_STATUS].join(', ')}` };
  }
  const all = readAll();
  const idx = all.findIndex((r) => r.id === String(id || '').trim());
  if (idx < 0) return { ok: false, error: 'PROPOSAL_NOT_FOUND', detail: 'proposal not found' };
  all[idx] = {
    ...all[idx],
    status: st,
    reviewNote: note ? redactor.scrub(String(note).trim()).slice(0, 1000) : all[idx].reviewNote,
    updatedAt: new Date().toISOString(),
  };
  writeAll(all);
  return { ok: true, proposal: all[idx] };
}

module.exports = {
  ALLOWED_KINDS,
  ALLOWED_STATUS,
  list,
  get,
  create,
  review,
};
