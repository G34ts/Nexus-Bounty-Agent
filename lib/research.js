'use strict';

/**
 * NEXUS-BOUNTY :: research candidate store
 * ---------------------------------------------------------------------------
 * `docs/research-intake.md` states the rule this module enforces:
 *
 *   research proposes, deterministic checks verify, a human decides.
 *
 * That document described a process with no storage behind it, so a candidate
 * lived in someone's notes until it became a template. This is the missing
 * store: one JSON file per candidate, with the source, licence and retrieval
 * hash recorded BEFORE anything is promoted.
 *
 * The promotion rule is the important part. A candidate cannot reach `promoted`
 * without a fixture and a control, because an unfixtured detector is how
 * `prototype-pollution` shipped a regex that matched `"polluted":false`. The
 * status ladder encodes that:
 *
 *   candidate -> needs-fixture -> needs-control -> fixture-proven -> promoted
 *                                    \-> rejected  (with a reason)
 *
 * A file per candidate (not one big JSON) so a diff is readable, one candidate
 * can be rejected without touching the rest, and a corrupt entry costs one lead.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const ROOT = path.join(__dirname, '..');
const DIR = process.env.NEXUS_RESEARCH_DIR
  ? path.resolve(process.env.NEXUS_RESEARCH_DIR)
  : path.join(ROOT, 'config', 'research', 'candidates');

/** The only statuses a candidate can hold. Anything else is a typo. */
const STATUSES = [
  'candidate',
  'needs-source-review',
  'needs-fixture',
  'needs-control',
  'fixture-proven',
  'promoted',
  'rejected',
  'stale',
];

/* A promotion requires BOTH a fixture and a control. This is the gate that the
   intake policy describes in prose and that nothing was enforcing. */
const PROMOTABLE = new Set(['fixture-proven']);

function slugify(value) {
  return String(value || '')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
}

function fileFor(id) {
  return path.join(DIR, `${slugify(id)}.json`);
}

/** Shape validation. Returns {ok, error, detail} — never throws on bad input. */
function validate(record = {}) {
  if (!record || typeof record !== 'object') return { ok: false, error: 'NOT_AN_OBJECT' };
  const id = slugify(record.id);
  if (!id) return { ok: false, error: 'MISSING_ID', detail: 'a candidate needs an id' };
  const source = record.source || {};
  if (!source.url || !/^https?:\/\//i.test(String(source.url))) {
    return { ok: false, error: 'MISSING_SOURCE_URL', detail: 'a candidate must cite an http(s) source' };
  }
  if (!source.license) {
    return { ok: false, error: 'MISSING_LICENSE', detail: 'record the source licence; restricted text must not be copied' };
  }
  if (!record.class) return { ok: false, error: 'MISSING_CLASS', detail: 'class is the weakness family' };
  /* The intake policy requires a stated false-positive guard. A candidate with
     no reject condition is a hunch, and hunches are what get closed as
     informative. */
  if (!record.falsePositiveGuard) {
    return { ok: false, error: 'MISSING_FP_GUARD', detail: 'state what would make this a false positive' };
  }
  if (record.status && !STATUSES.includes(record.status)) {
    return { ok: false, error: 'BAD_STATUS', detail: `${record.status} not in ${STATUSES.join(', ')}` };
  }
  return { ok: true, id };
}

function readOne(id) {
  try {
    const raw = JSON.parse(fs.readFileSync(fileFor(id), 'utf8'));
    if (!raw || !raw.id) return null;
    return raw;
  } catch (_) {
    return null;
  }
}

function list() {
  let files = [];
  try {
    files = fs.readdirSync(DIR).filter((name) => name.endsWith('.json'));
  } catch (_) {
    return [];
  }
  return files
    .map((name) => readOne(name.replace(/\.json$/, '')))
    .filter(Boolean)
    .map((record) => ({
      id: record.id,
      class: record.class,
      status: record.status || 'candidate',
      source: record.source && record.source.url ? record.source.url : null,
      license: record.source && record.source.license ? record.source.license : null,
      retrievedAt: record.source && record.source.retrievedAt ? record.source.retrievedAt : null,
      fixture: record.fixture || null,
      promoted: record.status === 'promoted',
    }))
    .sort((a, b) => String(a.id).localeCompare(String(b.id)));
}

function get(id) {
  return readOne(slugify(id));
}

function write(record) {
  fs.mkdirSync(DIR, { recursive: true });
  const target = fileFor(record.id);
  const tmp = `${target}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(record, null, 1)}\n`, 'utf8');
  fs.renameSync(tmp, target);
  return record;
}

/**
 * Add or replace a candidate. `contentHash` of the extracted facts is recorded
 * so a later re-fetch of the same source can be told apart from a silently
 * edited one.
 */
function add(input = {}) {
  const checked = validate(input);
  if (!checked.ok) return { ok: false, error: checked.error, detail: checked.detail || '' };
  const existing = readOne(checked.id);
  const record = {
    id: checked.id,
    class: String(input.class).slice(0, 80),
    severity: input.severity || null,
    source: {
      url: String(input.source.url).slice(0, 500),
      title: input.source.title ? String(input.source.title).slice(0, 300) : null,
      publishedAt: input.source.publishedAt || null,
      retrievedAt: input.source.retrievedAt || new Date().toISOString().slice(0, 10),
      license: String(input.source.license).slice(0, 120),
      contentHash: input.source.contentHash || crypto
        .createHash('sha256')
        .update(JSON.stringify({
          class: input.class,
          precondition: input.precondition || null,
          requestShape: input.requestShape || null,
          expectedSignal: input.expectedSignal || null,
        }))
        .digest('hex')
        .slice(0, 32),
    },
    affected: input.affected || null,
    precondition: input.precondition ? String(input.precondition).slice(0, 500) : null,
    requestShape: input.requestShape || null,
    expectedSignal: input.expectedSignal ? String(input.expectedSignal).slice(0, 500) : null,
    falsePositiveGuard: String(input.falsePositiveGuard).slice(0, 500),
    fixture: input.fixture || null,
    control: input.control || null,
    status: input.status || (existing ? existing.status : 'candidate'),
    review: existing && existing.review ? existing.review : null,
    notes: Array.isArray(input.notes) ? input.notes.slice(0, 20) : (existing && existing.notes) || [],
    createdAt: existing && existing.createdAt ? existing.createdAt : new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  return { ok: true, candidate: write(record), replaced: Boolean(existing) };
}

/**
 * Move a candidate along the ladder. `promoted` is refused unless the record
 * already holds a fixture AND a control — the whole point of the store.
 */
function setStatus(id, status, { reason = '', reviewer = 'operator', fixture = null, control = null } = {}) {
  if (!STATUSES.includes(status)) {
    return { ok: false, error: 'BAD_STATUS', detail: `${status} not in ${STATUSES.join(', ')}` };
  }
  const record = readOne(slugify(id));
  if (!record) return { ok: false, error: 'NOT_FOUND', detail: 'no candidate with that id' };
  if (status === 'promoted' && !PROMOTABLE.has(record.status)) {
    return {
      ok: false,
      error: 'PROMOTION_GATE',
      detail: `only a fixture-proven candidate can be promoted; this one is "${record.status || 'candidate'}"`,
    };
  }
  if (fixture) record.fixture = fixture;
  if (control) record.control = control;
  if (status === 'promoted' && (!record.fixture || !record.control)) {
    return {
      ok: false,
      error: 'PROMOTION_GATE',
      detail: 'a promoted candidate needs both a fixture and a control recorded',
    };
  }
  record.status = status;
  record.updatedAt = new Date().toISOString();
  record.review = { status, reason: String(reason).slice(0, 500), reviewer: String(reviewer).slice(0, 80), at: record.updatedAt };
  return { ok: true, candidate: write(record) };
}

function remove(id) {
  try {
    fs.unlinkSync(fileFor(id));
    return { ok: true, id: slugify(id) };
  } catch (err) {
    return { ok: false, error: 'NOT_FOUND', detail: String(err.message || err) };
  }
}

/** Counts for the console and the CLI stats line. */
function counts() {
  const all = list();
  const byStatus = {};
  for (const record of all) byStatus[record.status] = (byStatus[record.status] || 0) + 1;
  return {
    total: all.length,
    byStatus,
    promoted: all.filter((r) => r.status === 'promoted').length,
    withFixture: all.filter((r) => Boolean(r.fixture)).length,
    byClass: all.reduce((acc, r) => {
      acc[r.class] = (acc[r.class] || 0) + 1;
      return acc;
    }, {}),
  };
}

module.exports = { DIR, STATUSES, PROMOTABLE, slugify, validate, list, get, add, setStatus, remove, counts, write };