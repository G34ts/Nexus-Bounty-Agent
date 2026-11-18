'use strict';

/**
 * NEXUS-BOUNTY :: class applicability
 * ---------------------------------------------------------------------------
 * The coverage ledger answers "what ran". This module answers the question that
 * makes that number meaningful: "which reviewed classes did this run not even
 * attempt?".
 *
 * It is deliberately conservative. A class is mapped only through the families
 * `lib/checklist.js` already links to it, and only the family adapter
 * (`family-<id>`) is treated as that class's detector. A class with no mapping
 * returns `unmapped` rather than a guessed detector id: a wrong mapping is worse
 * than an honest gap, because it makes an omission look like coverage.
 *
 * States:
 *   covered  every mapped detector produced an attempt row in this run
 *   partial  some did
 *   omitted  none did
 *   unmapped no detector mapping exists yet (not a finding about the target)
 *
 * `covered` claims only that the class was attempted. Whether it was proven is
 * the ledger's per-detector state and the review queue's job.
 */

const checklist = require('./checklist');

const STATES = ['covered', 'partial', 'omitted', 'unmapped'];

function mappedDetectors(cls = {}) {
  const ids = [];
  for (const family of cls.families || []) {
    const id = `family-${family}`;
    if (!ids.includes(id)) ids.push(id);
  }
  return ids;
}

function forAttempted(attemptedIds = [], { classes = checklist.CLASSES } = {}) {
  /* Historical rows wrote `xss`; new rows write `family-xss`. Both name the same
     probe, so the attempted set carries both forms and a mapping cannot miss. */
  const attempted = new Set();
  for (const raw of attemptedIds || []) {
    const id = String(raw);
    attempted.add(id);
    if (id.startsWith('family-')) attempted.add(id.slice('family-'.length));
    else attempted.add(`family-${id}`);
  }
  const rows = (classes || []).map((cls) => {
    const mapped = mappedDetectors(cls);
    const ran = mapped.filter((id) => attempted.has(id));
    const state = !mapped.length ? 'unmapped'
      : ran.length === 0 ? 'omitted'
        : ran.length === mapped.length ? 'covered'
          : 'partial';
    return {
      id: cls.id,
      label: cls.title || cls.id,
      phase: cls.phase || null,
      state,
      mapped,
      ran,
      reason: state === 'unmapped' ? 'no detector is mapped to this class yet'
        : state === 'omitted' ? 'mapped detector(s) produced no attempt row in this run'
          : state === 'partial' ? 'only part of the mapped detector set ran'
            : 'every mapped detector produced an attempt row',
    };
  });

  const summary = { classes: rows.length, covered: 0, partial: 0, omitted: 0, unmapped: 0 };
  for (const row of rows) summary[row.state] += 1;

  return {
    summary,
    classes: rows,
    note: 'family-level mapping: covered means the family detector was attempted, not that the class was proven',
  };
}

module.exports = { forAttempted, mappedDetectors, STATES };