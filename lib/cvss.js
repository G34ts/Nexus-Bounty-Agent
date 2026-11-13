'use strict';

/**
 * NEXUS-BOUNTY :: CVSS v3.1 base score
 * ---------------------------------------------------------------------------
 * A triager's first question about a critical is "what vector?", and a band
 * ("Critical 9.0-10.0") does not answer it. This module computes the real
 * score from the real vector, so a report states `8.8` and not "high-ish".
 *
 * The arithmetic is the FIRST specification, not an approximation:
 *
 *   https://www.first.org/cvss/v3-1/specification-document
 *
 * Every metric is validated. An unknown key or value is an error, never a
 * default: silently scoring `PR:N` when the operator wrote `PR:X` is exactly
 * how a report ends up claiming more access than the proof supports.
 *
 * Scope matters twice. `PR` and the final formula both change under `S:C`,
 * which is why a "normal user can reach another tenant" bug scores above the
 * same bug inside one tenant.
 */

const METRICS = {
  AV: { values: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }, label: 'Attack Vector', names: { N: 'Network', A: 'Adjacent', L: 'Local', P: 'Physical' } },
  AC: { values: { L: 0.77, H: 0.44 }, label: 'Attack Complexity', names: { L: 'Low', H: 'High' } },
  PR: { values: { N: 0.85, L: 0.62, H: 0.27 }, label: 'Privileges Required', names: { N: 'None', L: 'Low', H: 'High' } },
  UI: { values: { N: 0.85, R: 0.62 }, label: 'User Interaction', names: { N: 'None', R: 'Required' } },
  S: { values: { U: 'Unchanged', C: 'Changed' }, label: 'Scope', names: { U: 'Unchanged', C: 'Changed' } },
  C: { values: { H: 0.56, L: 0.22, N: 0 }, label: 'Confidentiality', names: { H: 'High', L: 'Low', N: 'None' } },
  I: { values: { H: 0.56, L: 0.22, N: 0 }, label: 'Integrity', names: { H: 'High', L: 'Low', N: 'None' } },
  A: { values: { H: 0.56, L: 0.22, N: 0 }, label: 'Availability', names: { H: 'High', L: 'Low', N: 'None' } },
};

const ORDER = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];

/** CVSS v3.1: round *up* to one decimal place. */
function roundUp(value) {
  const scaled = Math.round(value * 100000);
  return scaled % 10000 === 0 ? scaled / 100000 : (Math.floor(scaled / 10000) + 1) / 10;
}

/** "AV:N/AC:L/..." -> { AV:'N', ... }. Throws on anything it cannot place. */
function parse(vector) {
  const text = String(vector || '').trim().replace(/^CVSS:3\.[01]\//i, '');
  if (!text) throw new Error('empty CVSS vector');
  const out = {};
  for (const part of text.split('/')) {
    const [key, value] = part.split(':');
    if (!key || !value) throw new Error(`malformed vector segment "${part}"`);
    if (!METRICS[key]) throw new Error(`unknown metric "${key}" (expected ${ORDER.join(', ')})`);
    if (!Object.prototype.hasOwnProperty.call(METRICS[key].values, value)) {
      throw new Error(`invalid value "${value}" for ${key} (expected ${Object.keys(METRICS[key].values).join(', ')})`);
    }
    out[key] = value;
  }
  const missing = ORDER.filter((key) => !out[key]);
  if (missing.length) throw new Error(`vector is missing ${missing.join(', ')}`);
  return out;
}

/** Metrics -> "AV:N/AC:L/..." in canonical order. */
function format(metrics) {
  return ORDER.map((key) => `${key}:${metrics[key]}`).join('/');
}

/**
 * Compute the base score.
 * @returns {{ vector: string, base: string, score: number, severity: string,
 *             impact: number, exploitability: number, metrics: object }}
 */
function score(input) {
  const metrics = typeof input === 'string' ? parse(input) : input;
  for (const key of ORDER) {
    if (!metrics || !Object.prototype.hasOwnProperty.call(METRICS[key].values, metrics[key])) {
      throw new Error(`metric ${key} is ${metrics && metrics[key] ? `invalid ("${metrics[key]}")` : 'missing'}`);
    }
  }
  const changed = metrics.S === 'C';
  const av = METRICS.AV.values[metrics.AV];
  const ac = METRICS.AC.values[metrics.AC];
  let pr = METRICS.PR.values[metrics.PR];
  if (changed && metrics.PR === 'L') pr = 0.68;
  if (changed && metrics.PR === 'H') pr = 0.5;
  const ui = METRICS.UI.values[metrics.UI];
  const c = METRICS.C.values[metrics.C];
  const i = METRICS.I.values[metrics.I];
  const a = METRICS.A.values[metrics.A];

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = changed
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;

  const base = impact <= 0
    ? 0
    : roundUp(Math.min(changed ? 1.08 * (impact + exploitability) : impact + exploitability, 10));

  return {
    vector: format(metrics),
    base: base.toFixed(1),
    score: base,
    severity: bandFor(base),
    impact: Math.round(impact * 1000) / 1000,
    exploitability: Math.round(exploitability * 1000) / 1000,
    metrics,
  };
}

function bandFor(value) {
  if (value === 0) return 'None';
  if (value < 4.0) return 'Low';
  if (value < 7.0) return 'Med';
  if (value < 9.0) return 'High';
  return 'Critical';
}

/** One line per metric, for the "why this vector" table in a report. */
function explain(result) {
  return ORDER.map((key) => ({
    key,
    label: METRICS[key].label,
    value: result.metrics[key],
    name: METRICS[key].names[result.metrics[key]],
  }));
}

module.exports = { score, parse, format, explain, bandFor, roundUp, ORDER, METRICS };