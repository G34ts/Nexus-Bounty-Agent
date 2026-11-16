'use strict';

/**
 * NEXUS-BOUNTY :: P5 label gate and learned ordering
 * ---------------------------------------------------------------------------
 * Two defects made the P5 gate unreachable even with honest reviews:
 *
 *   1. `ranking.labels()` dropped the experiment's host, so `eligible()` saw
 *      one host forever and refused with "1 more host(s)";
 *   2. nothing derived labels from the store at scan time, so `calibrate()`
 *      and `rank()` were test-only code while the pipeline stayed on P4.
 *
 * This test builds a corpus from the real tables (findings + experiments +
 * targets), proves the gate opens at 40 labels across 2 classes, 2 contexts
 * and 2 hosts, and proves the learned weights change the order - the exact
 * sequence a scan now runs when adaptive ordering is on.
 *
 * Run: node tests/learning-gate-test.js
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-gate-'));
process.env.NEXUS_DB_PATH = path.join(TMP, 'test.db');
const store = require('../database/db');
const ranking = require('../lib/ranking');

let passed = 0;
const failures = [];
function check(name, ok, detail = '') {
  if (ok) { passed += 1; console.log(`  PASS  ${name}${detail ? `  (${detail})` : ''}`); }
  else { failures.push(name); console.log(`  FAIL  ${name}${detail ? `  (${detail})` : ''}`); }
}

/* Two hosts, two detector classes, two contexts. Host A is direct+identity
   ("user-a"), host B is proxied+anonymous ("proxy"). sqli pays on A, xss pays
   on B; a model trained on this should prefer sqli in the user-a context. */
const hostA = store.createTarget({ apexDomain: 'alpha.example', wildcardScope: false, blacklistCidrs: [] });
const hostB = store.createTarget({ apexDomain: 'beta.example', wildcardScope: false, blacklistCidrs: [] });

const findings = [];
function label(host, index) {
  const detector = index % 2 === 0 ? 'sqli' : 'xss';
  const finding = store.addFinding({
    targetId: host.id,
    scanId: `scan_${host.id}`,
    severity: 'High',
    title: `${detector} finding ${index}`,
    endpoint: `https://${host.apex_domain}/item?id=${index}`,
    rawProof: '{}',
    templateId: `family:${detector}`,
    tags: detector,
    confidence: 'confirmed',
    triage: null,
  });
  store.addExperiment({
    scanId: `scan_${host.id}`,
    targetId: host.id,
    findingId: finding.id,
    stage: 'family',
    detector,
    detectorVersion: 'nexus/0.7.3',
    endpoint: `https://${host.apex_domain}/item?id=${index}`,
    identity: host === hostA ? 'user-a' : null,
    egress: host === hostA ? 'direct' : 'proxy',
    outcome: 'proven',
  });
  /* On A, sqli is real and xss is noise; on B it is the other way round. Both
     contexts therefore carry a signal, which is what makes calibrate() useful
     instead of a global average. */
  const confirmed = host === hostA ? detector === 'sqli' : detector === 'xss';
  store.setReview(finding.id, {
    technical_assessment: confirmed ? 'confirmed' : 'refuted',
    reporting_disposition: 'eligible',
    reason: 'gate fixture',
  });
  findings.push({ host, detector, confirmed });
}

for (let i = 0; i < 20; i += 1) label(hostA, i);
for (let i = 0; i < 20; i += 1) label(hostB, i);

/* ------------------------------------------------------------- the corpus */
const corpus = store.learningCorpus();
const labels = ranking.labels(corpus);

check('the corpus joins one label per judged finding', labels.length === 40, `${labels.length}`);
check('labels keep the host the experiment ran on',
  new Set(labels.map((l) => l.host)).size === 2, [...new Set(labels.map((l) => l.host))].join(','));
check('labels keep the target id', labels.every((l) => Number.isFinite(Number(l.target_id))));
check('labels keep the context the attempt ran in',
  new Set(labels.map((l) => l.context)).size === 2,
  [...new Set(labels.map((l) => l.context))].join(','));

/* --------------------------------------------------------------- the gate */
const gate = ranking.eligible(labels);
check('40 labels across 2 classes, 2 contexts and 2 hosts opens the gate',
  gate.ok === true, JSON.stringify(gate));
check('the gate reports the diversity it measured',
  gate.labels === 40 && gate.classes === 2 && gate.contexts === 2 && gate.hosts === 2,
  `labels=${gate.labels} classes=${gate.classes} contexts=${gate.contexts} hosts=${gate.hosts}`);

const short = ranking.eligible(labels.slice(0, 39));
check('the gate refuses one label short', short.ok === false && short.missing.includes('1 more label(s)'),
  short.missing.join(', '));

const singleHost = ranking.eligible(labels.map((l) => ({ ...l, host: 'alpha.example' })));
check('many labels from one host do not satisfy the gate',
  singleHost.ok === false && singleHost.missing.some((m) => /host/.test(m)), singleHost.missing.join(', '));

/* ------------------------------------------------------------ the model */
const model = ranking.calibrate(labels);
check('at the gate, calibration returns a model', model.ok === true, `global=${model.globalRate}`);
check('the paying class gets a positive weight in its context',
  model.weights['sqli@user-a'] > 0, String(model.weights['sqli@user-a']));
check('the losing class gets a lower weight',
  model.weights['xss@user-a'] < model.weights['sqli@user-a'],
  `${model.weights['xss@user-a']} < ${model.weights['sqli@user-a']}`);

/* --------------------------------------------------- the order it changes */
const detectors = ['xss', 'sqli'];
const base = ranking.plan(detectors, []);
check('without a model the authored order is kept', base.map((e) => e.id).join(',') === 'xss,sqli');

const learned = ranking.rank(detectors, [], model, 'user-a');
check('with a model the paying detector moves first', learned[0].id === 'sqli',
  learned.map((e) => `${e.id}:${e.weight}`).join(' > '));
check('the learned order explains itself', /labelled hit-rate/.test(learned[0].because || ''),
  learned[0].because || 'no reason');
check('coverage is intact after ranking', learned.length === detectors.length);

const otherContext = ranking.rank(detectors, [], model, 'direct');
check('an unlabelled context falls back to the P4 order',
  otherContext.map((e) => e.id).join(',') === base.map((e) => e.id).join(','));

console.log(`\n  ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
