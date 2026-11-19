# Handover — batch proof, Proof Lab, control contract, precision

**Branch:** `main`
**Gate:** `npm test` EXIT=0 · 89 suites · 1,615 assertions · 0 failures

## 1. Batch triage

- `POST /api/findings/proof/batch` accepts `{ ids: [1..200], state, reason_code?, reason? }`.
- It uses the same `parseProofRequest` + `writeProof` path as the single verdict.
  Max 200 IDs; returns `updated`, `failed[]`, `proofCounts`.
- Console: checkbox per row, select-all, a batch bar with 12 reason chips,
  optional note, and Verify/Refute/Untestable actions. Selection is pruned to
  the current page so a hidden row cannot be acted on.
- One click on Verify sends `manual-confirmation` unless a chip is selected.
  Refute/Untestable require a chip or note.
- Browser-verified: 2 rows selected, `soft-404` chip, “2 updated”, queue drops
  to the remaining rows, no page errors.

## 2. Proof Lab

- `POST /api/proof/:id/run` runs one technique against the candidate’s endpoint.
  - intrusive templates require `confirm:true`;
  - roles are parsed but never stored/echoed;
  - the target is scope-checked with `vetTarget`;
  - one `experiments` row is written against the candidate (not a new finding).
- The experiment records:
  - `stage=proof-lab`, `detector=script:<id>`, outcome `proven|filtered|no-signal`;
  - `baseline_ref` from the first response, `test_ref` from the finding or last
    response, `control_ref` only when the template emitted one;
  - evidence: findings, last 20 responses, last 50 logs, diff.
- Console: finding drawer → **Proof Lab** tab. Choose technique, params JSON,
  optional roles JSON, run, inspect baseline/test/control, then “Mark verified
  from this run” when a control exists.
- Browser-verified: `xss-reflect` on the lab produced a baseline 200, test 200,
  `control:xss-defanged-payload`, experiment #1, and a verified drawer badge.

## 3. Control contract

- `verified` is refused with `CONTROL_REQUIRED` unless:
  - a linked experiment has a non-empty `control_ref`, or
  - the request carries `reason_code=manual-confirmation`.
- Enforced in the single verdict, the batch verdict, and the detailed
  `PATCH /api/findings/:id/review` route (manual-confirmation must appear in the
  reason there).
- Regression: a candidate with no control experiment is refused; the same
  candidate is accepted after a control-linked proof run.

## 4. Per-detector precision + demotion

- `lib/detector-precision.js`:
  - precision = confirmed / (confirmed + refuted);
  - inconclusive/unreviewed never enter the denominator;
  - `< 10 labels` → `insufficient`, never demoted;
  - `>= 10 labels` and precision `< 0.5` → `demote`.
- `GET /api/precision` returns every detector with counts, labels, precision,
  status, plus the demoted set and thresholds.
- `lib/library-stage.js` removes demoted templates from a run and logs them.
  `includeDemoted: true` (scan option) is the explicit override.
- Existing DB has **0 labels**, so every detector is `unlabelled`/`insufficient`;
  no detector is demoted yet. That is correct until reviews exist.

## Tests

- `tests/proof-gate-test.js` — 23: derived state, report gate, queue filters,
  batch verdicts, reason rule, control contract.
- `tests/proof-lab-test.js` — 10: real technique run against the lab, control
  ref on the experiment, auto-verify with control, refusal without it.
- `tests/precision-test.js` — 7: threshold, denominator, unlabelled handling.
- Full suite: 89 suites · 1,615 assertions · 0 failures.

## Next suggestions

1. **Label the 174 candidates** in batches; precision cannot demote anything
   until detectors reach 10 labels.
2. **Attach a Proof Lab run from the queue row** (today it is drawer-only), and
   show the last experiment’s refs inline so triage does not need a second click.
3. **Precision dashboard** on the Proof page: sort by `demote`, show label count
   and precision, and link each row to its detector’s findings.
4. **Auto-demotion review**: before a 10-label demotion changes a scan, surface
   the detector and ask for an override; keep `includeDemoted` auditable.
5. **Batch undo**: a bulk refute is one audit row today; per-finding history
   already exists, but a one-click revert of the batch would help fat-finger
   recovery.