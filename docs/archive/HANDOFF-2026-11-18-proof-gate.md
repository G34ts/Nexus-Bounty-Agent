# Handover — proof gate and proof console, 2026-11-18

**Branch:** `main`
**Baseline:** `07e8d7f` (queue-cleared handover) + this change
**Gate:** `npm test` EXIT=0 · 87 suites · 1,602 assertions · 0 failures

## Why this exists

The real database had **175 findings, 0 verified, 126 with `confidence=unknown`,
140 untriaged, 1 reviewed**. The product was calling scanner output a finding.
That is the false-positive source: not the scan, the promotion.

## What shipped

### Derived proof state

`findings.proof_state` is a **virtual generated column**, not a stored flag:

| technical_assessment | proof_state |
|---|---|
| `confirmed` | `verified` |
| `refuted` | `refuted` |
| `inconclusive` | `untestable` |
| null / `unreviewed` | `candidate` |

It cannot drift when a review changes, because it is recomputed from the review
columns. The migration is additive; existing rows become candidates.

### Report gate

A row is exportable only when **`proof_state = 'verified'` AND
`reporting_disposition = 'eligible'`**. "Real but not payable" (informational,
duplicate, excluded) is verified but not reportable.

- `buildScanReport` now returns only reportable rows in `findings`, recomputes
  `counts`/`total`, and carries `candidateTotal` + `allTotal`.
- Markdown/HTML/PDF writeups say how many candidates were withheld and state
  that a zero-finding report is a negative for the verified surface, not proof
  of security.
- Export tests use reviewed fixtures; unreviewed output no longer leaks.

### API

- `POST /api/findings/:id/proof` — one-button verdict:
  `{state: candidate|verified|refuted|untestable, reason_code?, reason?, reviewer?}`.
  Refuted/untestable require a reason code or note; `other` requires a note.
- `GET /api/proof/summary[?targetId=]` — `{candidate, verified, refuted, untestable, total, reportable}`.
- `GET /api/reviews/queue?...&proof=candidate|verified|refuted|untestable` — filter
  by proof state. A specific proof state can see reviewed rows; the unreviewed
  predicate only applies when no proof filter is requested.
- `/api/findings` now returns `proofCounts`.

### Console

- Reviews nav is now **Proof** / “Proof queue”.
- Every row shows its proof state; the proof-state filter is server-side.
- Header chip shows **reportable** count, not all candidates.
- Finding cards show `candidate` / `verified` / `refuted` / `untestable`.
- Report preview shows `N candidate(s) withheld — reportable requires verified + eligible`.

### Migration result on the operator DB

After the migration (read-only proof counts):

```
candidate 174 · verified 0 · refuted 0 · untestable 1 · total 175 · reportable 0
```

This is intentional. Existing scans now report **0 findings** until a human
reviews the candidates. That is the point of the gate.

## Verification

- `tests/proof-gate-test.js` — 19 assertions: derived states, reportability,
  summary, candidate/verified queue filters, invalid state, reason required,
  verdict replacement, report withholding, writeup exclusion.
- `tests/cve-explorer-api-test.js` — writeup fixture is now a reviewed,
  eligible finding; asserts the confirmed status text.
- `tests/writeup-export-test.js` — verified fixture carries a review.
- Full `npm test` EXIT=0, 87 suites, 1,602 assertions, 0 failures.
- Browser-verified on a DB copy: 174 unreviewed candidates, first row
  `candidate`, reportable chip `0`, report preview shows the withheld count.

## Suggested next steps

1. **Batch triage**: keyboard shortcuts and bulk “refute by reason” for the 174
   candidates; one row at a time will not get to 40 labels.
2. **Proof Lab runner**: select a technique template (BFLA, race, parser,
   workflow), enter target/params/roles, run it, and attach the run to a
   candidate. The Scripts page is close; it lacks the candidate link and the
   baseline/control diff view.
3. **Control contract for verified**: require a linked experiment with a
   baseline and control, or an explicit `manual-confirmation` code, before a
   verified verdict is accepted. Today the API trusts the reviewer.
4. **Precision table per detector**: group labels by `reason_code`; after ≥10
   labels, demote detectors below a threshold and require an extra control.
   Do not train on candidates, and do not auto-delete.
5. **Candidate aging**: auto-resolve candidates absent for N scans, with history
   retained, so the queue does not grow into a graveyard.

## Files

```
database/db.js                 migration, proofCounts, proof filter
lib/proof-gate.js              state derivation + reportability
server.js                      report gate, proof routes, queue filter
lib/writeup-export.js          withheld wording + review status
lib/report-export.js           withheld count in PDF/HTML
public/index.html              Proof nav/filter/chips
public/app.js                  proofStateOf, badges, queue filter
public/app.css                 proof badge colors
tests/proof-gate-test.js       new regression
tests/cve-explorer-api-test.js reviewed writeup fixture
tests/writeup-export-test.js   reviewed fixture
```