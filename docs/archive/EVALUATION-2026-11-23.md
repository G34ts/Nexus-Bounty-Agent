# Review evaluation — 2026-11-23 handoff

**Checkout:** `aec2ea9` → `f774a93` (8 commits, fast-forward) · **Date:** 2026-11-23
**Local store at evaluation time:** 27 targets · 158 scans · 183 findings · 180 reviews ·
2,234 experiments. Newest scan `2026-11-20 07:04:20`. Nothing after that date exists in
this DB.

**Method:** read the handoff, reconciled the local tables by finding ID, and exercised the
implicated code paths with fixtures and a stubbed fetch. No target was contacted.

---

## 1. The six-run baseline cannot be replayed from this checkout

The handoff's finding numbers (`#69` … `#79`) and its six run records are not present in
this checkout's database. Local findings #69–#79 are older rows (2026-11-06 → 11-11), all
`inconclusive`; there is no scan row after 2026-11-20. The handoff says its numbers are
"local lookup keys", so they belong to the store on the machine where it was written.

This is a blocker for acceptance criteria 1 and 3 as written ("publish a before-and-after
tally for the seven reviewed cases", "reconcile Run 1's 13 persistence operations"). What
was done instead: the code paths those cases implicate were exercised offline with
fixtures, and the reconciliation tooling that was missing now exists and runs on the store
that is here. No number below is transplanted from the handoff.

## 2. JS mining — the recorded symptom is real and reproduced

Handoff claim: all three runs that reached Nuclei still logged `ERR_INVALID_URL` after the
`sourceMapFor()` guard.

**Reproduced before the fix** (`tests/js-mine-stage-test.js`, stubbed `fetch`):

```
case 1 - object rows
  FAIL  page fetched by URL, not undefined  (["undefined"])
  FAIL  page counted as read  (scripts=0)
```

`fetch` was called with the literal string `"undefined"` — real `fetch` rejects that as
`ERR_INVALID_URL`, and the stage's catch records exactly the recorded message.

**Two defects, one behind the other:**

1. `scriptCandidates` is an array of URL strings (`push(entry.url)`), but the page loop
   read `entry.url` off each string. `undefined` → `fetch(undefined)`.
2. `absorb()` called `allowUrl()`, which is a closure inside `runPipeline`. `mineJsEndpoints`
   is module-level, so the first successfully extracted path would have thrown
   `ReferenceError: allowUrl is not defined` — hidden until now because no page ever
   fetched. The call site caught it and logged `js mining skipped`, so the defect would
   have changed its message, not disappeared.

**Fix:** normalise live rows once (`string` or `{url}`) into `pageCandidates`; read those
strings; pass the scan's `allowUrl` gate explicitly as a parameter, defaulting to
**fail-closed** when a caller omits it. After: 12/12 assertions, including that a
third-party bundle is never fetched and a gate refusal drops the path.

## 3. Label provenance — the silent exclusion is now visible

`labels()` is strict: a verdict with no linked experiment is not a label. That is correct,
but it was silent. Local reconciliation:

| Reader | Value |
|---|---:|
| verdicts on record (confirmed + refuted) | 37 |
| usable labels | 25 |
| orphaned verdicts | 12 |
| recoverable (same-scan attempt exists) | 0 |
| unrecoverable | 12 |

All 12 orphans are `confirmed/informational` library-page observations from 2026-11-19,
before the library stage wrote experiment rows. Their scans carry no matching attempt at
all, so there is nothing to link; the reviews are preserved and correctly excluded.

Changes:
- `learningCorpus()` now carries `reporting_disposition`, `template_id`, `scan_id` — the
  reader previously could not see the disposition it was asked to audit.
- `ranking.provenance()` reports labelled/orphaned/recoverable/unrecoverable. A candidate
  experiment id is **offered, never applied**; a backfill stays an explicit operator act.
- `GET /api/learning/metrics` includes `provenance`.
- `npm run labels:provenance` prints the same reconciliation, read-only.

**Forward root cause, not changed:** the library stage writes one experiment per template
and links only the *first* stored finding (`findingId` is set once); the probe stage maps
one finding per family. A template that produces several findings therefore creates
orphans by construction. Fixing that needs either a junction table (`experiment_findings`)
or per-finding rows with an attempt counter that does not inflate coverage — a schema
decision, deliberately left to the operator.

Automated closures: `triage()` writes `triage='closed:<class>'` and never
`technical_assessment`. Any assessment on a closed row in the store is a human act, so
closures do not enter the corpus. Gate thresholds untouched (`40 labels / 2 classes /
2 contexts / 2 hosts`; local state: 25 labels, 18 classes, 2 contexts, 7 hosts, 15 labels
short).

## 4. Precision had two meanings; it now says which one

Local snapshot: 19 confirmations, **all informational**, 18 refutations.

| Metric | Value | Meaning |
|---|---:|---|
| `reviewed.precision` (unchanged name) | 0.514 | detector agreement, confirmed ÷ judged |
| `reviewed.vulnerabilityPrecision` (new) | 0 | eligible confirmations ÷ (eligible + refuted) |
| `reviewed.informational` (new) | 19 | confirmed but not payable |

The historical number was agreement on informational observations. Read as vulnerability
precision it was 100% inflation. Reportability itself was already correct:
`proofGate.isReportable()` returns false for a confirmed informational finding (pinned in
`tests/label-provenance-test.js`), so nothing leaked into the export.

## 5. Counters — persistence operations are not rows

`addFinding()` returned no signal for an in-scan dedupe, so the library stage incremented
`persisted` once per successful call. A template that produced several hits with the same
fingerprint counted each one. `addFinding()` now returns `created` (true for a new row,
false for a dedupe), and the stage reports:

```
done · N finding(s) · X new row(s) · Y duplicate sighting(s) · …
```

The audit row carries `deduped` next to `persisted`. This is the mechanism by which 13
persistence operations can coexist with 8 distinct rows without data loss. The specific
Run 1 log cannot be replayed here (§1).

## 6. Verification

- Syntax sweep: 315 tracked JS files, 0 failures.
- Focused: `learning-gate` 16, `ranking` 28, `ranking-eval` 7, `precision` 15,
  `review-queue` 13, `proof-gate` 37, `triage` 43, `js-mine` 43,
  `js-mine-stage` 12 (new), `label-provenance` 22 (new), `library-stage` 17,
  `library-wiring` 9 — all 0 failed.
- Full chain: `npm test` exit 0, **116 suites**, 2,379 PASS lines, 0 FAIL.
- Live API check on a copy of the DB (port 3997, Host `127.0.0.1:3997`):
  `GET /api/learning/metrics` → 200 with `labels: 25`, `gate.ok: false`,
  `provenance.orphaned: 12`, `reviewed.vulnerabilityPrecision: 0`.
- Real store untouched: 27/158/183/180/2234 before and after.

## 7. Open decisions

1. **Experiment→finding cardinality.** One attempt can produce several findings; the
   schema stores one `finding_id`. Junction table vs per-finding rows. Until decided,
   multi-hit templates keep producing recoverable orphans.
2. **Backfill policy.** The provenance report names candidate links. Attaching them
   changes the training corpus; the `triage` backfill currently skips informational and
   duplicate dispositions by design.
3. **Nuclei error counters in the report.** The 13,467 / 1,679 / 884 counts exist only in
   operator log lines (`nuclei finished · …`), not as structured fields. Coverage cannot
   show them next to a zero-match summary without parsing events or adding a column.