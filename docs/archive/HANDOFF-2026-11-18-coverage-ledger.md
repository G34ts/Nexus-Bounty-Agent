# Session note — coverage ledger (2026-11-18)

Implements the first slice of `docs/HANDOFF-evidence-led-hunt-roadmap.md`:
**Phase 0 reconciliation** and **Phase 2 v1 (evidence funnel / coverage ledger)**.

## Phase 0 — what the repository actually contains

Checked against a real DB (`database/nexus.db`, read-only) rather than the notes:

```text
findings      165
experiments  1,393   (no-signal 940 · inconclusive 349 · filtered 48 · proven 39 · untested 17)
reviews         0     finding_reviews rows
judged          0     technical_assessment confirmed+refuted
detectors     113     distinct ids in experiments
scans         150
```

Conclusions:

- P0–P5 code is present and wired (schema, routes, review queue, ranking gate).
  The Nov 16 handoff's claim holds: the learning gate is **data-blocked**, not
  code-blocked. Zero reviews means zero labels, so `adaptiveRanking` can never
  open on this DB.
- `proven = 39` attempts have **no human verdict**. The bottleneck is review, not
  detection volume.
- The Nov 17 notes and the DB agree on the metering fix; nothing to re-do there.

## What shipped

### 1. Scan option snapshot

`scans.options_json` (migration + create statement). `store.createScan(id,
targetId, options)` now saves the `summariseOptions()` payload (seeds, severity,
tags, stage flags, script/library budgets, proxy label). Without it a later
view cannot distinguish "not selected" from "selected but no attempt recorded".

### 2. Coverage ledger — `lib/coverage.js`

Pure grouping over existing rows. One state per detector, in this order:

```text
not-run → untested → filtered → throttled → inconclusive → tested-no-signal → proven/refuted
```

A detector with **one** proven attempt is `proven` even if other endpoints were
clean; a block page is `filtered`, a 429 is `throttled`, and neither is ever
rendered as a negative. Output includes:

- **funnel**: assets → crawled → endpoints ranked → parameterised → detectors
  attempted → candidates → technically confirmed → reportable. `null` means "no
  artifact", which is deliberately not `0`. Crawled-vs-ranked is the distinction
  that separates a crawl limitation from a ranking defect.
- **outcomes** with the top reasons (e.g. `no object id in the ranked endpoints`).
- **evidence**: baseline/test/control/content-type coverage per scan, so an
  attempt record that cannot be reconstructed is visible as a number.
- **learning**: label-eligible findings vs actual labels (a review joined to an
  experiment), i.e. the distance to the P5 gate.
- **gaps**: untested / filtered / throttled / proven detector lists, plus
  `notAttemptedFromRegistry` (explicitly: no attempt row exists, it does **not**
  claim the detector was selected) and `outsideRegistry` (`nuclei:*` ids).

### 3. API

```text
GET /api/scans/:id/coverage     → { ok, scan, headline, funnel, attempts,
                                    outcomes, states, findings, learning,
                                    evidence, detectors[], gaps }
```

- Unknown scan → `404 SCAN_NOT_FOUND`, not an empty ledger.
- Endpoint counts are read from `<scan>.endpoints.txt` (the ranked artifact the
  template stage consumed); a missing file yields `null`.
- Registry ids come from `lib/scripts/registry.list()`; a registry that fails to
  load yields `null` rather than an empty list that would read as "nothing known".

### 4. Console — Report page

New **Coverage ledger** card (full width under Severity mix + Writeup builder),
driven by the scan picker:

- funnel cards with the note that explains each number,
- outcome chips plus `attempts with a control`,
- a list of the rows a reviewer must look at (everything except
  `tested-no-signal`), with the human detector name, state and note.

The panel replaces its content on every scan change (verified by switching scans
twice: 7 steps / 7 chips, never 14).

## Files changed

```text
database/db.js                    scans.options_json (+migration), createScan(options),
                                  experimentRowsByScan / findingRowsByScan /
                                  assetCountsByScan / coverageForScan()
lib/coverage.js                   new — funnel, states, evidence, gaps
server.js                         require('./lib/coverage'), option snapshot at scan
                                  start, GET /api/scans/:id/coverage
public/index.html                 Coverage ledger card on the Report page
public/app.css                    ledger styles (.coverage-*)
public/app.js                     renderCoverageLedger(), called by renderReportPreview()
tests/coverage-ledger-test.js     new — 26 assertions incl. a real-server route test
package.json                      test chain +1 suite (79 total)
```

## Verification

```text
node tests/coverage-ledger-test.js   → 26 passed, 0 failed
npm test                             → see test-coverage.log (79 suites; record the
                                        final count in the next session note)
browser (real server :3468, copied DB)
  - steps 7 / chips 7 / detector rows 12, no JS errors
  - no horizontal overflow; .coverage-step has no clipped child
  - switching scans twice does not duplicate the panel
```

The route was exercised against a **VACUUM INTO snapshot** of the real DB (the
first `cp` produced an empty file — WAL-mode DBs need a consistent snapshot, not
a file copy).

## What the ledger already shows on real data

Scan `scan_mwk58za8_e3a309` (`192.168.2.77`, completed):

```text
110 detectors · 112 attempts · 5 proven · 81 no-signal · 18 inconclusive
4 filtered (ssti, crlf, open_redirect, xss) · 4 untested
5 candidates · 0 confirmed · 0 reportable
assets 7 · crawled 3 · ranked 2 · with a parameter 1
claims (proven+refuted+inconclusive) 23 · with a control 0 · with a test ref 5
```

Scan `scan_mwkcfpri_216fac` (`upload.box.com`, completed):

```text
109 detectors · 111 attempts · 0 proven · 79 no-signal · 29 inconclusive
3 untested · 0 candidate
assets 6 · crawled 2 · ranked 1 · with a parameter 0
```

Two findings that matter more than any new template:

1. **Coverage collapse.** 109–110 detectors ran against **one or two** ranked
   endpoints, and on `upload.box.com` zero of them had a parameter. The crawl
   artifact proves this is the crawler's own result (`katana.out` holds 3 and 2
   URLs), not a ranking bug: the detectors were pointed at a surface with one
   injectable endpoint. This is the false-negative shape the roadmap warned
   about, and the ledger prints it on the first screen now instead of hiding it
   in `endpoints.txt`.
2. **Evidence contract gap.** The ledger counts evidence twice: every attempt
   (`rows`) and the subset that makes a claim (`proven`/`refuted`/`inconclusive`).
   On the lab scan: 23 claims, **0 with a control reference**, 5 with a test ref
   (exactly the five findings), 0 complete. `baseline_ref` is written on all 112
   rows, so this is not a broken writer — it is a producer-by-producer decision
   that has never been made explicit. That decision is the Phase 1 audit input.

## Open items (next session)

1. **Record the final suite/assertion count** from `test-coverage.log` and update
   `README.md` (it still says "933 assertions across 45 suites").
2. **Evidence contract audit (Phase 1).** Walk each `store.addExperiment` call
   site (`grep -rn "addExperiment" lib server.js`) and decide, per producer,
   whether `test_ref` is genuinely unavailable or simply not written. The ledger
   should not have to report 112/112 missing controls on a run that sent
   thousands of requests.
3. **Coverage collapse, not budget.** Two scans ran 109+ detectors on ≤2
   endpoints. Investigate whether the endpoint artifact was overwritten by
   `rankNucleiEndpoints()` or the crawl never produced parameterised URLs; the
   `funnel.endpoints` number makes the question answerable per scan.
4. **UI:** the Advanced panel still has no roles field (API-only). That belongs
   to the access-control coverage gap, not this slice.
5. **P5 remains data-blocked.** `0 judged`; the Reviews → all unreviewed →
   `labelsOnly` workbench is the only path to labels. The ledger's
   `learning.labelEligible` is the per-scan version of that queue.

## Notes / traps hit this session

- **Do not `cp` a live SQLite DB.** The copy had `page_count 36` and zero rows.
  Use `VACUUM INTO '<path>'` for a consistent snapshot.
- **`node tests/<new>.js` must be added by appending to the chain**, not by
  inserting before an existing `&& node tests/...`, or the chain silently drops
  suites.
- **Browser panel re-render needs an explicit `replaceChildren()`** in the
  success path; the empty/error path is not enough, because a scan change
  re-enters the success path with the old nodes still mounted.
- **CSS `.coverage-step i` needs `overflow-wrap: anywhere`** — the endpoint
  artifact name is longer than a 150 px card at narrow viewports.