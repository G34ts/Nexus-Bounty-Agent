# Session note — phases 1–4 (2026-11-18, second pass)

Continues `docs/HANDOFF-2026-11-18-coverage-ledger.md`. Same day, after the
operator asked for every remaining roadmap phase.

## Phase 1 — evidence-contract audit and fixes

Traced every `store.addExperiment` call site (`lib/probe-stage.js`,
`lib/library-stage.js` ×2, `lib/nuclei-ingest.js`, `server.js` nuclei ingest).

What was found and fixed:

| Producer | Gap | Fix |
|---|---|---|
| library stage — skipped templates | intrusive / missing-requirement / role-gate / required-param skips wrote **no** attempt row, so "selected but skipped" vanished from coverage | `noteSkip()` writes `outcome:'untested'` with the reason |
| library stage — every completed run | `content_type` and `response_class` were never written because the engine did not expose the response | engine records `responses[]` (status, content-type, url, timing, blocked) and returns the last 10; the stage writes both columns |
| library stage — error path | no baseline ref | `baseline_ref` written |
| family probes | control ref only when the detector ran a control; correct | unchanged |
| nuclei ingest | no control/content-type by design (a template match has no control request) | unchanged; the ledger reports the honest gap |

**What remains (Phase 3 work, not a blind write):** a detector that runs a
control but does not expose it in its finding evidence still records
`control_ref: null`. Fixing that needs a template contract (`ctx.control(...)`),
not a fabricated ref. The ledger now measures exactly how many claims are in that
state.

## Phase 2 — completeness

- `lib/applicability.js` maps `lib/checklist` classes to their family detectors.
  States: `covered` / `partial` / `omitted` / `unmapped`, with an explicit note
  that covered means *attempted*, not proven. 35 classes; 12 are unmapped and say
  so rather than guessing a detector.
- `GET /api/targets/:id/coverage` — latest attempt per detector across every scan
  of the target (a sum would double-count the same surface). `scope:'target'`.
- The report payload (`GET /api/scans/:id/report`) now carries the ledger;
  `buildScanReport` is async and all four call sites await it.
- The Markdown/HTML writeup gains a **Coverage** section: funnel table, classes
  with no attempt, classes only partly attempted, and the claim/control counts.
- Console:
  - **Across all scans of this target** toggle (scan scope ↔ target scope),
  - applicability summary line with the omitted classes named,
  - proof-mechanism chips (`proven/claims` per mechanism),
  - a **Recommended next** card (Phase 4).

## Phase 3 — proof-mechanism yield

`lib/proof-mechanisms.js` classifies detectors by the proof they are designed to
produce: readback, identity-differential, browser-execution,
response-differential, timing, callback, signature, unknown.

Every detector row in the ledger carries `mechanism`; `mechanisms.rows` sums
attempts/claims/proven/confirmed per mechanism. Mapping covers the active-probe
family ids (with and without the `family-` prefix), the library templates, nuclei
and cve prefixes. On the real lab scan **every attempted detector is now
classified**; the yield reads:

```text
response-differential 1/10 · callback 1/5 · signature 3/7 · readback 0/1
```

That is the number to watch: a mechanism with many claims and no confirmation is
where false-positive pressure lives.

## Phase 4 — recommendation-only planner

`lib/planner.js` + `POST /api/plan/preview` (body `{targetId, limit,
scriptBudget}`). It reads the target record, latest attempts and assets, then
ranks classes with a rationale:

- never attempted → 85; inconclusive → 75; blocked/throttled → 70; untested → 65;
  clean older than 14 days → 58; clean within 14 days → 30; already proven → 15.
- every row carries mapped detectors, estimated requests (family cost × 3 ranked
  endpoints), the evidence it was scored from, and a cumulative estimate.
- `mode: 'recommendation-only'` and a note that the authored order still runs.
- The route writes nothing and sends nothing: the test asserts the experiment
  count is unchanged after a preview.

Console: **Recommended next** card on the Report page, top 6 rows with rationale,
state and cost; the hint shows never-attempted count and the budget fit.

## Phase 5 — still data-blocked, deliberately not faked

`ranking.calibrate()` needs 40 labels / 2 classes / 2 contexts / 2 hosts. The real
DB has **0 judged** (165 findings, 1,393 experiments). No code change can create
labels; the Reviews page (`scope=all`, `labelsOnly=1`) is the only input. The
ledger's `learning` block now shows label-eligible vs labels per scan, which is
the same distance expressed where the coverage is read.

## Research intake (ongoing)

`docs/research-intake.md` records the candidate record shape, the promotion gates
(cited source, testable precondition, local vulnerable + hardened fixture,
class-specific proof, false-positive guard, scope metadata) and the explicit
no-LLM-into-registry rule. The writeup KB stays a reading aid, not labels.

## Files changed in this pass

```text
lib/scripts/engine.js          responses[] + lastResponse(), returned in run result
lib/library-stage.js           noteSkip(), content-type/response-class, error baseline
lib/applicability.js           new — class ↔ family-detector mapping
lib/proof-mechanisms.js        new — mechanism map + yield summary
lib/planner.js                 new — recommendation-only ranking
lib/coverage.js                crawl step (previous pass), mechanisms, applicability, scope
lib/writeup-export.js          Coverage section in Markdown/HTML
database/db.js                 coverageForTarget + latest-per-detector queries
server.js                      ledger helpers, target route, plan preview, async report
public/index.html/app.css/app.js  scope toggle, applicability, mechanisms, plan card
tests/library-stage-test.js    +4 assertions (skip rows, content-type/class)
tests/coverage-ledger-test.js  +8 assertions (target route, applicability, mechanisms, report, writeup)
tests/planner-test.js          new — 15 assertions incl. "preview writes nothing"
docs/research-intake.md        new policy
package.json                   test chain 80 suites
```

## Verification

```text
node tests/library-stage-test.js      16 passed, 0 failed
node tests/coverage-ledger-test.js    35 passed, 0 failed
node tests/planner-test.js            15 passed, 0 failed
npm test                              1,617 assertions · 81 suites · 0 failed · exit 0
browser (:3469, copied DB)             plan pane + applicability + mechanisms render,
                                       0 JS errors, 0 horizontal overflow
```

Real-data confirmation (copied DB, `scan_mwk58za8_e3a309`):

```text
applicability  35 classes · 14 covered · 6 partial · 3 omitted · 12 unmapped
omitted        Account takeover via reset flow, Host header injection, Open redirect
mechanisms     response-differential 1/10 · callback 1/5 · signature 3/7 · readback 0/1
plan           3 classes never attempted · estimate 162 requests · budget 200
writeup        "## Coverage" section present
```

## Traps hit this pass

- `lib/checklist` classes carry `title`, not `label`; both the applicability and
  planner modules silently produced `label: undefined` until the planner's sort
  compared two undefined labels. Fixed to `cls.title || cls.id`.
- Wrapping `await new Promise(...)` inside `recordResponse(...)` requires closing
  the extra paren at the *end* of the promise block; `node --check` caught it.
- `buildScanReport` had to become async for the artifact counts; every caller
  (`report`, `export.pdf`, both writeups) needed `await` and the route handlers
  needed `asyncRoute`, or Express returned a pending promise as an empty body.
- The active-probe stage names families without the `family-` prefix; the
  mechanism map initially left 16 claims as `not classified`. A direct
  `FAMILY_MECHANISM[id]` fallback fixed it.

## Follow-up pass — the four open items closed

- **PDF coverage.** `lib/report-export.js` renders a Coverage section (funnel
  table + classes with no attempt) from `data.coverage`; the PDF is now the third
  surface carrying the same ledger as the console and the writeup.
- **`ctx.control(ref)`.** The engine records the control requests a detector made
  specifically to falsify its own signal, and returns them on the run result.
  `library-stage` writes `controlRef` from the first one. Four templates name
  their control (`xss-reflect`, `sqli-boolean`, `ssrf-internal`,
  `race-condition`); every call site guards with `typeof ctx.control ===
  'function'` because older test harnesses pass mock contexts without it — that
  guard was required after `real-fp-test` caught the unguarded call.
  Templates without a named control still record `null`, which remains the
  honest answer.
- **Bounded auto parameter discovery.** When the ranked list has no
  parameterised endpoint and the scan is direct-egress, the probe stage runs
  `param-mine` on two endpoints (ten candidates each) and logs
  `parameter discovery · auto · the ranked list has no parameterised endpoint`.
  Explicit `paramMine` remains the deeper pass (6 endpoints / 30 candidates).
  It is skipped on proxied scans because that discovery client speaks from the
  host egress; enabling it by default there would leak the operator's address.
  `paramMineAuto: false` switches it off.
- **Automated UI regression.** `tests/coverage-ui-test.js` boots the real server,
  drives the Report page in a real browser and asserts: one 8-step funnel,
  replacing (not appending) on scan change, the target-scope toggle, planner
  rows, no page errors, no horizontal overflow. It prints SKIP and exits 0 on a
  machine with no browser.

Suite after the follow-up: **1,617 assertions · 81 suites · 0 failed**. Targeted:
`coverage-ledger` 36, `library-stage` 17, `planner` 15, `coverage-ui` 9,
`scripts-test` 66, `real-fp` 16.
