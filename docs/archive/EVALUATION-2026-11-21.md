# NexusBountyAgent — Evaluation Report

**Version:** 0.7.3 · **Commit:** `aec2ea9` (+1 fix, uncommitted) · **Date:** 2026-11-21
**Environment:** Windows 11, Node v26.13.0, better-sqlite3 12.11.1, Edge as the browser
**Method:** `git pull`, read the repo and its DB, ran the full gate and the payload prover,
exercised the HTTP surface against the live server. No target was scanned (empty active scope).

---

## 1. What the pull brought in

`9d58cb7..aec2ea9`, 7 commits, 2,436 insertions. Nothing was broken by it — the gate was
green on arrival and is green now. What arrived:

- **proof provenance** (`lib/proof-provenance.js`) — `detector_version` now stamps
  `<template>:proof<N>` instead of the app version, so an experiment from superseded proof
  logic is distinguishable. `GET /api/proof/stale` is the re-verify queue. This is the right
  fix for the wrong thing that was there.
- **repro export** (`lib/repro.js`) — `GET /api/findings/:id/repro`, `?format=md`. Verified
  live: a real markdown recipe came back for finding #32.
- **scope presets** (`lib/scope-presets.js`) — save/apply an imported asset list under a name.
- **nuclei WAF block filtering** (`lib/nuclei-waf.js`) + mid-scan proxy re-validation.

## 2. Verdict

The tool still refuses to lie, and the one place it was lying to *itself* is now fixed.

**Overall: 7.3 / 10** — up from 7.1 on 2026-11-18, on a modest code diff but a real
correctness one.

| Area | 2026-11-18 | Now | Why |
|---|---:|---:|---|
| Evidence / proof model | 8.5 | **8.5** | Provenance + stale queue close the "labels drop silently" hole. Repro export is a real submission artifact. |
| Scope / safety | 8.5 | **8.5** | Enforcement solid; a gitignore hole on `config/scope-presets/` leaked engagement data (fixed — §3). |
| Detection breadth | 8.0 | **8.0** | 100 registry templates, 19 families, 408k CVE catalog, 232 payloads. |
| Verification depth | 6.5 | **6.5** | 24 of 79 templates call `ctx.control()` (30%). Unchanged. |
| Discovery / coverage | 5.0 | **5.0** | 3,571 crawled URLs → 10 ranked endpoints → **3 with a parameter**. Still the bottleneck. |
| Learning / ranking | 4.5 | **4.5** | 0 labels on this DB. Gate correctly closed. |
| UI / workflow | 7.0 | **6.5** | The two new endpoints landed **API-only**: `grep` finds zero references to `/api/proof/stale` or `/repro` in `public/`. |
| Reporting | 7.5 | **7.5** | Writeups, coverage, candidates export all answered 200 with real bytes. |
| Reliability / testing | 8.0 | **7.5** | 106 suites / 2,137 assertions — but the browser guard was a hardcoded two-file check that let two offenders through (§3). |
| Extensibility | 7.5 | **7.5** | Registry + lab fixtures + 30 docs. `server.js` at 8,355 lines is the ceiling. |

## 3. The defect found (and fixed)

`lib/browser.js` exists because Playwright pins a Chromium build number: a machine with
Edge installed but no `npx playwright install` fails every browser feature. `browser-test.js`
was written to prevent exactly that regression — but its assertion named **two files by hand**:

```js
const sessionSrc = fs.readFileSync('…/lib/browser-session.js');
const proofSrc   = fs.readFileSync('…/lib/xss-proof.js');
check('browser-session does not launch chromium itself', !/playwright\.chromium\.launch/…);
```

Two modules were written after that test and rolled their own chain:

| File | Symptom |
|---|---|
| `lib/report-export.js:398` | `GET /api/scans/:id/export.pdf` → **HTTP 500** `Executable doesn't exist at …chromium_headless_shell-1255`. Every report export was dead on any machine without the bundled build. |
| `tests/payload-prover.js:794` | `npm run prove` printed **`skipped (playwright/chromium unavailable)`** and graded all 25 XSS payloads as reflected-not-executed. |

Signed against all three: the 764-file sweep (Edge), the PDF download, the prover.

| | before | after |
|---|---|---|
| `export.pdf` | 500, 63 bytes of JSON error | **200, 154,317 bytes, `%PDF-1.4`** |
| `npm run prove` | `skipped`, XSS ungraded | **`chromium: 24/25 XSS payloads executed`** |
| gate | 106 suites / 2,137 assertions / 0 fail | 106 suites / **2,138** / 0 fail |

The fix is the small one: `report-export.pdf()` and the prover call the shared
`browserLauncher.launch()`; a failed launch in `pdf()` becomes a **503 with the actionable
message** instead of a 500 that the error middleware replaces with "see server log". The
assertion is now a directory sweep instead of a hardcoded pair, so the next module cannot
sneak past it.

**Second, smaller fix:** `config/scope-presets/` was **not gitignored** while every sibling
engagement path is (`config/programs/`, `config/scope-targets.json`). A saved preset holds the
imported program's asset list. A `git add -A` would have published a customer's scope to
`github.com/G34ts/Nexus-Bounty-Agent`. One line added; verified with `git add -An`.

The 1 remaining unproven XSS payload is honest, not a defect:
`data:text/html,<script>alert(1)</script>` in an `href` is client-dependent, and the prover
labels it `(reflected, not executed)` rather than claiming execution.

## 4. Measured state

| Metric | Value |
|---|---:|
| npm scripts | 66 |
| test files wired into the gate | 106 |
| assertions (this run) | 2,138 |
| HTTP routes | 126 unique / 135 handlers |
| lib modules | 67 (+ 697 generated CVE modules) |
| script templates | 79 files → 100 registry entries |
| family probes | 19 |
| templates calling `ctx.control()` | **24 / 79 (30%)** |
| payloads proven | 230 / 232 |
| `server.js` / `public/app.js` | 8,355 / 6,363 lines |

Database on this endpoint (not the office DB):

| Metric | Value |
|---|---:|
| findings | 43 (**all `candidate`**) |
| verified / refuted / untestable | 0 / 0 / 0 |
| experiments | 75 (9 proven, 66 no-signal) |
| scans | 25 — 14 completed, 7 killed, 4 failed |
| assets | 168 (144 endpoint) |
| training labels | **0** |
| stale proof leads | 6 |
| `ctx.control` coverage of the re-verify queue | 0 of 6 |

## 5. What to add — and what is actually necessary

### Necessary (the tool is wrong without it)

1. **Run `browser-test`'s sweep in CI, with a browser installed.** The sweep now catches a
   bypass, but CI installs no browser and runs no browser step, so on `ubuntu-latest` the live
   launch branch degrades to `SKIP` and the PDF path is never exercised. Add
   `npx playwright install chromium --with-deps` and one `npm run prove` (or at least a
   `pdf()` smoke) to the workflow. Otherwise this class of bug can return green.
2. **`ctx.control()` for the 6 stale leads.** `/api/proof/stale` names them; each is a
   template whose proof logic changed. Re-verify them in Proof Lab, or the provenance work is
   a queue nobody drains.
3. **Surface the stale queue and repro in the UI.** They are API-only. A stale-count card on
   the Proof view and a "Copy repro" button in the finding drawer is the whole feature — the
   data is already there, only the surface is missing.

### Corrections (2026-11-21)

Two of the diagnoses above were wrong, and the corrections matter more than the
original text. Both are fixed — see `docs/HANDOFF-2026-11-21-controls-params.md`.

- **§3 item 4 was not a missing feature.** Parameter discovery already existed; it
  was wired into `lib/probe-stage.js`, which only runs when `activeProbe` is on
  (default off), so a default scan never mined anything. It is now called from the
  endpoint-ranking step on every scan. Verifying it also found that `classify()`
  ignored headers, making the whole `redirect` group undetectable, and that only
  the first discovered name was fed back.
- **§5 item 2 was not missing controls.** All 6 stale rows already carried
  `control_ref: control:header-absence-reproduces`; they are stale only because
  every experiment in the DB predates the provenance commit. The real defect was
  that both templates recorded the control *before* the request that earns it, so
  an unreproduced claim carried a passing ref. Fixed: the control is earned, or
  not claimed.
- **§5 item 5 said "top 20"**; measured, 55 file-backed templates lacked a control
  (24/79). The top 20 are done and the count is now 42/79, with an assertion
  pinning 9/9 Critical and a floor of half the registry.
- **Not in the evaluation at all:** `lib/waf-block.js` classified
  `{"error":"forbidden"}` as a WAF block. The engine drops every finding from a run
  whose baseline looks blocked, so a genuine escalation was silently discarded
  when its control request returned 403. Fixed and pinned in both directions.

### Worth adding (real gaps, in order)

4. **Parameterised-endpoint discovery.** 3,571 URLs → 3 with a parameter. `paramMineAuto` is
   on by default and still produced 3. Nothing else in the tool matters if the detectors have
   no parameter to inject into. This is the single highest-value item on the list.
5. **`ctx.control()` on the top 20 templates that lack it.** 24/79 is 30%; the control contract
   is the reason 143 findings were `untestable` on the office DB.
6. **Diagnose the 4 `failed` scans.** They carry code `unknown` with evidence
   `"no diagnosis or stderr recorded"`. The classifier is honest, but a failure that records
   no evidence cannot be fixed. Capture the stage stderr tail on the failure path.
7. **README claim drift.** It says `1,944 assertions across 104 suites`; the measured number
   is `2,137 across 106`. One line, but it is the number the next session trusts.

### Do not add

More detectors, more scanners, or more templates. Detection breadth is 8.0; verification
depth 6.5 and coverage 5.0. The constraint is on the verification side.

## 6. Bottom line

The pull was clean and the code it brought is good. The one thing wrong was not in the new
code — it was a guard test that named two files instead of checking the property, which let a
dead PDF export and an ungraded XSS prover sit green for several sessions. Both are fixed and
proven with real output.

The tool's honest output on this DB is still **"0 reportable, 43 candidate, 0 labels"**. That
is the correct answer, and it says the next move is parameter discovery and Proof Lab, not
another scan.
