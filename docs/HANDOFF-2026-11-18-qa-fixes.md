# QA triage and fixes — 2026-11-18

Source: Gemini 4 Carbon assessment (`qa_assessment_report.md`), 125 objectives,
112 PASS / 13 FAIL, release verdict NO-GO. Every P0 and the highest-impact P1/P2
claims were reproduced in code before changing anything.

## Confirmed and fixed

| QA ID | Severity | Verified claim | Fix |
|---|---|---|---|
| **SCOPE-12** | **P0** | A seed on a sibling subdomain passed intake because the route checked only the apex grammar; discovered hosts entered `dnsx`/`httpx` without the imported list. | `scopeTargets.allows(seed)` at submission; new `allowsHost()` gate applied to seed hosts and every subfinder-discovered host before the hosts file is written. Regression: `tests/scope-seed-guard-test.js` (400 `NOT_IN_IMPORTED_SCOPE`, zero scan rows). |
| **EVID-09** | **P0** | `redact.evidence()` stripped sensitive **keys** but stored string leaves verbatim; `endpoint` and `reason` bypassed it entirely. | `redact.scrub()` with 8 string patterns (Bearer/Basic, Cookie, JWT, AWS key, URL userinfo, token query params, secret k=v). Applied to every evidence string plus `endpoint`, `param`, `reason` in `store.addExperiment`. Regression in `tests/experiment-test.js` (sentinel absent from the stored row). |
| **probe-stage outcome map** (report §3.2.1A) | P1/P2 | `inject` emits `no-signal` / `not-applicable`; the mapper only knew `clean`/`skipped`, so zero-request runs became `inconclusive`. | `outcomeFor` maps both; `not-applicable` → `untested`, `no-signal` → `no-signal`. |
| **family id prefix** (report §3.2.1B) | P1/P2 | Family rows wrote `xss`; applicability/planner looked up `family-xss`, so 285 rows were invisible. | New rows write `family-<id>`; applicability accepts both forms; planner falls back to the bare id; coverage canonicalises the registry comparison. |
| **UI empty-detector copy** (report §3.2.2) | P2 | Zero-detector scan rendered “Every attempted detector reached the app and saw no signal.” | Branches on `data.detectors.length`; says “No detectors were attempted in this scan.” |
| **Closed triage counts** (report §3.2.3) | P2 | `findingsByScan` / `scanCounts` / `findingCounts` did not exclude `closed:%`, so header and severity strip disagreed and closed rows reached reports. | All three filter `triage NOT LIKE 'closed:%'`. |
| **skipStages ordering** (report §3.2.4) | P2 | “Skip subfinder” + a URL target was rejected before the URL's seeds were merged. | Validation moved after target resolution; URL targets with seeds are accepted, targetId with no seeds still rejected. |
| **Agent iteration double count** (report §3.2.5) | P2 | Both the dispatch row and the decision row bumped `agent_runs.iterations`. | `addAgentStep({countIteration:false})` on the dispatch row; one bump per loop. |
| **INPUT-03** | P2 | `?targetId=1.5` returned 200; `/api/findings/abc/*` returned 404 from NaN. | `parsePositiveInt()` + `INVALID_FINDING_ID` / `INVALID_TARGET_ID` on findings subroutes and `/api/experiments`. |
| **DATA-02** | P2 | `lib/rag.js` had a top-level `require('better-sqlite3')`, crashing the `node:sqlite` fallback. | Lazy `openDatabase()` with `node:sqlite` fallback. |
| **DATA-03** | P2 | No `DELETE /api/targets/:id`; experiments had no FK cascade. | `store.deleteTarget()` transaction deletes reviews, experiments, findings, scans, assets, script runs, target; route + audit. Regression in `coverage-ledger-test` (removed counts; 404 coverage afterwards). |
| **DATA-05** | P2 | `markFindingSuperseded` rewrote a resolved sighting as `recurring`, erasing regression history; `scanDiffFor` read resolutions from future scans. | Resolved rows stay resolved; `resolvedHistory` only includes resolutions older than the scan being diffed. Lifecycle test updated to the corrected sequence. |
| **SCOPE-11 / CLI-03** | P2 | CLI guard accepted `http://x`, ignored `NEXUS_OUT_OF_SCOPE`, and used `PRIVATE_ADDRESS`. | Shared grammar (hostname regex, userinfo rejection), env out-of-scope list, `BLOCKED_ADDRESS`. Regression assertions in `scope-seed-guard-test`. |
| **CLI-01** | P2 | `scripts/run-script.js` never wrote `script_runs`. | Creates and finishes a `srun_cli_*` row, audits `script.run`, and degrades to a warning if the DB is unavailable. |
| **UI-07** | P2 | Drawer had no reconstruct link. | “Open the reconstructable attempt record” links `/api/findings/:id/reconstruct` inside the drawer. |
| **UI-10** | P2 | Inline `style="width:…"` was blocked by CSP, forcing severity bars to 100%; two inline margins in `index.html`. | Bar width set through CSSOM after creation; inline margins replaced with `.agent-copy--spaced/--tight`. UI test now fails on any CSP console error. |
| **UI-02** | P3 | 390 px overflow on reviews (+41) and burp (+295). | `#view-reviews, #view-burp { overflow-x:auto }` under 640 px. UI test measures both at 390 px. |
| **COV-01** | P3 | QA plan expected funnel key `ranked`; ledger emits `endpoints`. | Plan aligned to the shipped key and label. |
| **CSV omission** | P3 | `qa-objectives.csv` dropped `INPUT-01` and `SELF-06` (a `|` inside the method cell split the row). | Parser regenerated; 125 rows, all groups present. |

## Historical data repair (opt-in)

The vocabulary fix does not rewrite old rows. `scripts/backfill-experiments.js`
reports first and writes only with `--write`:

```text
node scripts/backfill-experiments.js           # dry run
node scripts/backfill-experiments.js --write
```

On the real DB the dry run reports exactly the QA numbers:

```text
not-applicable rows stored as inconclusive : 192
clean-miss rows stored as inconclusive      : 36
family rows with a bare detector id         : 285
```

## Verification after the fixes

```text
npm test  →  1,631 assertions · 82 suites · 0 failed · exit 0
scope-seed-guard    5
coverage-ledger    40
coverage-ui        11  (incl. CSP + 390 px)
experiment         25
lifecycle          27
lifecycle-api      42
```

## Still open (not defects from this report, or not fully closed)

1. **Agent loop depth.** `/api/agent/loop` still re-runs Nuclei presets; it does
   not dispatch planner-selected library/script stages. That is a product gap
   (report §6 Priority 2), not a regression.
2. **DATA-02 fallback has no automated boot test.** The lazy require is in
   place; reproducing the fallback needs a process with the native addon hidden.
3. **CLI-01 has no automated test.** The row-writing path is exercised manually
   against the lab; the API path is covered.
4. **DATA-05 diff scenario** is covered by the lifecycle history expectation,
   not by a three-scan API fixture.
5. **SAML/AMSI P3** (`payload-proof.json` quarantine) is an environment issue;
   the WebSocket cap notice is still not persisted to `scan_events`.
6. **WAF ladder / encoding rungs, OpenAPI ingestion, roles UI** remain the
   roadmap’s next feature work, not QA defects.