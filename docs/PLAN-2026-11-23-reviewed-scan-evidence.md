# Reviewed scan evidence and reporting plan

## Baseline

The two newest local scan records both started on 2026-11-23 and completed at the Nuclei stage. The review used a read-only SQLite snapshot and the project’s current reportability and corpus functions. Short run suffixes identify the records below.

| Run suffix | Stored findings | Refuted | Confirmed informational | Unreviewed automated closures | Reportable | Nuclei requests / matches / errors | Reported share of request estimate |
|---|---:|---:|---:|---:|---:|---|---:|
| `2b453f` | 2 | 2 | 0 | 0 | 0 | 29,112 / 0 / 836 | 55% |
| `982407` | 9 | 3 | 2 | 4 | 0 | 7,630 / 0 / 4,970 | 3% |

All seven reviewed findings in these two runs have a linked experiment. Review activity that day includes one additional informational verdict for finding #187 from the November 20 run. All eight November 23 review entries lack structured `evidence_refs`. Both new runs logged successful JS mining, with 230 and 94 reported paths respectively. Those counts describe discovery output. Coverage and review metrics should use their own evidence.

| Findings | Saved verdict and reasoning | What the evidence supports |
|---|---|---|
| #197 and #198 | Refuted. Both reviewers describe query text copied into a normalization redirect. | Redirect echo. The family and library records have different stored endpoints and fingerprints. Group the reason for trend analysis while retaining both rows. The endpoint’s frontend stack is contextual evidence. |
| #190 | Refuted. Paired responses both returned public registration HTML, and the stored account-field check was false. | Public response similarity. The linked attempt is still `proven` and carries a control reference. |
| #191 | Refuted. The input appeared in the returned page and no independent effect was demonstrated in the review. | Input reflection. The linked attempt is still `proven` and carries a control reference. |
| #195 | Refuted. Responses were ordinary 200 HTML with standard Nuxt markup. | A public framework marker. The linked attempt is still `proven` and has no control reference. |
| #192 and #196 | Confirmed informational. The reviews identified a public robots file and infrastructure indicators. | Public metadata and observed infrastructure indicators. Both are withheld by the reportability gate. |
| #188, #189, #193 and #194 | Automated closure. Each has a triage status and zero saved reviews. | Four stored observations with no analyst label. |

For the whole local store, `ranking.labels()` returned 33 labels from 45 confirmed or refuted finding states. Twelve lack a linked attempt. The seven reviews from the new runs and the additional review of #187 account for the eight-label increase from the previous local baseline of 25. The existing gate remains closed at 33 labels across 22 classes, two contexts and seven hosts. Ten of the 33 labels are informational confirmations. This batch is suitable for regression checks. Its size and the absence of reportable confirmations limit any estimate of vulnerability precision or recall.

## P0. Make coverage and export counts agree

Use the same reportability predicate in the coverage ledger and the exports. The reproducer uses a synthetic row whose assessment is `refuted` and whose disposition is `eligible`. `proofGate.isReportable()` returned `false`, while `coverage.build()` counted it as reportable. `lib/coverage.js` currently checks disposition alone at the aggregation boundary.

Record the existing Nuclei summary as structured report data with requests, matches, errors, exit state and completion estimate. Older records can be read from the final summary event with explicit legacy provenance. If that event is absent, show unavailable statistics. Label the percentage as a share of Nuclei’s request estimate. Keep that value distinct from application coverage.

**Acceptance.** An offline export test shows identical reportable totals in the ledger and export for mixed assessments and dispositions. Saved summary replay reproduces both rows in the baseline table. An exit-code-zero summary with 0 matches, 4,970 errors and 3% estimated completion displays all four values. Missing telemetry stays unknown. Preflight failure, edge filtering and a completed run with observations render distinguishable coverage states.

**Benefit.** Analysts can tell how much evidence was collected before drawing a conclusion from an empty report.

## P1. Separate recorded attempt outcomes from reviewed conclusions

Keep the original attempt record available for audit. For report and review surfaces, show the observed signal, the analyst assessment, and the reporting disposition as separate fields. `lib/library-stage.js` currently assigns `proven` whenever a successful result has any hit, so candidate rows and informational observations share the same recorded outcome as stronger evidence. All five refuted findings in the batch still have linked attempts marked `proven`. A control reference should be displayed alongside what the review says it established.

**Acceptance.** Replay the seven saved reviews using sanitized review metadata. Display five refutations, two informational confirmations and zero reportable findings. Show four automated closures outside the analyst review tally. Synthetic fixtures distinguish a public response, redirect echo, input reflection, and ordinary framework markup by the evidence actually recorded. Compare output totals to distinct finding IDs.

**Benefit.** Reviewers can see why a candidate was dismissed and which evidence supports a public observation. The same conclusion stays consistent across reports and review history.

## P2. Turn review reasoning into auditable knowledge

Add optional structured fields to saved reviews for a reason code, an evidence reference and a short explanation. Preserve the original free text. Start with the patterns observed here, including redirect echo, public response similarity, input reflection, ordinary framework markup, public metadata and infrastructure fingerprinting. Treat historical free-text classification as a suggestion for analyst approval. Store stable references to redacted local evidence. If the supporting artifact is missing, record that explicitly and keep the verdict.

Audit attempt linkage separately. Verify detector version and explicit finding/attempt identifiers before treating an attempt as attributable to a review. For a future one-attempt-to-many-findings case, model those links separately from the count of attempts. A same-scan and same-detector match is a search hint. Record ambiguous links as unresolved.

**Acceptance.** Each of the seven cases can be attributed to its saved verdict and linked attempt. The two redirect cases appear together in a reason summary while retaining distinct findings. A review without evidence refs remains readable. A synthetic one-attempt/two-finding fixture displays one attempt, two links and at most one verdict per finding. Ambiguous and missing links remain visible.

**Benefit.** Nexus can explain recurring mistakes across runs and preserve why each example was accepted or rejected, even when detector versions change.

## P3. Evaluate review quality offline

Pin this batch as a versioned regression set. Use synthetic fixtures for edge cases and reserve separate scans for evaluation. Where examples share a host, incident, or recurring fingerprint group, keep them together in a single partition to avoid counting near-duplicates as independent validation. Measure report disposition agreement, review-to-attempt linkage, evidence-reference completeness, telemetry completeness, and recurring reasons by version. Track confirmed informational observations separately from reportable confirmations. Publish the sample counts alongside any rates.

**Acceptance.** A repeatable local evaluation yields the same baseline on the same snapshot and surfaces any change in classification or report counts. As the corpus grows, publish uncertainty and per-reason sample sizes. Results from this batch inform the evidence and reporting backlog.

**Benefit.** The tool’s knowledge grows through reviewed examples, evidence references, and repeatable checks. Improvements can be demonstrated by fewer misleading report entries, clearer coverage gaps, and more reviews that can be reconstructed.

## Additional scanner improvements

These items extend the evidence and reporting work above. They are planned changes, not implemented features. The code observations below came from the current checkout; proposed benefits must be measured with offline fixtures before rollout.

### S1. Enforce shared request, byte and deadline budgets

**Observed gap.** `lib/library-stage.js` sets the per-template allowance with `Math.max(4, Math.min(60, remaining))`, so one to three remaining requests still allocates four. In `server.js`, JS mining checks its script cap after reading another bundle, counts pages as scripts, and fetches source maps outside that count. Its size check occurs after `res.text()` has consumed the body.

**Implementation.** Introduce a scan-scoped budget with request reservations, a byte limit, a deadline and cancellation propagation. Require each participating transport to reserve before dispatch. Count baseline, control, retry and redirect requests. Bound streamed response reads and cancel them at the byte limit. Keep page, bundle, map, attempted-request and completed-request counters separate. Expose per-stage allocation and exhaustion reasons. For external scanner processes, record their own counters and termination behavior explicitly; do not claim exact per-request enforcement through a wrapper that cannot observe dispatch.

**Acceptance.** Offline tests with zero, one, two and three requests remaining never exceed the allowance. Retry, redirect, baseline and control requests consume the same budget. A stalled or oversized response is cancelled within the configured bounds. Cancellation reaches child work, and budget exhaustion remains a coverage gap. Test concurrent reservations for oversubscription.

**Benefit and measurement.** Predictable resource use and scan duration. Compare configured limits against actual dispatched requests, bytes and deadline overruns, with external-process limitations stated separately.

### S2. Apply full URL scope rules before discovery fetches and redirects

**Observed gap.** JS mining applies the full `scopeGate` to extracted endpoints, but page, bundle and source-map fetches primarily use host checks. `fetchText()` uses automatic redirects. A host-level match does not establish that a resource satisfies path restrictions, imported scope or exclusions.

**Implementation.** Reuse the scan's complete URL policy before every page, bundle and map fetch. Follow redirects manually with a bounded hop count, resolving each Location against the current URL and checking the destination before dispatch. Preserve the intended access context without forwarding credentials across origins. Record rejected hops and the reason, and resolve extracted relative routes against the verified final resource URL.

**Acceptance.** Local fixture servers prove that a permitted resource is fetched, an excluded same-host path is never requested, and a redirect outside scope is stopped before contacting its destination. Cover relative redirects, redirect loops, unsupported schemes and missing scope policy. Rejected discovery requests are visible without being counted as tested application surface.

**Benefit and measurement.** Relevant discovery and traceable scope decisions. Measure prevented out-of-scope requests and retain endpoint provenance so third-party content cannot silently enter the scan surface.

### S3. Track discovery quality and coverage gaps

**Observed gap.** The latest runs reported 230 and 94 mined paths. Those counts leave reachability and coverage unclear.

**Implementation.** Build a coverage view from stored discovery artifacts and attempt records. Record each endpoint's source, observed method and parameter locations when available. Show distinct counts for extracted, observed and tested routes, with skip reasons where recorded. Mark missing evidence as unknown.

**Acceptance.** Offline fixtures with duplicate routes, public shells, missing methods and untested routes produce distinct funnel counts. Each tested count is traceable to a stored attempt. A discovered route without an attempt stays visible as a coverage gap.

**Benefit and measurement.** Track the share of discovered routes with observations, the share with recorded attempts and recurring reasons for gaps.

### S4. Cache unchanged JavaScript and source-map discovery

**Observed gap.** The inspected mining path has no content-hash or HTTP-validator cache for extracted routes. Repeated scans can download and parse unchanged resources again.

**Implementation.** Cache discovery by resource URL, content hash, parser version and access context. Use conditional requests where server validators are available. Reapply the current scope policy when reading cached routes. Set expiry and storage limits, handle changed or absent validators, and keep sensitive context identifiers out of persisted cache keys. Cached routes are discovery history; vulnerability evidence still needs its own freshness rules.

**Acceptance.** An unchanged resource reuses parsing results, a changed body invalidates them, and parser-version or access-context changes prevent inappropriate reuse. A new scope exclusion removes cached routes from selection. A cache failure falls back to bounded normal discovery. Test 304 responses, stale entries and cache eviction.

**Benefit and measurement.** Less repeated download and parsing work. Measure transferred bytes, parsing time, hit rate and stale-entry rejection against an uncached replay of identical resources.

### S5. Coordinate host pacing and explain transport failures

**Existing capability.** `lib/scripts/engine.js` already uses `backoff.retryAfterMs()` for retryable responses. Extend that behavior rather than adding a parallel retry system. The high Nuclei error count does not establish throttling; inspect error categories first.

**Implementation.** Classify transport, timeout, filtering, throttling and application responses consistently. Share bounded cooldown and concurrency state across participating detectors on the same host and access context. Record pause, retry and resume reasons, honor cancellation and the scan deadline, and expose unsupported coordination with external processes. Avoid treating every 403 or 503 as the same condition.

**Acceptance.** Local fixture tests show that Retry-After affects sibling detector work, ordinary application denial remains distinguishable from rate limiting, retries stay within S1 budgets, and a recovery resumes work without a retry burst. Missing error detail remains unknown. Structured reports show error categories separately from zero matches.

**Benefit and measurement.** Fewer repeated failures and a clearer account of incomplete runs. Measure failure categories, retry volume, cooldown behavior and useful application responses per request before claiming improved coverage.

## Implementation order

Start with P0 because it corrects counts that downstream readers rely on. Preserve the P3 baseline before behavior changes; P1 and P2 can use the same fixtures and record identifiers. For the scanner extensions, implement S1 shared budgets, then S2 URL and redirect checks, S3 discovery quality, S4 caching, and S5 coordinated pacing. S3-S5 depend on reliable accounting from S1 and current-scope validation from S2.

Deliver each item as a bounded change with its focused offline acceptance tests. Run the relevant report, coverage, scope and budget regression suites, followed by the full project suite for implementation changes. Keep existing learning thresholds and historical reviews intact. This document records planned work; no scanner behavior, review records or live targets were changed by this documentation update.

## Status — 2026-11-23

**P0 implemented.** `proofGate.isReportable()` is now the single predicate used by the coverage ledger, the proof chips and both exports; it also refuses a verified + eligible row that triage closed as hardening-only. Nuclei's closing counters are persisted on the scan (`scans.nuclei_json`), older runs fall back to their final `nuclei finished · …` event with `source: legacy-log`, and the coverage payload, PDF and writeup show requests, matches, errors and the estimate share. Verified on the two reviewed runs: 29,112/0/836/55% and 7,630/0/4,970/3%, both still 0 reportable.

**P1 implemented.** `lib/evidence-summary.js` keeps the recorded observation separate from the analyst review, flags a positive attempt a reviewer refused, and is returned by `GET /api/findings/:id/reconstruct`, the report's withheld-candidate payload and the candidates appendix (new Attempt / Review columns). On finding #190 the summary reports `observation.outcome: proven`, `review: refuted / excluded`, `conflict: true`, `reportable: false`.

**P2 implemented.** `lib/reason-codes.js` is the vocabulary; `findings.review_reason_code` and `finding_reviews.reason_code` store the code as a column, the proof route and `PATCH /api/findings/:id/review` accept it, `evidence_refs` is bounded and persisted, `/api/learning/metrics` returns `reasonCodes`, and `npm run labels:provenance` prints the split. Pre-code rows stay `unclassified`.

**P3 implemented.** `npm run reviews:eval` (`lib/review-eval.js`) reports the reviewed sample, reportable/withheld split, agreement vs eligible-only agreement, linkage, evidence-reference coverage, telemetry coverage and reason frequency. Deterministic, no network, no writes; small samples are labelled, not rounded into a rate.

**S1 implemented for internal stages.** `lib/budget.js` reserves requests, bytes and the deadline before dispatch. JS mining charges every page, bundle, map and redirect hop and streams bodies; the library allocates at most what remains. External CLI tools keep their own counters and are reported separately — the plan never claimed per-request enforcement for them.

**S2 implemented.** Discovery fetches apply the full URL gate before every hop and follow redirects manually with a 5-hop cap and scheme check.

**S3 implemented.** Discovery summaries persist on the scan (`scans.discovery_json`) and the coverage ledger/PDF/writeup show extracted vs tested vs untested; pre-column runs keep `tested` unknown rather than zero.

**S4 implemented.** `lib/js-cache.js` caches routes per URL + scope + parser version with ETag/Last-Modified revalidation; cached routes are re-checked against the current scope.

**S5 implemented for internal stages.** `lib/host-pacer.js` shares a capped cooldown per host/context between JS mining and the library verifier; 403 stays an authorisation answer, not a pause. External tools remain outside the pacer, as stated above.
