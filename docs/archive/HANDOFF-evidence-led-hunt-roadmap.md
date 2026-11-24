# Handoff — Evidence-Led Hunt Roadmap

**Status:** Design document. The implementation status below tracks what has shipped and what remains open.

**Implementation status (2026-11-18):**
- Phase 0 (reconciliation) — **done**: P0–P5 code is present and wired; the
  learning gate is data-blocked (0 reviewed labels on the real DB, 165 findings /
  1,393 experiments).
- Phase 1 (evidence-contract audit) — **done**: skipped templates now write an
  `untested` attempt row; the engine exposes the last response so
  `content_type`/`response_class` are recorded. Control refs that need a template
  contract remain an explicit, measured gap. See
  `docs/HANDOFF-2026-11-18-phases-1-4.md`.
- Phase 2 (coverage ledger) — **done**: scan and target scopes, crawl/ranked
  funnel, applicability per class, coverage in the report payload, Markdown/HTML
  writeup **and PDF**, console card with a target-wide toggle. `GET /api/scans/:id/coverage`,
  `GET /api/targets/:id/coverage`.
- Phase 3 (verification quality) — **done (v1)**: proof-mechanism map and
  yield; every real detector is classified; `ctx.control(ref)` records a
  detector's own control and four templates name theirs. Templates that cannot
  supply a control still record `null` by design.
- Phase 4 (recommendation-only planner) — **done**: `lib/planner.js`,
  `POST /api/plan/preview`, Report page "Recommended next" card. It writes and
  sends nothing; the authored order still runs.
- Phase 5 (adaptive ranking) — **blocked on data**: 0 judged labels on the real
  DB. No code change can substitute for review.
- Research intake — **policy shipped**: `docs/research-intake.md`.
- Session detail: `docs/HANDOFF-2026-11-18-coverage-ledger.md` and
  `docs/HANDOFF-2026-11-18-phases-1-4.md`.
**Purpose:** Evolve NexusBountyAgent from a collection of recon/scanning/checking stages into an evidence-led workflow that identifies relevant security gaps, recommends efficient checks, verifies candidate issues, and learns cautiously from reviewed outcomes.
**Audience:** NexusBountyAgent maintainers and security operators.

## Executive Summary

The project already has significant foundations: scoped recon and scanning, active probes and a script library, class-specific proof checks, experiment records and reviews, ranking/learning infrastructure, a writeup knowledge base, and local vulnerable/negative fixtures. The next step should not be indiscriminately adding more payloads or placing an LLM in the vulnerability-verdict path. It should connect these capabilities into a measurable, explainable pipeline.

The central product principle is:

> Research and heuristics propose. Bounded checks gather evidence. Independent, class-specific verifiers assess it. Humans review technical validity and reportability separately. Evaluation determines whether adaptations improve outcomes.

The project should optimize for trustworthy, reproducible, useful findings and efficient operator effort—not a “secure” score, maximum request count, or a promise of zero false positives.

## Why Make This Change

Today’s central concern is that a scanner alert is not necessarily a real, reproducible, in-scope, reportable vulnerability. More detectors can increase candidate volume without improving confirmed results. Conversely, a quiet scan may mean the target was clean, a check was not applicable, authentication was missing, a challenge blocked it, the budget ran out, the detector never sent a request, or coverage was too shallow.

The change is intended to close that gap by making the system answer, for every check:

- What surface or signal caused this check to be considered?
- What preconditions and identity/context did it require?
- Did it actually send the intended request and controls?
- Did the application, an edge device, a rate limiter, or a transport failure answer?
- What evidence supports or contradicts the vulnerability hypothesis?
- What remains untested, blocked, stale, or uncertain?
- Why is the next check recommended, and what will it cost?

## Expected Benefits

- Fewer unsupported alerts by requiring a class-appropriate proof, not just a status, banner, reflection, or response difference.
- Better triage efficiency through reproducible evidence, explicit uncertainty, and concise report-ready records.
- More honest coverage: distinguish untested, not applicable, blocked, throttled, reached-app-with-no-signal, inconclusive, and proven.
- Better use of request and analyst budgets by ranking explainable checks while reserving effort for breadth and reassessment.
- More reliable learning because human labels retain provenance and context instead of treating suppression or disappearance as ground truth.
- Faster, safer research-to-tooling: public writeups become cited hypotheses and reviewed fixtures before becoming runnable checks.
- Measurable progress across releases rather than relying on template count, a green test suite, or one successful lab demonstration.

## Proposed End-to-End Flow

### 1. Program and Scope Intake

Ingest the program’s assets, exclusions, permitted methods, rate limits, authentication requirements, and relevant policy text. Preserve source, retrieval time, and version so each run can be interpreted against the policy that applied then. Convert the policy into a validated execution plan; prohibited or out-of-scope checks are not run.

**Output:** Versioned execution policy and accepted scope.

### 2. Surface Inventory

Combine existing recon, crawler output, API descriptions, forms, parameters, technology observations, operator-supplied identities, and prior assets. Normalize URLs, remove duplicates and low-value variants, preserve provenance and freshness, and represent relationships such as host → route → parameter → identity/context.

**Output:** An evidence-backed surface graph, with discovered/normalized/eligible counts and last-seen information.

### 3. Applicability and Coverage Ledger

For each detector/class, record why it may apply, required prerequisites, whether it ran, and what outcome it reached. A class with no matching surface or missing precondition is not silently called clean. Keep the state vocabulary consistent across producers and reports.

**Suggested states:** `untested`, `not-applicable`, `blocked`, `throttled`, `reached-app-no-signal`, `inconclusive`, `candidate`, `proven`, `refuted`.

**Output:** Per-target coverage view and machine-readable ledger; never a binary “secure” verdict.

### 4. Explainable Attack-Flow Planning

Rank checks using observed surface, prerequisites, prior independently reviewed results, expected information gain, cost, and remaining time/request budget. Each recommendation should include its rationale, evidence, prerequisites, expected cost, and confidence. Keep authored ordering available, reserve budget for untried classes, and periodically reassess deprioritized classes so ranking cannot create permanent blind spots.

Start with deterministic rules and shadow recommendations. A learned scorer may later adjust ordering, but it must not decide whether a vulnerability exists or silently suppress checks/findings.

**Output:** Reviewable plan and recommended ordering; no autonomous verdict.

### 5. Bounded Execution and Attempt Capture

Run reviewed checks through shared scope, identity, egress, rate, timeout, and budget controls. Make state-changing or otherwise intrusive checks explicitly opt-in and record their policy basis. Persist a redacted, versioned attempt record containing the exact scoped endpoint/parameter/method, identity label, detector/version, baseline/test/control references, response classification, timing, budget, and outcome. Keep secrets and unnecessary sensitive bodies out of ordinary evidence and exports.

**Output:** Reconstructable experiments and accurate request accounting.

### 6. Independent, Class-Specific Verification

A candidate signal proceeds through a verifier suited to its class. Examples include repeated baseline/true/false/control comparisons, two-identity ownership differentials, write/read-back, browser execution hooks, or a controlled effect. Do not accept the same attacker-controlled reflection as both probe and proof. Timing-only signals need repeated controls and must remain inconclusive when variance prevents a defensible conclusion. Stop at the minimum evidence needed to establish the issue.

**Output:** Candidate, proven, refuted, blocked, or inconclusive, with evidence and verifier version.

### 7. Human Review and Reporting

Keep technical assessment distinct from reporting disposition. A technically real issue may be out of scope, duplicate, informational, or otherwise not reportable; a failed reproduction may be inconclusive rather than false. Preserve reviewer, reason, time, evidence references, detector version, and append-only history. Generate reproduction steps and impact from stored evidence, not invented details.

**Output:** Auditable review and evidence-grounded report draft.

### 8. Learning and Evaluation

Use only appropriately reviewed labels for learning. Preserve label provenance and context; automated suppression, recurrence, disappearance, or scanner confidence are not equivalent to human ground truth. Evaluate recommendations against a deterministic baseline, stratify or hold out by host/time to reduce leakage, track missed known cases, and roll back if coverage or false-positive performance regresses.

**Output:** Versioned, explainable ranking changes with measurable evidence of benefit.

### 9. Research Intake and Knowledge Maintenance

Treat public writeups and advisories as research leads, not labels or proof that a similar target is vulnerable. Store citations, publication/version dates, affected products and preconditions, license/provenance, proof mechanism, and uncertainty. Convert a lead into a candidate check only after human review and vulnerable plus lookalike-negative fixture tests. Keep stale or unverified research out of the runnable set.

**Output:** A cited, reviewable research-to-check pipeline that can be updated over time.

## Recommended Implementation Sequence

### Phase 0 — Reconcile Current State

Inspect the current branch, handoffs, call sites, UI controls, API, persistence, and current learning metrics. Existing handoff notes differ in whether learning/ranking is merely wired or still awaiting data; verify reality rather than re-implementing it. Record shipped, partial, missing, and blocked items. Confirm whether any real reviewed labels are available and their diversity.

**Exit gate:** One verified implementation map and baseline metrics, with no feature work duplicated.

### Phase 1 — Evidence Contract Audit

Trace every producer—family probes, Script Library, CVE sweep, nuclei, and other sources—from request through controls, triage, storage, API, UI, and export. Standardize states, evidence references, identity/context, detector version, and request accounting. Identify where a zero-request result could be mislabeled clean and where findings lack an independent control.

**Exit gate:** Every producer conforms to the common attempt/evidence contract; regression fixtures cover genuine positives and lookalikes.

### Phase 2 — Evidence Funnel and Coverage Ledger

Expose discovered → normalized → eligible → attempted → candidate → verified → reviewed/reportable counts. Show blocked, throttled, untested, not-applicable, and inconclusive separately, with reasons. Include detector-level evidence yield, duplicates, and review state.

**Exit gate:** A reviewer can determine what actually ran and why every applicable check was omitted or concluded.

### Phase 3 — Verification Quality

Prioritize detectors with weak proof or known lookalikes. Add or improve independent verifiers and paired local fixtures. Assess evidence mechanisms (read-back, identity differential, browser execution, response differential, timing, callback) by reproduction and review yield.

**Exit gate:** Changed detectors pass positive, secure-lookalike, blocked/throttled, and integration-path tests. No confidence increase without stronger evidence.

### Phase 4 — Recommendation-Only Planner

Create an explainable deterministic planner from surface, preconditions, coverage, budget, and reviewed history. Record what it would recommend while the existing authored plan still executes. Reserve budget for breadth and periodic reassessment.

**Exit gate:** On held-out local fixtures and representative historical runs, recommendations improve confirmed evidence per request or analyst minute without reducing coverage or increasing false positives.

### Phase 5 — Bounded Adaptive Ranking

Only after adequate, diverse, independent labels exist, compare a simple inspectable scorer with deterministic baselines in shadow mode. Evaluate by host/time holdout; track calibration, missed known vulnerabilities, precision, coverage, and rollback identity. Enable bounded reordering only after explicit release criteria pass.

**Exit gate:** Reproducible evaluation demonstrates benefit; all checks remain recoverable, overrideable, and periodically reassessed.

### Ongoing — Research and Surface Expansion

Add new classes or framework-specific checks when evidence shows a meaningful gap and the necessary protocol, identity, browser, DNS, or state primitives exist. Do not add a template merely because a writeup exists. Keep research sources versioned and verify fixtures against both vulnerable and secure implementations.

## Measurement Plan

Do not claim a universal probability that a target will yield a vulnerability without representative data and a defined denominator. Report metrics with sample sizes, context, and uncertainty:

- **Reviewed precision:** technically confirmed / (confirmed + refuted); keep inconclusive separate.
- **Reportability rate:** reportable / technically confirmed, segmented by program and policy context.
- **Target yield:** targets with at least one confirmed issue / completed targets, segmented by surface, auth context, and effort.
- **Coverage:** applicable checks meaningfully attempted with required controls / all checks judged applicable.
- **Missed-known rate:** planted/known vulnerable fixtures not detected or not verified.
- **Efficiency:** requests and analyst minutes per confirmed result.
- **Reproducibility:** candidates independently reproduced from stored evidence.
- **Evidence yield:** confirmation/review rate by proof mechanism and detector version.
- **Noise and review burden:** duplicates, refuted, inconclusive, and suppressed-candidate rates, plus review time.

Use Wilson intervals or another documented uncertainty method for small samples. Segment by host/time and test context. A few lab fixtures are useful for regression prevention but do not estimate real-world bounty yield.

## Known Constraints and Niche Risks

- **False positives cannot be assumed to reach zero.** Dynamic behavior, context changes, edge interference, timing variance, incomplete state, and uncertain impact remain. The goal is fewer unsupported claims, transparent uncertainty, and reproducibility.
- **False negatives remain possible.** The initial detector and discovery surfaces bound recall; a verifier cannot confirm a class never considered or an endpoint never reached. Track missed-known fixtures and coverage.
- **Crawl volume is not meaningful coverage.** Millions of URL variants may collapse to few distinct routes or injectable parameters. Preserve the funnel and rank useful endpoints rather than celebrating raw counts.
- **Authentication is multidimensional.** One session cannot prove cross-account access control. Track role labels, tenant, session freshness, and setup outcome without persisting credentials.
- **Applications are stateful.** One-time tokens, workflows, approvals, and anti-CSRF state can make replay invalid. Distinguish failed setup from a clean test and record state transitions safely.
- **Edge and origin differ.** A CDN/WAF/cache response is not necessarily application behavior. Vendor identification is a hypothesis; response fingerprints and provenance matter more than headers alone.
- **Timing is noisy.** Load, network variance, retries, throttling, and cache effects can imitate vulnerabilities. Repeat controls and keep weak signals inconclusive.
- **Negative results expire.** Tie them to host, path, identity/context, app fingerprint, detector version, and time. Reassess after material changes or expiry.
- **Findings can duplicate or chain.** Represent common root cause and chain hypotheses separately. Do not inflate severity until the entire impact path is evidenced.
- **Labels can be biased.** Reviewing only exciting alerts distorts learning. Include suppressed candidates and a sample of negative/inconclusive attempts; keep unknown distinct.
- **Policy changes matter.** Store the policy source/version used for the run. Do not evaluate historical activity against today’s rules without noting the change.
- **Research can be stale, noisy, or license-restricted.** Preserve provenance and license, validate affected versions and assumptions, and keep unverified material non-runnable.
- **Budgets distort outcomes.** Report planned versus actual requests/time by stage, incomplete stages, and any cut-off. Pipeline success is not proof that all intended checks ran.
- **Reportability is not technical truth.** Keep scope, severity/impact, duplication, and program disposition separate from technical assessment.

## Design Rules

1. Detection output is a hypothesis until its class-specific proof contract is met.
2. No request sent means untested, never clean.
3. A challenge, filter, throttle, auth failure, or transport failure is not a negative vulnerability label.
4. No learned ranking may suppress a finding or permanently remove a class from coverage.
5. Learning and heuristics may recommend; deterministic verification and human review establish the recorded conclusion.
6. Persist enough redacted evidence to reproduce the decision, but do not persist secrets or unnecessary sensitive data.
7. Test the real integration path, not only an isolated module or a claimed plan endpoint.
8. Do not treat a lab result, research claim, or model confidence as a real-target success rate.
9. Every stage has a measurable output, a failure/skip state, and an acceptance gate.
10. Keep the current scope, budget, rate, identity, egress, and stop controls intact as new capabilities are added.

## Research References

These are design references, not performance guarantees for NexusBountyAgent:

- OWASP Web Security Testing Guide, stable v4.2: https://owasp.org/www-project-web-security-testing-guide/
- OWASP Application Security Verification Standard (ASVS), stable v5.0.0: https://owasp.org/www-project-application-security-verification-standard/
- HackerOne Quality Reports guidance: https://docs.hackerone.com/en/articles/8475116-quality-reports
- PortSwigger, “Can AI do novel security research? Meet the HTTP Terminator”: https://portswigger.net/research/can-ai-do-novel-security-research
- NIST AI Risk Management Framework: https://www.nist.gov/itl/ai-risk-management-framework
- CISA Vulnerability Disclosure Policy Template, for policy/scope concepts: https://www.cisa.gov/vulnerability-disclosure-policy-template-0

Research-derived checks must follow the program’s own current policy and the project’s scope controls; these references do not replace either.

## Decisions for the Next Planning Session

1. Confirm whether the first milestone should be evidence-contract reconciliation plus coverage/funnel visibility (recommended) before expanding surface or templates.
2. Agree on the shared attempt/outcome vocabulary and what constitutes a “proven” result for each detector class.
3. Decide which metrics should be release gates and define the local/held-out fixture sets.
4. Confirm what reviewed historical data is available and whether it is sufficiently diverse by host, class, context, detector, and time.
5. Decide which state-changing checks remain manual-only and which have safe, reversible fixture-backed automation.
6. Set a research-ingestion policy: supported sources, licensing/provenance requirements, review owner, and update cadence.

## Current Status

This document records the discussion and proposed roadmap only. No implementation changes, migrations, scans, or ranking changes are implied. Before work begins, reconcile this plan with the latest repository state and handoffs, then select one phase and its acceptance gate.