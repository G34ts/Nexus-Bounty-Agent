# NexusBountyAgent — Evaluation Report

**Version:** 0.7.3 · **Commit:** `a7a6456` · **Date:** 2026-11-18
**Environment:** Windows 11, Node v24.22.1, better-sqlite3, local lab fixtures
**Method:** live repo + database inspection, test gate, code-path review. No public targets were contacted for this evaluation.

---

## 1. Verdict

NexusBountyAgent is no longer “a scanner with a findings list.” It is an
**evidence-led scanning platform** with a real proof gate, scope enforcement,
coverage accounting, batch triage, and a technique runner. That is a meaningful
step above most custom recon wrappers.

It is **not yet an autonomous bug-bounty agent**. The bottleneck is no longer
detection breadth; it is **coverage, verification depth, and label quality**.
The tool can say what it found, what it did not test, and what is not reportable.
It cannot yet reliably turn a modern SPA/API target into a small set of proven,
reportable findings without operator-driven verification.

**Overall: 7.1 / 10** — strong foundation, early hypothesis-driven loop.

| Area | Score | Why |
|---|---:|---|
| Evidence / proof model | 8.5 | experiments, controls, derived proof state, report gate, precision |
| Scope / safety | 8.5 | seed guard, host guard, redaction, private allowlist, proxy egress, audit |
| Detection breadth | 8.0 | 100 templates, 19 families, 408k CVE catalog |
| Verification depth | 6.5 | only 6 templates explicitly record a control ref; many claims remain untestable |
| Discovery / coverage | 5.0 | 667 endpoint artifacts vs 22 crawled URLs; 38.7% of scans failed/killed |
| Learning / ranking | 4.5 | honest gate, but only 10 experiment-backed labels; 1 context |
| UI / workflow | 7.0 | rich console, Proof queue, batch triage, Proof Lab; no precision dashboard/undo |
| Reporting | 7.5 | program-aware writeups, coverage ledger, withheld counts; reports empty until triage |
| Reliability / testing | 8.0 | 89 suites / 1,616 assertions; no CI; Windows/cache quirks |
| Extensibility | 7.5 | registry + lab fixtures + docs; some coupling and category drift |

---

## 2. Measured state

### Code / capability inventory

| Metric | Value |
|---|---:|
| npm scripts | 66 |
| test suites | 89 |
| assertions (last gate) | 1,616 |
| test files | 90 |
| lib modules | 57 |
| HTTP routes | 123 |
| console views | 13 |
| script templates | 100 |
| family probes | 19 |
| intrusive templates | 26 |
| CVE catalog | 408,390 (2002–2026) |
| KEV entries | 1,782 |

### Database (operator DB, after triage)

| Metric | Value |
|---|---:|
| findings | 175 |
| candidates | 0 |
| verified + informational | 16 |
| verified + eligible (reportable) | **0** |
| refuted | 16 |
| untestable | 143 |
| reviews | 175 |
| triage labels (confirmed/refuted) | 32 |
| **experiment-backed training labels** | **10** |
| experiments | 1,867 |
| proven experiments | 49 (2.6%) |
| scans | 155 (95 completed, 32 failed, 28 killed) |
| targets | 26 |
| assets | 715 (667 endpoint, 22 URL, 13 host, 13 subdomain) |
| script runs | 4 |

### Learning gate

```
labels: 10 / 40
classes: 6 / 2
hosts: 4 / 2
contexts: 1 / 2
missing: 30 more labels, 1 more context
```

The gate is correctly closed. **Bulk triage created 32 review labels, but only
10 become training labels** because `ranking.labels()` requires a linked
experiment. This is the single most important learning gap.

---

## 3. Top-to-bottom review

### 3.1 Intake / scope

**Good.**
- Imported program scope is enforced at seed submission and again on discovered
  hosts before `dnsx`/`httpx`.
- Private addresses require an explicit allowlist; SSRF guards block internal
  ranges; redaction scrubs string values, not just JSON keys.
- Proxy egress and identity/roles are explicit inputs, not hidden defaults.

**Weak.**
- Scope health is not surfaced as a first-class dashboard (imported scope vs
  discovered hosts vs blocked hosts).
- Lab/private artifacts still entered the findings table historically; triage
  had to clean 53 of them after the fact.

### 3.2 Recon / discovery

**Good.**
- `subfinder → dnsx → httpx → katana` pipeline exists, with JS mining and bounded
  parameter discovery (`paramMineAuto` on by default).
- Endpoint ranking and coverage ledger expose the funnel instead of hiding it.

**Weak — this is the biggest technical gap.**
- 667 endpoint artifacts but only **22 crawled URLs** (3.1% of assets). Modern
  SPA/API surfaces are not being discovered.
- **38.7% of scans failed or were killed**; 26 stopped at `init`, 19 at `httpx`.
  The tool is spending budget on runs that never reach verification.
- No headless network harvesting. `lib/browser.js` exists for XSS proof, not for
  capturing XHR/fetch traffic.
- Default scans have `scriptStage=false` and `libraryStage=false`, so a plain
  scan is mostly Nuclei + recon unless the operator opts in. The 100-template
  library is capability that does not run by default.

### 3.3 Detection library

**Good.**
- 100 templates across injection, access control, API, browser, logic, recon,
  edge/WAF, CVE library, and 19 family probes.
- Recent technique work is real and tested: Unicode normalization, HPP parser
  differential, null-byte truncation, workflow step-skip, duplicate JSON key,
  BFLA method/version, HTTP/2 single-packet race.
- Lab fixtures include hardened siblings; templates must stay silent on them.

**Weak.**
- Category casing is inconsistent (`Access control` vs `Access Control`), which
  splits the category filter and counts.
- Only **6 templates explicitly call `ctx.control()`**. Many verifiers have
  internal evidence, but the experiment row often lacks a `control_ref`, so the
  control contract forces `manual-confirmation` or `untestable`.
- CVE matches are leads, not proof; 5 remain untestable after triage.
- 26 intrusive templates are correctly gated, but there is no “safe subset”
  default that exercises the best non-intrusive verifiers.

### 3.4 Verification / proof

**Good — the strongest part of the tool.**
- Every attempt is an `experiments` row with outcome, refs, evidence, budget.
- `proof_state` is derived from review columns, so it cannot drift.
- Reports only admit `verified + eligible`; informational/duplicate/refuted are
  withheld and counted.
- Proof Lab attaches a technique run to a candidate with baseline/test/control.
- Control contract refuses `verified + eligible` without a control ref or
  `manual-confirmation`.

**Weak.**
- 143 rows are `untestable`; the queue is drained but the real work is not done.
- Only 49 of 1,867 experiments are `proven` (2.6%). Most attempts are no-signal
  or inconclusive, which is honest but shows low verification yield.
- Proof Lab runs do not create `script_runs` history rows (only experiments),
  so run history is split across two stores.

### 3.5 Triage / learning

**Good.**
- Batch triage with reason chips and dispositions; 174 candidates processed with
  an audit row each.
- Precision module gates demotion at ≥10 labels and <50% precision; no detector
  is demoted on a small sample.
- Ranking gate refuses to train on one class/context/host.

**Weak.**
- **Two label systems disagree:** precision counts review labels (32), ranking
  counts experiment-backed labels (10). A reviewer can “label” a finding and
  still not move the learning gate.
- Context diversity is 1 (direct). No proxy/identity context labels yet.
- No precision dashboard, no batch undo, no keyboard triage.
- Triage script is one-off and rule-based; useful, but not yet a product feature.

### 3.6 Reporting

**Good.**
- Program-aware Markdown/HTML/PDF, coverage ledger, withheld-candidate counts,
  “not triaged” vs “confirmed” status, TODOs instead of invented impact.
- Report gate prevents scanner guesses from becoming deliverables.

**Weak.**
- With 0 eligible findings, every export is currently empty. That is correct but
  operationally awkward: the workflow needs a triage-first path and a candidate
  appendix, not just a blank report.
- No “export candidates for review” mode distinct from “export reportable”.

### 3.7 Reliability / engineering

**Good.**
- 89 suites / 1,616 assertions, lab + hardened controls, browser UI regression,
  scope/redaction/lifecycle/proof/precision tests.
- Dependency mismatch found and fixed during diagnosis; KB cache rebuild
  documented.

**Weak.**
- **No CI.** A fresh clone can fail `kb-test` because the derived index is
  gitignored; the fix is documented but not automated.
- Windows CRLF/patch indentation quirks; `node -e` stdin issues in this shell.
- 38.7% scan failure/kill rate is a reliability problem, not just a coverage one.
- Category casing drift shows registry metadata is not normalized.

---

## 4. Root causes of false positives (and what already fixes them)

| FP source | Status |
|---|---|
| Scanner output promoted to finding | **Fixed** — proof gate + candidate/verified split |
| Block page read as application answer | **Fixed** — WAF classifier + suppression |
| Reflection mistaken for execution | **Partly fixed** — inertContext/controls in some templates; needs wider `ctx.control` |
| Status-only differential | **Partly fixed** — triage refuted 16; detectors still need controls |
| Duplicate scans | **Fixed operationally** — 73 duplicates closed; lifecycle should prevent re-entry |
| Lab artifacts in client queue | **Fixed operationally** — 53 closed; intake should tag lab hosts earlier |
| CVE/version match as proof | **Open** — 5 untestable CVE leads |
| Small-sample “learning” | **Guarded** — 10-label demotion gate, 40-label ranking gate |

The remaining FP risk is not “the scanner is noisy.” It is **unverified claims
and thin coverage**. More scanning without verification would make it worse.

---

## 5. Suggestions (prioritized)

### P0 — do next

1. **Verify the real leads, not more scanning.**
   Run Proof Lab on the five missing-control claims (host-header #87/#89,
   request-smuggling #146/#149, Bumble cmd-injection #173), the five CVE leads,
   and SSTI #174. Attach experiments with controls.
   *Acceptance:* each has an experiment with `control_ref` or an explicit
   `manual-confirmation`; none is silently promoted.

2. **Unify the label pipeline.**
   Either (a) attach a triage experiment when a reviewer uses
   `manual-confirmation`, or (b) make the UI say “this review is not a training
   label until a Proof Lab run exists.” Do not let precision and ranking disagree.
   *Acceptance:* one label count is shown everywhere; gate math is reproducible.

3. **Fix category casing and normalize registry metadata.**
   `Access Control` → `Access control`; add a registry test that categories are
   unique case-insensitively.
   *Acceptance:* category filter has one Access control bucket.

4. **Add CI.**
   GitHub Actions on Windows + Linux: `npm ci`, rebuild KB cache if missing,
   `npm test`. Fail on red gate.
   *Acceptance:* a fresh clone passes without manual cache surgery.

5. **Make the safe verifier subset run by default.**
   Either default `libraryStage` to a curated non-intrusive subset, or make the
   agent’s first real pass use it. A scan that never runs a verifier is not
   testing the library you built.
   *Acceptance:* default scan produces experiment rows, not just Nuclei matches.

### P1 — coverage and workflow

6. **Headless network harvesting.** Capture XHR/fetch from a real browser
   session and feed parameterized endpoints into ranking. This is the fix for
   the 22-URL collapse.
7. **Scan failure diagnosis.** 32 failed + 28 killed scans need a reason table
   (timeout, tool missing, scope, WAF, restart) and a retry path.
8. **Precision dashboard + demotion review.** Show labels, precision, status per
   detector; require an explicit override before a demotion changes a scan.
9. **Batch undo + keyboard triage.** The 174-row batch worked, but fat-finger
   recovery and speed matter at scale.
10. **Candidate appendix in reports.** Export “withheld candidates” separately
    from reportable findings so an empty report is not the only output.
11. **Control coverage.** Add `ctx.control()` to the top 20 verifiers that lack
    it; make “no control” a visible template metadata field.

### P2 — technique expansion

12. OAuth/OIDC flow abuse (state/redirect_uri/code replay) as explicit verifiers.
13. GraphQL deep exploitation (suggestions, alias batching, hidden mutations).
14. Advanced cache poisoning/deception with unkeyed-input mapping.
15. Multi-pass parser/decoder differentials beyond NFKC/HPP/null-byte.
16. Roles/BOLA matrix UI (two identities, method/version grid).
17. WAF encoding ladder as a bounded, opt-in rung set.
18. Candidate aging/auto-resolve with history retained.
19. Separate mobile/cloud/CI/CD modules — do not bolt them onto the web pipeline.

### Do not do

- Do not add more scanners without a proof path.
- Do not train on lab artifacts, duplicates, or unreviewed candidates.
- Do not lower the 40-label / 2-context gate to make the model “work.”
- Do not mark `verified + eligible` without a control or explicit manual override.
- Do not reintroduce OpenAPI ingestion (explicitly excluded by the operator).

---

## 6. Bottom line

The tool has crossed the important threshold: **it can refuse to lie.** It
withholds unverified claims, counts what it did not test, and records why a
candidate was closed. That is the hard part most scanners never do.

The next threshold is **coverage and verification yield**: discover the real
API surface, run the right verifier against it, attach a control, and turn that
into a label. Until then, the honest output is “0 reportable, 143 untestable” —
and the right next action is Proof Lab, not another scan.