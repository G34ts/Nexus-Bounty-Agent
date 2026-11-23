# Prompt for external review — Nexus-Bounty-Agent diagnose (v1, superseded)

> **Superseded by `PROMPT-2026-11-23-external-diagnose-v2.md`.** v1 uses security vocabulary
> that a hosted model's content filter rejects. Kept because the data tables are identical
> to v2 and this file records what changed.

Copy everything below the line into the reviewer. It is self-contained: the reviewer will
not have repo access unless you give it, so the state is stated with the exact numbers
measured on this checkout.

---

You are reviewing a security-scanner project and asked to produce a diagnosis, not a rewrite.

## The project

**Nexus-Bounty-Agent** — an authorized-use bug-bounty scanner (operator-owned, scope-gated).
Node.js backend + SQLite, single-page console. Pipeline: `subfinder → dnsx → httpx → katana
(+ js-mine, param-mine, net-harvest) → script stage (19 active-probe families) → library stage
(~100 templates) → nuclei`, with a review layer on top (`findings`, `finding_reviews`,
`experiments`) and a reportability gate.

Its design position is **proof-first**: a finding is only reportable when
`technical_assessment = confirmed AND reporting_disposition = eligible` and triage has not
closed it as hardening-only. `proofGate.isReportable()` is the single predicate; coverage,
chips, PDF and writeup all call it.

## Where the state is now

**Code:** `main` at `fd4c696` (2026-11-23, local time UTC+07:00). Working tree clean, remote
matches local. Updated today by a second machine: 11 commits, `f774a93 → fd4c696`.

**Test suite:** `npm test` = 125 chained test commands. Latest run: **2,564 PASS assertions,
0 FAIL**, exit 0, verified after the pull. `node --check` was run on the 315 tracked JS files
at the other endpoint, not re-run here.

**Local data store** (this machine's `database/nexus.db`, gitignored — data does not travel
through git):

| Fact | Value |
|---|---|
| Scans | 46 (27 completed, 10 failed, 9 killed) |
| Targets | 24 |
| Findings | 79 (0 verified-by-scanner, all scanner-produced) |
| Experiments (attempt records) | 1,660 |
| Review rows | 27, covering 21 distinct findings |
| **Reportable findings** | **0** |
| Unreviewed findings | 58 |
| Auto-closed by triage | 33 |

Review outcomes: 9 `refuted/excluded`, 8 `confirmed/informational`, 3 `refuted/informational`,
1 `inconclusive/eligible`. Automated triage classes: 33 auto-closed, 14 `unproven`,
9 `needs-control`, 23 untagged.

**Learning loop:** closed. `npm run labels:provenance` reports **19 eligible labels, 12 classes,
1 context, 9 hosts**; the gate needs 40 labels / 2 classes / 2 contexts / 2 hosts. Six of the
19 labels came from the newest six scans. `npm run reviews:eval` reports: agreement
(confirmed ÷ judged) **0.421**; **eligible ÷ judged = 0** (vulnerability precision); verdict→
attempt linkage 19/20 (95%), 1 orphan, 1 recoverable; **6 of 27 review rows name local
evidence (22.2%)**; review conflicts 0.

**The two most recent rounds, and why they matter more than the counts:**

- Round 1 (soft-200 denial): a CDN answered HTTP 200 with a 4,800-byte error page. Two
  classifiers missed it, so an auth check compared two denial pages and a coupon test read a
  denial as acceptance. Fixed: structural denial signature, `blocked` checked on both sides,
  open-redirect requires the destination to be the payload's host.
- Round 2 (JSON denial): an edge returned 403 with
  `{"location":"AKAMAI","errorMessage":"0.<hex>.<epoch>.<hex>"}`, no `Server` header, no
  challenge title. The pipeline treated the host as scannable; **2,702 nuclei requests
  returned 403s**. Fixed: `lib/challenge-detect.js` reads a body vendor only on a denied
  status; smuggling timeout now scales from the measured baseline and resends a stalled probe;
  CSP audit refuses a blocked response; js-mine no longer calls `fetch(undefined)`.

## Reliability rating, by subsystem

Grades are about *evidence produced*, not lines of code. "Unproven" means no live run has
demonstrated it since it changed.

| Subsystem | Rating | Basis |
|---|---|---|
| Reportability gate / exports | **Good** | One predicate, pinned by `tests/reportability-consistency-test.js`; refuted+eligible reproducer and closed+eligible case both refuse. 0 of 79 findings leaked into a report. |
| Edge / WAF classification | **Adequate** | Two real misses found and fixed with offline fixtures covering both directions (denial caught; same-size app page, captcha-mentioning docs page, JSON 403 stay clean). Signature-driven, so a new vendor template needs its own entry. |
| Triage / false-positive suppression | **Adequate** | 33 of 79 auto-closed with a named class. 14 more sit at `unproven` with no control. Suppression is the strongest part of the product; it is also what keeps findings at 0. |
| Active probe families (19) | **Unproven** | On the newest six scans: 16/19 and 17/19 were *not-applicable*, because the crawl produced 1 root URL and 0 parameters. The families did not fail; they never had input. |
| Crawl / discovery surface | **Weak** | The hard ceiling. Runs landed at 1–26 selected URLs, 0–4 with a query string. S1–S5 (budget, scope-gated redirects, discovery telemetry, JS cache, host pacer) landed today and have **no live verification**. |
| Library stage (~100 templates) | **Mixed** | Produces the most findings (13 in one run) and the most refutations. Several templates exceed their 60 s run timeout on high-latency targets and are counted as `error`, not `no-signal`. |
| nuclei integration | **Weak, unmeasured** | Across reviewed runs: 0 matches with error rates of 98%, 99%, 84%, 10%. Telemetry is now persisted (`scans.nuclei_json`) for new runs only; older runs read from a log line. A zero-match summary without the error count reads as "clean target". |
| Review corpus / learning | **Not active** | 19 labels, 1 context. Automation cannot close this legitimately. One structural cause: a template that yields several findings links only the first to its experiment, manufacturing orphans. |
| ARTEX bridge | **Not implemented** | Plan only (`docs/PLAN-2026-11-23-artex-bridge.md`). No client, no MCP server, no route. |

**One-line summary:** the tool is now good at *not lying* and unproven at *finding*. Every
number that went down this week went down because a false claim was withdrawn, not because a
real one was discovered.

## The ARTEX integration (what is being diagnosed)

Planned, unimplemented. Two asymmetric directions:

```
ARTEX worker ── MCP tool call ──► Nexus   (primary: deterministic scan + evidence)
ARTEX REST API ◄── read/status ── Nexus   (secondary: sidebar task/finding visibility)
```

- Sidebar page after **Agent**, before **Burp**; status card, connection test, send-scan /
  read-back, MCP tool list, recent sync.
- `POST /mcp` JSON-RPC 2.0 (Streamable HTTP), Bearer-gated, tools: `nexus_start_scan`,
  `nexus_scan_status`, `nexus_scan_coverage`, `nexus_scan_candidates`, `nexus_reconstruct`,
  `nexus_export`.
- Auth limitation: ARTEX exposes JWT login, not a long-lived service token. v1 holds an
  operator-supplied JWT in memory, shows configured/expired, never the value.
- Contract rules already agreed: pin the ARTEX version; every route is unstable, a missing
  route disables one card and not the page; no undocumented route becomes a dependency
  without a fixture.

## What I want from you

1. **Diagnose, rank, and justify.** Order the problems by how much they cost real operator
   time, and say what evidence in the numbers above supports each ranking. If two problems
   share one root cause, say so and name the root.
2. **Attack the ceiling.** The crawl/discovery numbers (1–26 URLs, 0–4 with parameters) make
   every downstream detector irrelevant. Given a target that is a single-page app behind a
   CDN with no session, what is the shortest sequence of concrete changes that turns that into
   testable surface? Name the specific mechanism, not the category.
3. **Judge the ARTEX plan critically.** Is MCP-as-primary the right split, or does the
   asymmetry (write findings only in ARTEX, reportability only in Nexus) create a state
   machine with two sources of truth? Which of the six tools is actually needed first, and
   which is speculative? What breaks when a scan is handed off and ARTEX's agent contradicts a
   verdict Nexus already made?
4. **Decide the open question.** A template that produces several findings links only the
   first to its experiment, so multi-hit templates keep manufacturing orphans. Choose:
   junction table (`experiment_findings`) or per-finding rows with an attempt counter. State
   the migration cost and what breaks in `ranking.labels()` for existing rows.
5. **Rate honestly.** Where do you disagree with the reliability table above? Give your own
   grades and the fact that would change each one.

## Constraints

- Do not propose new dependencies, frameworks, or a rewrite. This is a single-operator tool.
- Learning-gate thresholds (40 labels / 2 classes / 2 contexts / 2 hosts) stay. Do not suggest
  lowering them, and do not suggest backfilling labels from automated closures.
- No live scanning, no traffic to any target, in any step you propose.
- Every proposed item ships with one offline acceptance test that fails before the change and
  passes after, plus the regression suites that could break.
- Where you are inferring rather than reading, label it. A confident wrong diagnosis costs
  more here than an admitted gap — that is exactly the failure the project spent two days
  fixing.
- Answer in English. Be concrete: file names, function names, the specific assertion.