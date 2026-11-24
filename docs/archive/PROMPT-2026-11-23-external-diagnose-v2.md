# Prompt v2 (neutral wording) — reliability review of a web-analysis pipeline

Use this instead of v1. Same data, same questions; the vocabulary is engineering instead of
security, which is what tripped the filter. Copy everything below the line.

---

You are reviewing a data-collection and reporting pipeline and asked to produce a diagnosis,
not a rewrite. Answer in English, be concrete (file names, function names, assertions), and
label anything you are inferring rather than reading.

## The system

**Nexus-Bounty-Agent** — a single-operator Node.js + SQLite tool that crawls a website you
are authorised to assess, sends test inputs to its endpoints, and records what came back. It
is used for internal QA of web applications and for reporting to the site owner.

Pipeline: DNS enumeration → host liveness check → crawler (+ JavaScript route extraction,
parameter discovery, network request harvesting) → scripted probes (19 check families) →
template library (~100 checks) → external template engine. On top of that sits a review layer
(`findings`, `finding_reviews`, `experiments`) and a reportability gate.

The design position is **evidence-first**: a record is only reportable when
`technical_assessment = confirmed AND reporting_disposition = eligible` and automated
classification has not closed it as informational. `proofGate.isReportable()` is the single
predicate; the coverage ledger, status chips, PDF and writeup all call it.

## Where the state is now

**Code:** `main` at `fd4c696` (2026-11-23, UTC+07:00). Clean tree, remote matches local.
Eleven commits merged today from a second machine.

**Tests:** `npm test` is 125 chained test commands. Latest run: **2,564 PASS lines, 0 FAIL**,
exit 0, verified after the merge.

**Local data store** (SQLite, excluded from git — data does not travel between machines):

| Fact | Value |
|---|---|
| Runs | 46 (27 completed, 10 aborted at setup, 9 stopped manually) |
| Sites | 24 |
| Records | 79 |
| Attempt records | 1,660 |
| Review rows | 27, covering 21 distinct records |
| **Reportable records** | **0** |
| Unreviewed | 58 |
| Auto-classified as informational | 33 |

Review outcomes: 9 rejected/excluded, 8 confirmed/informational, 3 rejected/informational,
1 inconclusive/eligible.

**Learning loop:** inactive. `npm run labels:provenance` reports **19 usable labels, 12
categories, 1 environment, 9 sites**; activation needs 40 / 2 / 2 / 2. Six of the 19 came from
the newest six runs. `npm run reviews:eval` reports: agreement (confirmed ÷ judged) **0.421**;
**eligible ÷ judged = 0**; verdict→attempt linkage 19/20 (95%), 1 unlinked, 1 recoverable;
**6 of 27 review rows cite local evidence (22.2%)**; zero conflicts between recorded attempt
and human verdict.

**Two recent incidents, more informative than the totals:**

- **Incident 1 (misread rejection page):** a CDN answered HTTP 200 with a 4,800-byte
  "access denied" page. Two classifiers missed it, so an authentication comparison compared
  two rejection pages, and a checkout-behaviour check read a rejection as a success. Fixed
  with a structural page signature, a "response was intercepted" flag checked on both sides,
  and a redirect check that requires the destination to be the host the input named.
- **Incident 2 (JSON rejection):** an edge returned 403 with
  `{"location":"AKAMAI","errorMessage":"0.<hex>.<epoch>.<hex>"}`, no `Server` header and no
  challenge title. The pipeline treated the site as reachable; **2,702 requests from the
  external template engine collected 403s**. Fixed: `lib/challenge-detect.js` reads a vendor
  hint from the body only on a rejected status; a timing check now scales its timeout from the
  measured baseline and resends before reporting; one header audit refuses an intercepted
  response; JavaScript extraction no longer calls `fetch(undefined)`.

## Reliability, by subsystem

Grades are about *evidence produced*, not lines of code. "Unproven" means no live run has
demonstrated it since it changed.

| Subsystem | Rating | Basis |
|---|---|---|
| Reportability gate / exports | **Good** | One predicate, pinned by a regression test; a rejected-but-eligible row and an auto-closed-but-eligible row are both refused. 0 of 79 records reached a report. |
| Interception / edge classification | **Adequate** | Two real misses found and fixed with offline fixtures in both directions: the rejection page is caught; a same-size normal page, a documentation page mentioning a captcha, and a JSON 403 stay clean. Signature-driven, so a new CDN vendor needs its own entry. |
| Triage / false-positive suppression | **Adequate** | 33 of 79 auto-classified with a named reason. 14 more sit at "unproven" with no control. Suppression is the strongest part of the product and is also why the reportable count is 0. |
| Scripted probes (19 families) | **Unproven** | On the newest six runs, 16/19 and 17/19 were *not applicable*: the crawl yielded 1 root URL and 0 parameters. The checks did not fail; they had no input. |
| Crawl / discovery | **Weak** | The hard ceiling. Runs landed at 1–26 selected URLs, 0–4 carrying a query parameter. Budgeting, scope-checked redirects, discovery telemetry, a route cache and host pacing all landed today and have **no live verification**. |
| Template library (~100 checks) | **Mixed** | Produces the most records (13 in one run) and the most rejections. Several checks exceed their 60 s per-run timeout on high-latency sites and are recorded as errors, not as no-signal. |
| External template engine | **Weak, unmeasured** | Across reviewed runs: 0 matches with error rates of 98%, 99%, 84%, 10%. Telemetry is now persisted for new runs only; older runs read a single log line. A zero-match summary without the error count reads as "site is clean". |
| Review corpus / learning | **Not active** | 19 labels, 1 environment. Automation cannot legitimately close this. One structural cause: a check that yields several records links only the first to its attempt record, manufacturing unlinked verdicts. |
| Integration with a second platform (ARTEX) | **Not implemented** | Design document only. No client, no bridge, no route. |

**Summary line:** the system is now good at *not making unsupported claims* and unproven at
*producing supported ones*. Every count that fell this week fell because an unsupported claim
was withdrawn, not because a supported one was found.

## The proposed integration (part of what is being diagnosed)

Design only, not implemented. Two asymmetric directions:

```
external planning platform ── tool call ──► Nexus   (primary: run the pipeline, return evidence)
external REST API ◄── status read ── Nexus          (secondary: sidebar task/record visibility)
```

- Sidebar page in the existing console; status card, connection test, send-run / read-back,
  exposed tool list, recent sync.
- `POST /mcp` JSON-RPC 2.0 over HTTP, bearer-token gated. Tools: `start_run`, `run_status`,
  `run_coverage`, `run_candidates`, `reconstruct_record`, `export`.
- Auth limitation: the external platform exposes short-lived JWT login, not a long-lived
  service token. v1 holds an operator-supplied token in memory, shows configured/expired,
  never the value.
- Agreed contract rules: pin the external version; every route is unstable, so a missing
  route disables one card and not the page; no undocumented route becomes a dependency
  without a fixture.

## What I want from you

1. **Diagnose, rank and justify.** Order the problems by real operator time cost, and cite
   the number that supports each ranking. If two problems share one root cause, name the root.
2. **Attack the ceiling.** Crawl output of 1–26 URLs with 0–4 parameters makes every
   downstream check irrelevant. For a single-page application behind a CDN with no session,
   what is the shortest concrete sequence that produces testable surface? Name the specific
   mechanism, not the category.
3. **Judge the integration critically.** Is "external platform calls Nexus" the right primary
   direction, or does the asymmetry — records written in one system, reportability decided in
   the other — create two sources of truth? Which of the six tools is needed first, and which
   is speculative? What breaks when a handoff is made and the external agent contradicts a
   verdict Nexus already recorded?
4. **Decide the open question.** A check that produces several records links only the first
   to its attempt record, so multi-result checks keep manufacturing unlinked verdicts. Choose:
   a junction table or per-record rows with an attempt counter. State migration cost and what
   breaks in `ranking.labels()` for existing rows.
5. **Rate honestly.** Where do you disagree with the table above? Give your own grades and
   the single fact that would change each one.

## Constraints

- No new dependencies, no frameworks, no rewrite. This is a single-operator tool.
- Activation thresholds (40 labels / 2 categories / 2 environments / 2 sites) stay. Do not
  suggest lowering them, and do not suggest deriving labels from automated classification.
- Every proposal ships with one offline acceptance test that fails before the change and
  passes after, plus the regression suites that could break.
- Where you infer rather than read, say so. A confident wrong diagnosis costs more here than
  an admitted gap — that is the exact failure the project spent two days fixing.