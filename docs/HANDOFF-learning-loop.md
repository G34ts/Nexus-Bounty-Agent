# Handoff — the learning loop (design under review; implementation not started)

**Written:** 2026-11-15. **Reviewed after deeper proof audit.**
**Repository at review:** `3a6cd18`, clean `main`; the learning-loop plan has not been implemented.

> **IMPORTANT: The original plan below is historical, not an implementation specification.**
> Do not start Phase 0/0.5/C/A/B as written. In particular, automatic suppressions
> are NOT negative labels, recurrence is NOT a positive label, disappearance is NOT
> remediation, and a callback alone does NOT establish the specific exploit primitive.
> Use the revised design and acceptance gates in the next section instead.
>
> **P0 status (2026-11-16): done.** The audit and detector corrections live in
> `docs/proof-contract.md`, with lookalike fixtures in
> `tests/proof-contract-test.js`. P1 (review queue and independent human
> assessments) is next; nothing below P0 has been started.

## Revised implementation recommendation (supersedes the phases below)

### P0 — Proof-contract audit and isolated fixtures

- Inventory every producer (family, Script Library, CVE sweep, nuclei) and trace
  request → response/control → triage → storage → API → UI. Define class-specific
  proof requirements; a status change, HTTP 200, echoed marker, or callback alone
  must not assert SQLi, race, command execution, or takeover.
- Correct the race contract: define the one-use invariant and compare sequential
  with concurrent attempts **and resulting committed state**. Method or a nonempty
  POST body is not proof.
- Correct boolean SQLi: require stable repeated baseline/true/false/control
  comparisons, with challenge/cache/validation changes excluded.
- Correct OOB attribution: token per individual attempt, timestamp/expiry and a
  control; distinguish DNS/HTTP observation from execution of a particular
  primitive. The HTTP listener does not receive DNS or LDAP events.
- Correct XSS review: only a payload-specific execution hook confirms. A dialog
  or title change alone is not sufficient. Failed reproduction is inconclusive,
  not automatically false positive.
- Run tests against isolated local services and temporary scope, never an
  imported live program host. Verify actual feature invocation, not merely that
  a module or plan endpoint exists. Audit redirect, proxy, identity and budget
  enforcement on every new request path.

**Gate:** both genuine and lookalike-FP fixtures pass for every changed detector;
no test sends requests to a live program host.

### P1 — Review queue and independent human assessments

- Expose triage-closed and catch-all-suppressed **candidates** for review without
  presenting them as reportable findings. Persist why each was suppressed and
  enough redacted evidence to replay the decision. An automated suppression is
  a hypothesis, NOT a negative training label.
- Separate `technical_assessment` (unreviewed/confirmed/refuted/inconclusive)
  from `reporting_disposition` (eligible/excluded/duplicate/informational/not
  assessed). Record reason, reviewer, evidence references, detector version,
  timestamp, and an append-only review history. Never collapse “real but
  excluded” into false positive, or “confirmed” into “payable.”
- Add review controls in the drawer and an API with explicit validation;
  retain the current `verified` field only for compatibility/migration.

**Gate:** a reviewer can mark a suppressed candidate wrongly suppressed,
can distinguish technically real/out-of-scope from refuted, and can read back
an immutable review history. No inference silently overwrites human review.

### P2 — Versioned experiment/evidence records

Persist per-attempt context (exact scoped URL/parameter/method/content type,
identity label, egress, detector/version, baseline/test/control references,
response classification, timing, budget/timeout, redacted evidence). Keep
credentials and raw sensitive bodies out of ordinary exports. Family counters
are summaries, not independent observations. Record `untested`, `filtered`,
`throttled`, `reached-app-no-signal`, `inconclusive`, and `proven` distinctly.

**Gate:** a finding can be reconstructed from its experiment and its control;
changing detector versions does not silently reinterpret old evidence.

### P3 — Contextual host behaviour and backoff

Store behaviour by host **and request context**, with scan/version and expiry.
Classify application response vs auth denial vs challenge vs rate limit vs
suspected security filtering vs transport failure vs unknown; retain supporting
observations and uncertainty. Vendor identification is a hypothesis, not an
assertion from a header. Honour bounded Retry-After/backoff and record throttling
separately. Invalidate or expire learned preferences when context changes.

**Gate:** a 429 is not learned as a SQLi/XSS signature block; a genuine
application 403 remains usable as a protected-path baseline.

### P4 — Shadow-mode strategy ranking, then bounded adaptation

First use behaviour only to **recommend** the next test, recording why; do not
silently suppress or mutate findings. Compare recommended vs existing strategy
on controlled fixtures with equivalent request budgets. Only allow
class/context-valid, semantics-preserving transformations. “Passed a WAF” is
not proof of parsing or vulnerability; require the normal class-specific
negative control. Reserve budget for untried classes and periodic reassessment
so a learned preference cannot become a permanent blind spot.

**Gate:** controlled fixtures show improved confirmed findings per request or
analyst minute without increased false-positive rate or reduced coverage.

### P5 — Learned ranking only after useful independent human labels

No universal “50 labels” threshold. Assess diversity by host, class, detector,
context and time; split evaluation by host/time to avoid leakage. Use a simple,
inspectable scorer as a **review priority**, not a vulnerability oracle. Compare
against deterministic baselines in shadow mode, monitor calibration and missed
known cases, and retain a manual override and rollback.

### Measurement and release rule

Track reviewed precision, missed known vulnerabilities, duplicates, inconclusive
rate, coverage, requests and analyst time per confirmed finding, and evidence
reproducibility. A green unit suite or more WAF-passing payloads is not a
success metric. Ship each phase only after positive and lookalike-negative
local fixtures, an end-to-end readback of the exact target, and a clean full
suite.

---

## Original discussion (historical; superseded where inconsistent above)

Read `docs/proof-mechanisms.md` first if you have not — it explains the evidence model this
plan builds on. This document assumes it.

---

## 1. Why this plan exists

The operator's read, which is correct: **232 static payloads sent verbatim lose to a modern
WAF by default.** `1 AND 1=1`, `{{7*7}}`, `<script>alert(1)</script>` are in every ruleset.
Without adaptation the tool is a vulnerability assessment scanner, not a bounty tool.

The operator asked for "machine learning that learns the sites and evolves". The answer given,
and agreed, was: **not ML in the detection path.** Reasons, in order:

1. **No labels exist.** `findings.verified` is set by nothing. Training on zero labels produces
   a model that reports confidence it has not earned.
2. **A learned model cannot prove anything.** The entire false-positive fight (baseline diff,
   negative control, OOB callback, `window.__nxFired`) is deterministic and replayable. A
   classifier makes the same finding flip verdicts between runs, and cannot be explained to a
   triager.
3. **It would learn the wrong thing** — which of *your* payloads got blocked on *your* past
   targets, not a capability.

What generalises is **what this specific host does with input**. That is learnable per-target,
deterministically, and it is what a human hunter does by hand.

---

## 2. Three things already in the code that change the plan

Found by auditing, not assumed. Each makes the work smaller than it first appears.

### 2.1 The per-family WAF behaviour is already computed and discarded

`lib/inject.js:1479-1528` tracks, per family, per target:

```
_attempted  _blocked  _passed  _encoded  _proven  _budgetHit
```

and derives a status: `proven` / `blocked` / `inconclusive` / `no-signal` / `not-applicable`.

`lib/probe-stage.js:352` iterates those rows **only to log them**:

```js
for (const row of result.scripts || []) {
  say(`script ${row.id} · ${row.status}${row.bypass ? ` · via ${row.bypass}` : ''}...`);
}
```

`store.audit('scan.active_probe', {...})` records aggregate counts only.

**This is the per-host WAF profile. It is being written to a log line and thrown away.**

### 2.2 An encoding ladder exists but walks one rung

`lib/scripts/family-scripts.js:304` defines **4** encodings:

```js
const ENCODINGS = [
  { id: 'plain',        wrap: (p) => p },
  { id: 'double-url',   wrap: (p) => encodeURIComponent(encodeURIComponent(p)) },
  { id: 'case-mix',     wrap: (p) => p.replace(/[a-z]/g, (c) => Math.random() < 0.5 ? c.toUpperCase() : c) },
  { id: 'comment-split',wrap: (p) => p.replace(/\s+/g, '/**/') },
];
```

`lib/inject.js:1453` uses **one** of them, once:

```js
for (const encoding of familyScripts.ENCODINGS.slice(1, 2)) {
```

`slice(1, 2)` is a single element. The comment above it says *"a block is not a negative: walk
one encoded rung before calling the family blocked"*. Somebody built the mechanism and left it
at a quarter power.

### 2.3 The feedback backend exists; the button does not

`server.js:5154` — `PATCH /api/findings/:id` already accepts `verified` and calls
`store.setVerified`. `database/db.js:483` has the prepared statement.

There is **no UI control** that calls it. `public/app.js:3831` renders
`['Status', finding.verified ? 'verified' : 'unverified (triage)']` as read-only text.

---

## 3. The gaps found before writing any code

These are the reason Phase 0 and 0.5 exist. Without them the later phases produce a dataset that
cannot be learned from.

### GAP 1 — The negatives are deleted (blocks Phase C)

Three mechanisms decide a finding is not worth reporting:

| mechanism | code | persisted? |
|---|---|---|
| catch-all suppression | `library-stage.js:692` → `suppressed.push(...)` | **NO** — local array, logged, discarded |
| triage close (`closed:signature-only`, `closed:missing-headers`) | `findings.triage` column | yes, but **hidden from every query** |
| `needs-control` cap to Med | `findings.triage` | yes, visible |

`database/db.js:464,477` filter `triage NOT LIKE 'closed:%'` in both list queries. The API has
`?closed=1` (`server.js`) and `closedCount()`, but **no UI toggle**.

**Consequence:** an operator can only label findings that survived triage — a biased sample. A
model trained on survivors learns "everything I see is real". The `closed:` rows are the negative
labels and they are sitting in the table, invisible.

### GAP 2 — WAF vendor is identified then thrown away (blocks Phase A)

`server.js:2435`:

```js
const CHALLENGE_VENDOR = /cloudflare|akamai|imperva|incapsula|sucuri|barracuda|aws ?waf|azure front door|fastly/i;
```

`detectChallenge()` uses it to decide `{blocked, kind}` and **discards the vendor name**. There is
no `waf_vendor` column on `targets` or anywhere else.

Without it:
- `host_behaviour` cannot distinguish "Cloudflare blocks xss here" from "Imperva does"
- the ladder cannot pick vendor-appropriate encodings (Cloudflare normalises differently to Imperva)
- a vendor change between scans is invisible → stale learning

### GAP 3 — No adaptive backoff (poisons the dataset)

`grep` for `backoff|429|retryAfter` in `lib/inject.js` and `lib/scripts/engine.js`: **nothing**.
Only a fixed `delayMs` (`engine.js:214`).

When a target rate-limits, the tool keeps the same rate, collects more blocks, and records them
as **`blocked`**. The learning then concludes "xss is blocked on this host" when the truth is
"you were throttled at request 40". **This is the single most dangerous gap** — it silently
corrupts the exact data the plan depends on.

### GAP 4 — `blocked_reason` has no granularity

`lib/waf-block.js` returns a reason string, but nothing stores it. The ladder needs to know which
of three things happened:

| reason | ladder helps? |
|---|---|
| body matched a signature | **yes** — try another encoding |
| vendor header / challenge page | maybe — needs a browser (Phase E) |
| status-only (403, no marker) | **no** — likely IP/behaviour block; do not burn budget |

Without the split the ladder wastes requests on the third case.

### GAP 5 — No "did the payload arrive" signal

`inject.js:1484` increments `_encoded` for *"the encoded rung reached the app, but only as an
encoded string"*. That is the right distinction and it is **surfaced nowhere** — not in the log,
not in the row, not in the UI.

A ladder that cannot tell "payload arrived intact" from "payload arrived mangled" will report
success on a mangled payload.

### GAP 6 — Browser is a challenge solver, never an egress

`lib/browser-session.js` harvests cookies for JS challenges. It is never used as the *channel* for
a probe. For a fingerprinting WAF (Cloudflare bot management, DataDome, PerimeterX), Node's fetch
is blocked and a real browser is not. This is Phase E and it is the only answer to that class.

### GAP 7 — No label provenance

If `verdict` is added, we must know *how* it was set: operator click, lifecycle inference, or
retest disappearance. Otherwise a weak inferred label and a confident human label are the same
row and Phase D trains on garbage.

### GAP 8 — No budget reserve for the ladder

`runProbe` has `ctx.budget`. The ladder multiplies requests per blocked attempt. Nothing reserves
budget for it, so on a tight scan it eats the families that have not run yet. Needs a reserve the
way `baselineReserve` already works (`inject.js`, `baselineReserve`).

---

## 4. The phases

Order matters. Each phase's output is the next phase's input.

### Phase 0 — Make the negatives visible (~45 min)

**Why first:** Phase C labels findings; today half the findings are hidden.

- Add a "show suppressed" toggle to the findings panel that sets `?closed=1`.
- Render `closed:` rows visually distinct (dimmed, with the `closed:<reason>` shown).
- No schema change.

**Acceptance:** an operator can see and count every `closed:signature-only` row for a target.

### Phase 0.5 — The three prerequisites (~2h)

**0.5a — `waf_vendor` per target** (GAP 2)
- `targets.waf_vendor TEXT`, `targets.waf_confidence TEXT`, `targets.waf_last_seen DATETIME`
- Populate from `detectChallenge()` (`server.js:2437`) — it already has the vendor, just stop
  discarding it. Also enable `httpx -cdn` alongside `-tech-detect` (`server.js:3055`) for a
  direct answer.
- A vendor **change** between scans resets that target's `host_behaviour` rows.

**0.5b — Adaptive backoff + `throttled` status** (GAP 3)
- Detect 429 / 503-with-`Retry-After`, halve the rate, honour the header (capped).
- Mark affected family rows `throttled`, **not** `blocked`. This distinction is the difference
  between a usable dataset and a poisoned one.
- Applies to both `lib/inject.js` and `lib/scripts/engine.js`.

**0.5c — `blocked_reason` split** (GAP 4)
- `waf-block.js` already returns a reason; classify it into `signature` / `vendor` / `status-only`
  and store the class, not just the string.

**Acceptance:** a scan against a rate-limiting fixture records `throttled`, not `blocked`; a
target's `waf_vendor` is readable from the API after one scan.

### Phase C — Feedback loop (~2.5h)

**C1 — Verdict columns** (`ALTER TABLE` pattern, `db.js:199`)
```
verdict          TEXT   -- true_positive | false_positive | wont_report | NULL
verdict_reason   TEXT
verdict_source   TEXT   -- operator | lifecycle | retest   (GAP 7)
verdict_at       DATETIME
```
**Decision pending:** whether `wont_report` is wanted as a third state. Operator was asked and has
not answered. Default to three — it is more honest and costs one button.

**C2 — Drawer buttons** (`public/app.js:3831` area)
- Two (or three) buttons + a reason field, wired to the existing `PATCH /api/findings/:id`.
- Must work on `closed:` rows too (Phase 0 makes them reachable).
- The drawer is `aside#finding-drawer` (`public/index.html:1353`), **outside** `#finding-list`,
  so `renderFindings()` cannot wipe it. Safe to add interactive controls.

**C3 — Lifecycle as free labels** (no operator action)
- `lib/lifecycle.js` already computes `new`/`recurring`/`regressed`/`resolved`.
- A finding that resolves after a retest = weak negative. Recurring = weak positive.
- Write these as `verdict_source: 'lifecycle'` with low weight — never overwrite an operator label.

**C4 — Export**
- `GET /api/ml/labels` → JSONL of `{finding, family, waf_vendor, blocked_reason, verdict, verdict_source}`.
- This is the audit trail and the Phase D input. Not an LLM feed.

**Acceptance:** after one scan the operator can label a TP and an FP from the UI, and
`/api/ml/labels` returns both with `verdict_source: 'operator'`.

### Phase A — Per-host behaviour profile (~2h)

**A1 — Table**
```sql
CREATE TABLE host_behaviour (
  target_id     INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  family        TEXT NOT NULL,
  attempted     INTEGER DEFAULT 0,
  blocked       INTEGER DEFAULT 0,
  throttled     INTEGER DEFAULT 0,
  passed        INTEGER DEFAULT 0,
  encoded_pass  INTEGER DEFAULT 0,
  proven        INTEGER DEFAULT 0,
  bypass_method TEXT,          -- which rung worked, with a COUNT not a boolean (GAP 3 of the
  bypass_count  INTEGER DEFAULT 0,   -- earlier discussion: one lucky rung must not poison it)
  waf_vendor    TEXT,
  last_seen     DATETIME,
  PRIMARY KEY (target_id, family)
);
```

**A2 — Populate** from the rows at `inject.js:1521` in the `probe-stage.js:352` loop that already
iterates them. One `store.recordBehaviour(row, target)` call.

**A3 — Summary** — a `GROUP BY` that answers "what works on this host":
> `royalarena.dk` · xss: blocked 8/8 · sqli: blocked 6/6 · ssrf: passed 4/4, no signal

**A4 — Feed back into ordering** — deprioritise families 100% blocked on this host, promote ones
that reached the app. Same ranking code, better input.

**Acceptance:** after two scans of the same target, `host_behaviour` shows the same family
`blocked` twice, and the second scan spends fewer requests on it.

### Phase B — The ladder, properly (~3h)

**B1 — Expand `ENCODINGS`** beyond the 4 in `family-scripts.js:304`:
case variation, comment injection (`/**/`, `#`, `--`), double-URL-encode, unicode escape, HTML
entity, base64 where the parser decodes, chunked transfer, HTTP parameter pollution.

**B2 — Walk it as a search, not one rung.** Replace `ENCODINGS.slice(1, 2)` (`inject.js:1453`)
with a bounded loop. Stop on: verified hit (success) / app answered without blocking (record
`encoded_pass`) / ladder exhausted (genuinely blocked). Cap by remaining budget minus a reserve
(GAP 8).

**B3 — Record which rung worked.** `row.bypass` already exists. Store it in
`host_behaviour.bypass_method` **with `bypass_count`**, and try that rung first next scan.

**B4 — Use the operator's WAF exports here.** The supplied exports were processed on
2026-11-15 with `tools/build-waf-profile.py` into the local generated
`config/waf-profile.json` (this path is gitignored; raw exports and generated profile are not
committed):

- F5 policy export: `f5-rules-20261019.csv`
- F5 signature export: `f5-rules-20261019-signatures.csv`
- Imperva workbook: `Imperva_Rule_Descriptions (1).xlsx`
- 4 F5 policies / 31,740 signatures
- 2 blocking F5 policies with 72 staged signatures each
- 2 transparent policies with 7,791 staged signatures each and 0 blocking signatures
- 210 Imperva rules: 100 disabled, 67 blocking, 43 detect-only

The raw exports remain operator-supplied inputs and are not committed. The generated profile
is **inventory evidence, not the target's live configuration**. It must not be used to claim
that an unrelated target runs F5 or Imperva. Later, after the proof-contract and review phases,
map rule → payload pattern so the ladder substitutes *targeted* (`||` for `AND`) instead of
guessing. `waf.js:gaps()` already finds staging/disabled controls, but those gaps are only
strategy hints until the target's own vendor and response behaviour corroborate them.

The profile is currently a standalone viewer — the only two call sites are `server.js:6373`
and `server.js:6383`, both inside the `GET /api/waf` route (`server.js:6372`). No scan path
calls `waf.gaps()` or `waf.payloads()`.

**Acceptance:** a target that blocks plain `AND 1=1` but passes `||` is proven through rung 2, and
the next scan of that host tries rung 2 first.

### Phase D — Scoring (~later, needs ~50 labels)

Not now. A plain logistic regression over `(family, waf_vendor, blocked_reason, bypass_method,
evidence_strength)` → report / review / drop. Coefficients readable. Weight `verdict_source:
'operator'` above inferred labels.

### Phase E — Browser as egress (~later, the only answer to fingerprinting WAFs)

`browser-session.js` drives a real browser for challenges. Wire a `ctx.http` implementation that
drives a page instead of a socket. This is the only thing that beats Cloudflare bot management /
DataDome. Non-trivial; do not start it before B.

---

## 5. Explicitly NOT to be built

**An LLM in the detection path.** `lib/rag.js` is right for "what does this class mean"; it is
wrong for "is this real". The answer must be identical tomorrow and explainable to a stranger.
Phase D is a readable regression, not a model.

---

## 6. Open decisions (operator was asked, has not answered)

1. **`wont_report` as a third verdict state?** Three is more honest, one extra button. Default:
   yes, three.
2. **Ladder depth vs budget?** Cheap (3 extra requests per blocked attempt) or deep (~10)?
   Default: 3, configurable per scan.

---

## 7. Effort

| phase | effort | unblocks |
|---|---|---|
| 0 | 45 min | C (labels reachable) |
| 0.5 | 2 h | A (vendor), B (reason split), dataset integrity |
| C | 2.5 h | everything downstream |
| A | 2 h | B3 |
| B | 3 h | the actual WAF problem |
| **core total** | **~10 h** | |
| D, E | later | needs data / needs B |

---

## 8. How to verify any phase is done

The rule this codebase has learned the hard way, and which every phase must satisfy:

> **A capability that exists is not a capability that runs.** Find the module, the call site in
> the pipeline, AND the way the operator turns it on. Two out of three is dead code that passes
> its unit tests.

Every phase needs, at minimum:
- a test asserting the **negative** case (a rate-limited host is not "blocked"; a WAF-blocked
  baseline yields no finding; a stale vendor resets the profile)
- a test asserting the **positive** case still fires (a genuine bypass is still reported)
- registration in `package.json` `scripts.test` — **append to the chain, do not insert into an
  existing `"x:test"` script.** This has bitten twice: `raw.replace()` on
  `node tests/foo.js"` matches the first occurrence, which may be a named script rather than the
  chain. Verify with `JSON.parse(fs.readFileSync('package.json')).scripts.test.split('&&').length`
  afterwards.
- run the **full** suite and read the last line of the log, not a piped tail (a pipe reports exit 0
  even when the suite failed).

---

## 9. Environment notes for the office endpoint

- Windows, bash (git-bash/MSYS). Native tools need `C:/...` paths, not `/c/...`.
- `npm test` takes ~6 minutes; run it backgrounded with output to a file.
- Playwright's bundled chromium is **not** installed (`chromium_headless_shell-1248` present,
  playwright wants 1255). `lib/browser.js` falls through to system Edge — that is why browser
  tests pass. Do not "fix" it by downloading chromium.
- An enforced program scope (`config/scope-targets.json`) refuses every host not on it, including
  test fixtures. Fixtures derive their host from that file — do not hard-code `.invalid` names.
- `git push` works; credentials are in the Windows credential store.
- Derived artifacts are gitignored and must be rebuilt on a fresh clone:
  `npm run kb:cves` then `npm run cve:catalog` (without the catalog the CVE explorer returns
  HTTP 409 `CATALOG_MISSING`).

---

## 11. Review status

This document's revised section is a design recommendation only. No P0/P1/P2/P3/P4/P5
implementation has begun. The repository is intentionally unchanged except for
this handoff clarification.
