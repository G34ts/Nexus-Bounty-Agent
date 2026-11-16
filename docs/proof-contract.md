# The proof contract

Every finding this tool stores is a claim. This document is the contract between
a detector and the claim it is allowed to make: **a class is reported at the
strength its evidence can reach, and no higher.** It exists because the learning
loop (`docs/HANDOFF-learning-loop.md`) must not learn from claims that were never
earned — a label is only as good as the proof underneath it.

Written as the P0 deliverable: inventory → requirements → what violated them →
what now enforces them.

---

## 1. Producers, traced end to end

| producer | code | evidence it can produce | triage | storage | API | UI |
| --- | --- | --- | --- | --- | --- | --- |
| family probes | `lib/inject.js` → `runProbe` | baseline diff, reflected marker, OOB callback, rendered browser proof | `lib/triage.js` | `findings` (+ `confidence`, `triage`, `raw_proof`) | `/api/findings` | findings panel + drawer |
| Script Library | `lib/library-stage.js` → `lib/scripts/engine.js` | template-specific (marker, status, readback) | same gate | same | same | same |
| CVE sweep | `lib/scripts/cve-templates.js` → `runProbe` | family primitive, CVE ids as provenance | same gate | same | same | same |
| nuclei | `server.js` parse → `triage.triage()` | template matcher, extracted data | same gate | same | same | same |
| manual script run | `/api/scripts/run` → engine | template result + run log | persisted like a scan hit | `findings` + `script_runs` | `/api/findings` | same |

Every path ends at `store.addFinding()`. That is the only place a claim becomes
data, so the contract is enforced before it, not in the UI.

## 2. Class-specific requirements

| class | minimum for `confirmed` | explicitly NOT proof |
| --- | --- | --- |
| SQL injection (error) | DB error string absent from the baseline, new in the test response | a 500 alone |
| SQL injection (boolean) | stable, repeated true/false differential plus a benign control; status change only = `likely` at most | one pair, one run, a status diff |
| XSS | payload-specific execution hook (`window.__nxFired` === token) in a real browser | reflection, an inert tag, a dialog, a title change alone |
| SSRF (in-band) | response carries internal content not present in the baseline | a 200, a timing difference |
| SSRF / XXE / CMDI / JNDI (blind) | callback on a token minted **for that single attempt**, plus a control attempt that did not fire | a shared token, a callback with no attempt attribution, a null wait |
| Race / TOCTOU | sequential replay succeeds once, concurrent burst commits more than once, **and** a state readback shows the extra commit | N × 2xx, a non-empty body, a method that writes |
| LFI | file marker absent from the baseline, present in the test response | a path that returns 200 |
| Open redirect | `Location` leaves the target host (or `//` scheme-relative) | a reflected parameter |
| BOLA / IDOR | two verified-distinct identities, victim-owned values in the attacker response, ghost-id control | one session, differing bodies |
| Takeover | CNAME to a known provider **and** that provider's unclaimed-resource response | a 404 page, a vendor string in the body |

## 3. Violations found in the P0 audit (and the fix)

### 3.1 OOB attribution — one token, many attempts

`lib/inject.js` minted **one** OOB token per family and target, then reused it
across up to two parameters and four payloads, calling `awaitInteraction` after
each send. A callback from attempt 1 that arrived during attempt 2's wait was
reported as attempt 2's proof. That is not attribution, it is timing.

Now: one token per attempt, the token and observation kind live in the evidence,
and the attempt loop stops at the first token that fires.

### 3.2 OOB control — a callback with no control

A blind class was `confirmed` on a single callback. If the endpoint fetches
arbitrary values (a link preview, an image proxy, a parser that resolves text),
any payload looks like command execution. The control now sends the callback URL
as a plain value; if the control token fires, the finding is downgraded to
`likely` and the evidence says the callback channel is not specific.

### 3.3 Race — N × 2xx is not a race

`race-condition` compared a single control request with a burst and reported
`confirmed` when ≥2 requests returned 2xx. An endpoint that replays idempotently
(a duplicate-submit guard returning 200, a mock, a no-op) passes that test while
nothing raced.

Now: a **sequential replay** of the same one-use value runs first. If the second
sequential request also succeeds, the endpoint has no one-use semantics and the
burst proves nothing — no finding. A burst is only meaningful when sequential
replay yields exactly one success. A configured `readback` URL adds the commit
check; without it the finding is `likely`, not `confirmed`.

### 3.4 Boolean SQLi — one pair, one run

A single true/false pair with an 18% body delta was enough for `likely`, and a
status difference was reported as a lead. Random page variation (ads, nonces,
timestamps) produces the same shape.

Now: each pair is sent **twice**, both repeats must agree within 2% (and the same
status), else the pair is discarded as unstable. A benign control value is sent
too; a differential that also appears against the control is not a SQL condition.
Only a stable, control-excluded differential is reported, still at `likely`,
because inference is not execution.

### 3.5 XSS — a dialog or title change counted as execution

`lib/xss-proof.js` set `executed` when `window.__nxFired` matched **or** the title
contained the token **or** any dialog fired. Any page dialog (cookie consent,
an app alert) satisfied the last one.

Now: execution requires the hook. Title and dialog are recorded as supporting
signals only. A hit that does not execute is **inconclusive**, not a closed false
positive: failed reproduction can mean CSP, a different browser, or a payload
that needs a victim context. It stays visible as `review:inconclusive`, capped at
`Med`, with the reason.

## 4. Fixtures (the gate)

Each changed detector has an isolated fixture pair — a genuine case that must
fire and a lookalike that must not:

| detector | genuine | lookalike |
| --- | --- | --- |
| race | sequential 1×, concurrent 5×, readback 5 | sequential 2× (no one-use semantics) |
| boolean SQLi | stable length delta with a control that matches neither side | random per-request padding |
| OOB | callback on the attempt's own token | control token fires (channel not specific) |
| XSS proof | hook fires | dialog fires, hook does not |

Fixtures run on loopback only. No test may send requests to an imported program
host; the scope file's private allowlist is the only exception path.

## 5. What this does not solve

- No human labels yet: `technical_assessment` / `reporting_disposition` (P1) is
  the next phase, and it is what makes the review queue honest.
- Host behaviour and backoff (P3) still do not exist, so a throttled host can
  still be mistaken for a blocking one. Until then, `throttled` is not recorded
  and the probe must not treat repeated blocks as learning data.
- A callback still cannot prove *which* primitive executed on the target side;
  it proves the target made a request to us. The evidence says so.
