# Learning loop — implemented (P0–P5)

The design in `docs/HANDOFF-learning-loop.md` asked for six things, in order, each
only after the previous one could be trusted. This is what now exists, with the
operations that make it usable and the parts that are deliberately still open.

## The one rule everything else follows

> A class is reported at the strength its evidence can reach, and no higher.
> Evidence that the request never reached the application is not evidence about
> the class.

## P0 — proof contract (done)

`docs/proof-contract.md` inventories every producer (family probes, Script
Library, CVE sweep, nuclei, manual scripts) and their single storage choke point
(`store.addFinding`). Four detectors were claiming more than they proved; each
was corrected and pinned by a lookalike fixture in `tests/proof-contract-test.js`.

| detector | was | now |
|---|---|---|
| OOB (cmdi/jndi/xxe) | one token per family, reused across attempts | one token per attempt + control request; control that fires ⇒ `likely` |
| race-condition | N × 2xx ⇒ confirmed | sequential replay of a separate one-use value first; `readback` needed to confirm |
| boolean SQLi | one pair, one run | pair sent twice, both repeats within 2%, benign control must not match |
| XSS | any dialog ⇒ executed | only `window.__nxFired`; failed reproduction ⇒ `review:inconclusive`, capped at Med |

## P1 — review queue (done)

Two separate human decisions, never one:

- `technical_assessment` — `unreviewed | confirmed | refuted | inconclusive`
- `reporting_disposition` — `not_assessed | eligible | excluded | duplicate | informational`

"Real but excluded" (out of scope, self-XSS, informative by definition) is recorded
as exactly that; it can never be folded into a false positive. Only the review
route writes either column — no lifecycle or triage inference touches them.

```text
PATCH /api/findings/:id/review   { technical_assessment, reporting_disposition, reason, reviewer }
GET   /api/findings/:id/reviews  → append-only history, newest first
GET   /api/reviews/queue         → closed / review:* candidates not yet judged
```

A `refuted`, `excluded` or `duplicate` decision requires a reason; a label without
evidence cannot be replayed by the next person. History lives in `finding_reviews`
(inserted before the finding is updated, so a crash cannot lose the decision).
The finding drawer carries the two selects, the reason field and the last five
decisions.

## P2 — versioned attempts (done)

`experiments` stores the attempt, not the finding: stage, detector,
`detector_version`, endpoint, method, param, identity, egress, **content type**,
**timing and timeout**, response class, outcome, reason, **explicit baseline /
test / control references**, an evidence blob and the budget it cost.

Evidence is redacted on the way in (`lib/redact.js`): credential headers become
`[redacted]`, credential-shaped keys are dropped, bodies are truncated to 2 000
characters, and the row is marked `redacted: 1` with the removed keys listed.
A reviewer gets the shape of the exchange, not the session.

Outcomes: `proven | refuted | inconclusive | no-signal | filtered | throttled |
untested`. A clean miss and a skip are different rows on purpose — "not tested"
must never read as "tested and clean".

```text
GET /api/findings/:id/experiments
GET /api/findings/:id/reconstruct   → finding + primary attempt + missing[]
GET /api/scans/:id/experiments
GET /api/experiments?detector=sqli&targetId=12
```

`reconstruct` is the P2 gate made checkable: it returns the claim, the attempt
that produced it, its control reference and a `missing` list. A record that
cannot be rebuilt says what it lacks instead of looking complete.

Producers: family probes and the Script Library write one row per detector per
run, including errors and skips. The CVE sweep rides the family probes, so it is
covered; nuclei findings are not yet (see “Open”).

## P3 — host behaviour and pacing (done)

`lib/backoff.js` names what came back — `app | auth | authz | challenge | filter |
rate-limit | throttled-backend | server | transport` — and honours `Retry-After`
(delta-seconds or HTTP date, capped at 8 s). Both HTTP paths (the library engine
and the family prober) retry **once** on 429/502/503/504 and charge the retry to
the budget.

A bare 403 is `authz`, not a WAF block; a challenge page is `challenge`; a 429 is
`rate-limit`. `lib/behaviour.js` then applies the learning rule: only `app` is
learnable. A detector whose last attempt was answered by a WAF or a rate limiter
is marked **retry**, never **clean**.

## P4 — shadow ranking (done)

`lib/ranking.js` orders detectors from their own history: untested first, a
WAF-answered detector retried but not first, a clean-against-the-app detector
late, an already-proven one last. Nothing is suppressed — a wrong ranking costs
budget, never coverage.

The probe stage computes the order and records `scan.shadow_ranking` with the
movement count; the scan still runs in its authored order. `shadow()` reports
what would have moved and by how much.

**Bounded adaptation is opt-in.** With `adaptiveRanking: true` the probe stage
*uses* the ranked order instead of only logging it; every family stays in the
list and untested classes sort first, so a learned preference cannot become a
blind spot. A learned "clean" also expires: after 14 days without an attempt the
detector is re-probed (`reassessment due`). The UI toggle is not wired yet — the
flag is API-only.

**The gate is measured, not asserted** (`tests/ranking-eval-test.js`): the same
loopback fixture, the same request budget, authored order versus ranked order.
On that fixture the ranked order reaches the boolean SQLi in **11 requests**
against the baseline's **20**, with the same finding, no false positive, and
every family still in the plan.

## P5 — learned ranking (done, gated)

Labels come from human reviews only (`ranking.labels`), joined to the experiment
that produced the finding, inheriting its context (identity/egress) and detector
version. Weights are the Wilson lower bound of the hit rate per
(class × context) minus the global rate — inspectable, not a black box.

The gate refuses to train below 40 labels, 2 classes, 2 contexts and **2 hosts**
- one host with sixty labels is one observation repeated. `split()` holds out
whole hosts (or the newest time slice) so a model is never scored on the data it
learned from, and `evaluate()` reports predicted vs observed rate plus
`missedKnown` (proven findings the ranking would have buried). Rollback is "do
not pass the model": the authored order comes back byte-identical.

## Measurement

`GET /api/learning/metrics?days=30` returns reviewed precision (judged only),
excluded/duplicate counts, inconclusive rate, attempts by outcome, distinct
detectors and requests per confirmed finding - the release rule's numbers, read
from what the pipeline already stored.

## Open

- The review queue has no dedicated page; it is reachable by API and the drawer
  carries the controls. A queue table view is the obvious next UI.
- nuclei findings and cve-sweep findings that are not family-shaped do not yet
  write `experiments` rows.
- P5 needs label volume before it can produce a model; that is the gate working,
  not a defect.

## Tests

```text
tests/proof-contract-test.js   15  proof, lookalikes
tests/review-queue-test.js     13  review states, history, queue
tests/experiment-test.js       10  attempt record, version, refusal
tests/backoff-test.js          24  classification, Retry-After, live pacing
tests/ranking-test.js          19  shadow order, label gate, learned order
```
