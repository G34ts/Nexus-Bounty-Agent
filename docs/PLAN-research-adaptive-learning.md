# Plan — Research-Enriched Adaptive Learning

**Project:** Nexus-Bounty-Agent  
**Current baseline:** 0.7.3 · 105 suites · 2,175 assertions · 0 reportable findings on the current DB  
**Current rating:** 7.8/10  
**Recommended order:** FP research first, then target adaptation, then technique intake

## Objective

Make the scanner improve from two trustworthy sources:

1. **Public security research** contributes candidate techniques, preconditions, proof contracts, and false-positive rules.
2. **Observed target behavior** contributes per-target traits and graph relationships that improve discovery and ordering.

The system must adapt its scan selection and discovery behavior without modifying detector code at runtime and without converting unreviewed research or scanner output into training labels.

## Non-goals

- No self-modifying templates or runtime-generated exploit code.
- No automatic `confirmed` labels from scanner output alone.
- No lowering the 40-label, 2-host, 2-context learning gate.
- No automatic live-target testing of unreviewed internet research.
- No global trait sharing between unrelated programs without explicit scope and provenance.
- No raw copying of restricted writeups, payload repositories, credentials, cookies, or target data into the repository.

---

## Current limitations to fix

### 1. Research is documentation-only

`docs/research-intake.md` defines promotion gates, but there is no durable candidate store, source fingerprint, license record, review state, or CLI/API workflow for moving research from candidate to fixture-backed detector.

### 2. Target behavior is not persisted as a profile

The scanner observes WAF signals, parameter names, response classes, authentication behavior, and proxy outcomes, but most of those observations remain attached only to one scan or one experiment.

### 3. Assets are flat, not a graph

The `assets` table stores nodes but no edges. The system cannot persist that a page led to an API request, that a form produced an endpoint, or that a GraphQL route was discovered from a specific application page.

### 4. Learning labels require manual review

This is intentional. `ranking.labels()` only accepts confirmed/refuted findings joined to experiments. The current DB has 0 labels, so the model gate is correctly closed.

### 5. Discovery is bounded too aggressively for large SPAs

The new automatic parameter discovery is real and runs on every scan, but its rescue mode currently samples only two ranked endpoints and ten candidate names. That is safe but may miss the actual application surface.

### 6. Research quality is not automatically measurable

There is no dashboard for source freshness, fixture coverage, control coverage, candidate age, rejected candidates, or research-to-detector promotion rate.

---

# Implementation status

Updated after the wiring pass. The scaffolding commit added the stores with no
callers; this records what is now actually reached from the scan path.

| Phase | Store / module | Wired into the pipeline | Test |
|---|---|---|---|
| 1 | `lib/research.js`, `scripts/research.js` | CLI + read-only API | `tests/research-test.js` |
| 1 | **`lib/fp-rules.js`** | **`lib/triage.js` step 1c** — every finding | `tests/fp-rules-test.js` |
| 1 | **`scripts/research-fp.js`** | seeds 10 candidates, 7 promoted | asserts both counts |
| 2 | **`lib/traits.js`** | **scan start (hints) + scan end (write)** | `tests/traits-test.js` |
| 3 | **`lib/asset-graph.js`** | **after harvest + JS mining** | `tests/asset-graph-test.js` |
| 4 | **`lib/deviation.js`** | **`rankNucleiEndpoints()`** | `tests/deviation-test.js` |
| 5 | `lib/ranking.js` | `lib/probe-stage.js` (opt-in) | `tests/ranking-test.js` |
| 6 | review queue | UI route | `tests/review-queue-test.js` |
| 7 | — | not started | — |

Known gaps, stated rather than implied:

- Phase 1's FP track lists nine classes; seven have a deterministic rule. The
  remaining two (`soft-404-route-shape`, `app-403-misread-as-waf-block`) stay at
  `needs-fixture` in the candidate store, because a rule without a fixture is the
  thing the intake policy forbids.
- Phase 4's acceptance says deviation must find a hidden lab route "within the
  same request budget". `tests/deviation-test.js` proves the selection difference
  on fixtures; it does not measure a live request budget.
- Phase 7 (recurring research refresh job) is not started.

---

# Phase 1 — Research candidate store and FP corpus

**Priority:** P0  
**Expected effort:** 1–2 days  
**Goal:** turn public research into reviewable data without making it executable automatically.

## Data model

Add `config/research/candidates.jsonl` or a SQLite-backed store with:

```json
{
  "id": "oauth-redirect-userinfo-2026",
  "source": {
    "url": "https://example.invalid/research",
    "title": "...",
    "publishedAt": "2026-01-01",
    "retrievedAt": "2026-11-21",
    "license": "vendor-blog",
    "contentHash": "..."
  },
  "class": "oauth-redirect",
  "affected": { "product": "...", "versions": "..." },
  "precondition": "...",
  "requestShape": { "method": "GET", "path": "...", "headers": {}, "body": null },
  "expectedSignal": "...",
  "falsePositiveGuard": "...",
  "status": "candidate",
  "fixture": null,
  "review": null,
  "notes": []
}
```

Required statuses:

- `candidate`
- `needs-source-review`
- `needs-fixture`
- `needs-control`
- `fixture-proven`
- `promoted`
- `rejected`
- `stale`

## CLI/API

Add minimal commands/endpoints:

- `npm run research:list`
- `npm run research:add -- --file candidate.json`
- `npm run research:show -- <id>`
- `npm run research:reject -- <id> --reason <text>`
- `GET /api/research/candidates`
- `POST /api/research/candidates`

All writes must be audited. Source URLs and license fields are mandatory.

## FP research track

Prioritize false-positive classes before adding new detectors:

- catch-all SPA responses
- reflected markers without execution
- application 401/403 responses misread as WAF blocks
- cache-like byte equality without cache evidence
- public routes mistaken for authorization bypass
- status-only differences
- stale CDN/header variants
- non-sensitive clickjacking
- CVE/version matches treated as proof

Each FP rule must add:

- a named reject condition in `lib/writeups.js` or the relevant detector
- a vulnerable fixture that still fires
- a hardened/lookalike fixture that stays silent
- one regression assertion

## Acceptance criteria

- 10 researched FP candidates stored with source/license/hash metadata.
- At least 5 promoted into deterministic reject rules.
- No candidate can enter the registry without a fixture and control.
- No research source is copied wholesale into the repository.

---

# Phase 2 — Per-target trait profile

**Priority:** P0  
**Expected effort:** 1 day  
**Goal:** remember what a target has already demonstrated, without changing detector code.

## Data model

Add a `target_traits` table or JSONL store keyed by normalized registrable host plus optional `target_id`:

```text
host
trait
value_json
confidence
source_scan_id
source_experiment_id
first_seen
last_seen
expires_at
proof_version
```

Recommended traits:

- WAF/challenge vendor and signal shape
- application 401/403/404 shape
- rate-limit status and `Retry-After` behavior
- discovered query parameter names
- body JSON/form/GraphQL parameter paths
- authentication scheme and observed role context
- browser-only endpoints and XHR origins
- successful/failed egress contexts
- endpoint normalization family

## Rules

- Traits are observations, not findings.
- Every trait references the scan/event/experiment that produced it.
- Traits expire after a bounded period, initially 14–30 days.
- Traits from one host never automatically transfer to another host.
- Traits from a proxy context cannot silently become direct-context traits.
- WAF traits can reorder probes but cannot suppress all coverage.

## Write path

At scan end, extract traits from:

- `scan_events`
- `paramDiscovery`
- `netHarvest.surface`
- WAF classifier results
- experiment response classes
- retry/backoff outcomes

## Read path

At scan start:

- load valid traits for the normalized host
- add them to the scan plan
- use them to order reviewed techniques and discovery candidates
- display the trait basis in the scan log and audit trail

## Acceptance criteria

- Re-running a host shows its prior WAF, parameter, and response traits in the plan.
- Expired traits are ignored and visible as expired, not silently reused.
- A direct scan and proxy scan retain separate contexts.
- A trait never changes whether a scope guard allows a request.

---

# Phase 3 — Asset graph and observed edges

**Priority:** P1  
**Expected effort:** 1–2 days  
**Goal:** convert the flat asset list into a useful attack-surface graph.

## Schema

Add an `asset_edges` table:

```text
id
scan_id
from_asset_id
to_asset_id
relation
source
confidence
metadata_json
created_at
```

Initial relations:

- `page_emits_script`
- `page_calls_xhr`
- `page_calls_fetch`
- `form_submits_to`
- `graphql_calls`
- `source_map_names`
- `endpoint_has_parameter`
- `endpoint_has_body_field`
- `endpoint_same_template`
- `asset_redirects_to`

## Normalization

Reuse existing URL and parameter normalization. Group numeric, UUID, and hash-like path segments into templates before sibling comparison.

Examples:

```text
/api/orders/123       -> /api/orders/{number}
/api/orders/456       -> /api/orders/{number}
/account/9/settings   -> /account/{number}/settings
```

## Acceptance criteria

- Browser harvest writes page-to-XHR and endpoint-to-parameter edges.
- JS mining writes source-map/script-to-endpoint edges.
- The graph survives a restart and can be queried by scan and host.
- Scope filtering is applied before an edge is persisted.
- The coverage view reports nodes and edges separately.

---

# Phase 4 — Deviation-based discovery ranking

**Priority:** P1  
**Expected effort:** 1–2 days  
**Goal:** find unusual application nodes without generating new payloads.

## Algorithm

1. Normalize endpoint paths into sibling templates.
2. Group endpoints by host, path template, method, content type, and parent page.
3. Establish normal features:
   - status class
   - body length bucket
   - content type
   - response headers
   - parameter count
   - auth requirement
   - cache signals
4. Score deviations:
   - rare status within a sibling group
   - unique content type
   - unique parameter name
   - auth mismatch
   - unusual body length
   - endpoint only reachable through a browser flow
   - endpoint connected to many high-value nodes
5. Feed the score into `rankNucleiEndpoints()` and library endpoint selection.

## Constraints

- Deviation is a prioritization signal, never proof.
- Do not discard ordinary endpoints; preserve coverage.
- Cap per-group influence so one noisy page cannot dominate.
- Exclude cache-busters, analytics, static assets, challenge paths, and known CDN hosts.
- Record the score and its feature basis in the scan artifact.

## Acceptance criteria

- A lab fixture hides an interesting route under a non-hot path name.
- Static hot-segment ranking misses or deprioritizes it.
- Deviation ranking selects it within the same request budget.
- Hardened/catch-all fixtures do not produce a false finding from deviation alone.

---

# Phase 5 — Adaptive selection of reviewed techniques

**Priority:** P1  
**Expected effort:** 1 day  
**Goal:** order existing reviewed checks based on target traits and previous outcomes.

## Inputs

- target traits
- experiment outcomes
- detector control coverage
- rate-limit/backoff history
- parameter surface
- deviation score
- source/research applicability metadata

## Behavior

- Prefer detectors whose preconditions are observed.
- Skip detectors already proven in the same target/context until reassessment expiry.
- Re-run no-signal detectors after the existing reassessment period.
- Retry transport/WAF/429 failures with backoff rather than marking them clean.
- Keep every detector in the coverage ledger even when deprioritized.
- Use `ranking.shadow()` before enabling adaptive order.
- Make adaptive ranking opt-in initially, then default after two clean milestones.

## Acceptance criteria

- Every reordered run records the old and new order.
- No detector disappears from the coverage ledger because of adaptive ranking.
- The same target shows a different order after a proven trait/outcome.
- A new target falls back to the current neutral ordering.

---

# Phase 6 — Human-assisted learning loop

**Priority:** P1  
**Expected effort:** 1–2 days  
**Goal:** make human review faster without auto-confirming scanner claims.

## Automatable decisions

Safe to automate when evidence is deterministic:

- transport failure → not a finding
- WAF/challenge response → filtered/untested
- fabricated route shape → catch-all
- missing control → needs-control
- duplicate fingerprint → duplicate candidate

These should create an auditable triage suggestion, not a confirmed label.

## Human-required decisions

Keep manual:

- technically real vs reflected/inert behavior
- impact and reportability
- authorization boundary
- cross-account ownership
- whether a low-confidence lead is worth disclosure

## UI

Add a review suggestion panel:

- suggested disposition
- evidence used
- confidence of suggestion
- `Apply suggestion` button
- explicit reason when the operator overrides it

## Acceptance criteria

- Suggestions never write `confirmed` or `eligible` without explicit operator action.
- Every suggestion records the rule version and evidence references.
- Override history is retained.
- Learning labels remain experiment-backed and gate-protected.

---

# Phase 7 — Research refresh and maintenance

**Priority:** P2  
**Expected effort:** recurring

## Scheduled research job

Periodically collect metadata from:

- vendor advisories
- NVD/CISA KEV
- PortSwigger research
- disclosed bounty reports where redistribution permits citation
- framework security releases

The job should create candidates only. It must not promote or scan automatically.

## Refresh rules

- Recheck source availability and license metadata.
- Mark old candidates stale when affected versions or preconditions change.
- Never silently alter a promoted detector; create a new proof version.
- Require a new fixture when proof logic changes materially.

## Metrics

Track:

- candidates added
- candidates rejected
- candidates promoted
- average promotion time
- fixture coverage
- control coverage
- stale candidates
- FP rules added
- labels earned per reviewed finding
- traits reused per scan
- adaptive-order changes
- deviation hits that led to proven findings

---

## Limitations and risks

### Research freshness

Internet research becomes stale. Versions, defaults, middleware behavior, and cloud controls change. Every candidate needs applicability checks and a retrieval date.

### Licensing

Public availability does not imply redistribution rights. Store citations and extracted facts, not restricted article text or copied payload libraries.

### Poisoned public research

Writeups can be incomplete, exaggerated, or wrong. A source is a hypothesis until the fixture and control pass.

### Target drift

Traits expire. A WAF, CDN, deployment, or application release can change. Use TTLs and revalidation rather than permanent memory.

### Cross-tenant contamination

Never reuse auth traits, cookies, object identifiers, or program-specific behavior across hosts or engagements.

### Deviation noise

A/B tests, localization, personalization, cache state, and tenant differences create legitimate deviations. Deviation only changes priority.

### Budget and rate limits

More learning requests are still requests. Every learning stage needs a request cap, backoff, cancellation, and a visible budget line.

### Provenance

Adaptive order must not alter detector identity. Runtime-generated detector logic is explicitly excluded.

---

## Expected rating after implementation

| Area | Current | After Phases 1–2 | After Phases 1–6 |
|---|---:|---:|---:|
| Evidence / proof model | 8.7 | 8.8 | 8.9 |
| Discovery / coverage | 5.8 | 6.3 | 7.0 |
| Learning / ranking | 4.5 | 5.2 | 6.5 |
| UI / workflow | 7.3 | 7.3 | 8.0 |
| Reliability / testing | 8.3 | 8.4 | 8.6 |
| Extensibility | 7.5 | 8.0 | 8.3 |
| **Overall** | **7.8** | **8.0** | **8.4–8.6** |

### Rating assumptions

The 8.4–8.6 outcome assumes:

- at least 10 FP rules are fixture-backed;
- target traits persist and expire correctly;
- graph edges improve endpoint selection on a real SPA;
- deviation ranking finds at least one hidden lab route within the same budget;
- adaptive selection preserves full coverage and provenance;
- the operator earns labels from at least two real hosts and two contexts.

If the implementation only adds research documents without fixtures, target persistence, or measured ranking improvements, the rating should remain around **7.8–8.0**.

## Recommended execution order

1. Phase 1: research candidate store + FP corpus.
2. Phase 2: per-target traits.
3. Phase 3: asset edges.
4. Phase 4: deviation ranking.
5. Phase 5: adaptive selection.
6. Phase 6: human-assisted learning UI.
7. Phase 7: recurring research refresh.

## First milestone acceptance

The first milestone is complete when:

- 10 FP rules are sourced, recorded, fixture-backed, and tested.
- One target has persisted WAF, parameter, auth, and rate-limit traits.
- One real/lab SPA produces asset edges.
- A second scan reuses traits and changes reviewed-technique ordering.
- No auto-confirmed labels are created.
- Full gate remains green and the prover still executes browser-backed XSS checks.
