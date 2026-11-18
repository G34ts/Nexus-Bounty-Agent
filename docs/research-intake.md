# Research intake policy

How a public writeup, advisory or tweet becomes something NexusBountyAgent runs.
This is a process document, not a scanner feature. The rule it enforces is the one
the roadmap states: **research proposes, deterministic checks verify, a human
decides whether the result is reportable.**

## What may be ingested

- A disclosed report with a reproducible request/response (HackerOne/Bugcrowd
  disclosure, vendor advisory, PortSwigger research, an NVD record with a PoC).
- A framework/version-specific trick whose precondition can be stated
  (`Next.js 14.2.x middleware header`, `Spring `whitelabel` error page`).
- A payload family that maps onto a detector this project already has.

## What may not be ingested

- A claim with no request shape ("this CMS is probably vulnerable").
- A technique whose only evidence is a screenshot of a response the author
  redacted beyond reconstruction.
- Content under a licence that forbids redistribution into the repo. Cite and
  describe; do not paste.
- Anything that requires testing outside the program's stated scope (e.g. a
  desync confirmation that can touch other users) as an automatic action.

## Candidate record (one per lead)

```json
{
  "id": "nextjs-middleware-bypass-2025",
  "source": { "url": "https://…", "title": "…", "date": "2025-03-21", "license": "vendor blog" },
  "class": "auth-bypass",
  "affected": { "product": "next.js", "versions": ">= 11.1.4 < 14.2.25" },
  "precondition": "authorization enforced only in middleware",
  "request": { "method": "GET", "headers": { "x-middleware-subrequest": "…" }, "path": "/admin" },
  "proof": "403 without the header, 200 with it, bodies differ",
  "mechanism": "response-differential",
  "falsePositive": "a public route that already answers 200",
  "fixture": "tests/scripts-test.js#nextjs-middleware-bypass"
}
```

## Promotion gates (all required)

1. **Applicability is testable.** The precondition can be observed on a target
   (header, product banner, route shape), not assumed from the domain name.
2. **A local fixture exists** with a vulnerable route and a hardened sibling, and
   the detector is proven against both. A template without a fixture stays out of
   the registry (`lib/scripts/registry.js` validates at load, but only the fixture
   proves behaviour).
3. **The proof contract is class-specific** (`docs/proof-contract.md`). A status
   change, an echoed marker or a callback alone is not promotion.
4. **The false-positive guard is written down** and covered by the lookalike
   fixture.
5. **Scope/budget metadata is declared**: `intrusive` if state-changing,
   `requires` for roles/uploads/etc., and the request cost per target.

## Review cadence

- Research is re-checked when the affected product's version window moves or a
  vendor advisory is revised; a stale detector is downgraded to `heuristic`
  rather than silently kept.
- Every promoted template records the source URL in its description (the registry
  already does this for the second-generation set) so a reviewer can audit it.
- The writeup KB (`lib/writeups.js`) is a *reading* aid: cases and bypass rungs
  are hypotheses, never labels.

## What this policy deliberately does not do

It does not let an LLM write a detector straight into the registry, and it does
not turn a public disclosure into a probability that a specific target is
vulnerable. The planner may use a promoted class; the ledger reports only what
actually ran.