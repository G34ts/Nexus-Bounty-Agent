# Parser / normalization differentials — 2026-11-18

## Why this cluster

A WAF and the backend often parse the same request differently. Scanning the
payload the WAF expects to see tests the WAF, not the application. These two
templates put the payload where the filter is not looking, and only report when
the response proves the disagreement.

## Shipped

### `unicode-normalization-bypass`

- Sends `＜img src=x onerror=alert(1)＞` (U+FF1C/U+FF1E).
- Baseline: the ASCII payload must be escaped or rejected first. If it is
  already live, this is ordinary reflected XSS and `xss-reflect` owns it.
- Proof: the response contains the ASCII `<img …>` tag that was never sent, and
  `util.inertContext` says it is live in the parsed markup.
- Refuses: fullwidth echoed unchanged (no normalization), normalized tag inside
  a textarea/comment/attribute, or no reflection.

### `hpp-parser-differential`

- Control: singleton payload must be escaped/rejected.
- Maps the parser with `q=nexus-hpp-first&q=nexus-hpp-second`; exactly one
  marker must appear.
- Attack: payload in the slot the application uses, safe marker in the other.
- Proof: live payload in the selected slot after the filter saw the safe value.
- Refuses: both markers present/absent (concatenation or no selection), payload
  not reflected, or inert context.

## Fixtures

- `/norm` — ASCII brackets escaped, fullwidth normalized NFKC, rendered raw.
- `/norm-safe` — normalized then escaped.
- `/hpp` — filter checks the first `q`, renderer uses the last.
- `/hpp-safe` — same filter, selected value escaped.

All four are local-only lab routes; no public target is contacted.

## Verification

- `tests/scripts-test.js`: 51/51 templates fire; both new templates report on
  the vulnerable fixture and report **zero** on the hardened sibling.
- Full `npm test` exit 0.

## Limits / next

- The normalization template covers NFKC compatibility characters (fullwidth
  brackets). Other normalization forms and multi-pass decoder chains are not
  covered yet.
- Duplicate JSON keys and null-byte truncation are the next parser checks; they
  need body/upload primitives, not just query strings.
- These are verifiers, not fuzzers: each run is 2–3 requests and stops at the
  first non-proof.

---

## Follow-up shipped: `workflow-step-skip`

A tokenized two-step flow verifier, not a crawler:

1. Direct `POST` to the final step with an empty token.
2. If the success marker is absent, the flow is enforced; stop.
3. Otherwise perform the prerequisite, extract its token with a regex, and call
   the final step with the real token.
4. Report only when both calls return the success marker — the marker is genuine
   and the prerequisite is not enforced.

Fixtures: `/checkout/start` issues `TOKEN=NX-CHECKOUT-1`; `/checkout/complete`
ignores it (vulnerable); `/checkout/complete-safe` requires it (hardened).
`scripts-test` now 52/52 templates firing, with a zero-finding control on the
safe route.

Next parser/state checks that still need new primitives: duplicate JSON keys,
null-byte truncation, and multi-endpoint race windows.


---

## Follow-up shipped: `json-duplicate-key`

Three POSTs prove the parser disagreement:

1. baseline `{"role":"user"}` is accepted as user;
2. control `{"role":"admin"}` alone is refused (otherwise mass assignment owns
   the finding);
3. attack `{"role":"user","role":"admin"}` comes back as admin.

Fixture: `/api/dup-profile` validates the first `role` and `JSON.parse` applies
the last; `/api/dup-profile-safe` scans every occurrence. The validator returns
`400` with `{"error":"role not permitted"}` rather than `403 "forbidden"`,
because the engine's WAF classifier correctly treats that body as a block page
and would suppress a legitimate comparison.

`scripts-test` now 53/53 templates firing, with a zero-finding control on the
safe route.


---

## Follow-up shipped: `null-byte-truncation`

Three requests prove a path-extension bypass:

1. `secret.pdf` alone is refused;
2. `public.png` is served and returns its control marker (the endpoint works);
3. `secret.pdf%00.png` returns the protected marker.

Fixture: `/download` checks the suffix of the full value and then truncates at
the NUL; `/download-safe` truncates before checking. `scripts-test` now 54/54
templates firing, with a zero-finding control on the safe route.
