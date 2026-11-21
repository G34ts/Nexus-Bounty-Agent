# Handoff — control discipline, real parameter discovery, earned controls (2026-11-21)

**Branch:** `main` · **Gate:** `npm test` EXIT=0 · **105 suites · 2,173 assertions · 0 failures**
**Prover:** `npm run prove` EXIT=0 · 230/232 payloads · chromium 24/25 XSS executed

Three items from `docs/EVALUATION-2026-11-21.md`, each traced to a measured root
cause first. Two of the three turned out to be a different defect than the
evaluation described — both corrections are recorded below, because acting on the
original diagnosis would have produced a green gate and no fix.

---

## 1. #4 — parameterised-endpoint discovery

**Evaluation said:** "3,571 crawled URLs → 3 with a parameter; add parameter
discovery."

**Measured root cause:** discovery existed and *never ran*. The auto-mine block
lived in `lib/probe-stage.js`, which `server.js` calls only when
`options.activeProbe === true` — off by default. On the two real scans in the
database the events table contains no `parameter discovery` line at all, while a
sibling scan shows `injectable surface · 30 point(s)` from the *browser harvest*
path. The ranked list stayed at whatever the crawler happened to link.

**Fix:** the pass was extracted to `paramMine.surface()` (one implementation,
`lib/param-mine.js`) and wired into the endpoint-ranking step in `server.js`,
which runs on every scan regardless of options. `probe-stage.js` now delegates
instead of keeping its own copy.

Two further defects were found while verifying it:

- **Header-only signals were invisible.** `classify()` compared status and body
  only. A redirect-shaped parameter answers `302` with a **zero-byte body**, so
  `/redirect?next=X` was indistinguishable from `/redirect` — the entire
  `redirect` candidate group was structurally undetectable. `classify()` now
  reads `Location`, and both callers pass it.
- **Only the first discovered name was fed back.** `u.searchParams.set(row.names[0], '1')`
  meant a redirect-shaped name hid the id-shaped surface behind it. `surface()`
  now returns one additive URL per discovered name.

**Verified on the real lab** (not a fixture table): `/redirect` → `next`,
`/sqli` → `id`, `/lfi` → `file`. Those keyed names are deliberately *not* the
ones a seed table guesses, which is the whole point. 45 unit assertions.

## 2. #2 — the 6 stale proof leads

**Evaluation said:** "0 of 6 `ctx.control` coverage."

**Measured root cause — the opposite.** All 6 experiments already carried
`control_ref: control:header-absence-reproduces`. Their `detector_version` is
`nexus/0.7.3` because all 75 experiments in the database predate the provenance
commit; staleness was purely a legacy stamp, and re-running is the correct
remedy for all 6.

Looking at *why* they read as suspects found the real defect: both templates
called `ctx.control()` **before** the repeat request that earns it.

```js
const again = await ctx.http(ctx.params.path);
if (typeof ctx.control === 'function') ctx.control('control:header-absence-reproduces'); // stamped first
if (again.ok) { /* ...then checked */ }
```

So a claim whose reproducibility was never established still carried a passing
control ref — a control that certified nothing. Both templates now record the
control only after the second observation agrees, and a failed repeat request
emits the lead as `likely` with **no** control ref, which the proof gate turns
into a manual-confirmation candidate rather than a verified claim.

`GET /api/proof/stale` now also reports `has_control` and a `reason`, so the
queue distinguishes "re-run to re-stamp" from "a re-run will not strengthen
this".

## 3. #5 — controls on the templates lacking one

**Evaluation said:** "top 20 templates."

**Measured:** 55 file-backed templates lacked one (24/79 → 30%). The 20
highest-severity were done; the count now stands at **42/79**, and a source-level
assertion pins it (`every Critical template names its control` 9/9, `at least
half the registry names a control` 42/79).

Several templates already *ran* the right control and never named it — a null
`control_ref` on evidence that existed. Others needed a real one:

| template | control added |
|---|---|
| `jwt-none`, `jwt-kid` | a random-secret token must be rejected, or the claim is "no signature check" (broader) |
| `jwt-weak-secret` | what the **original** token gets from the same path — escalation vs a public route |
| `cache-poisoning`, `cache-deception` | a real MISS→HIT transition; a byte-equal pair with no cache header proves nothing |
| `prototype-pollution` | the benign body must carry no marker, and a pure echo is not a merge |
| `prototype-pollution` regex | `"polluted"` matched the word in `"polluted":false` — it now requires `true` |
| `oauth-redirect` | the registered uri must still be honoured and must not point at the attacker host |
| `basket-idor`, `graphql-bola` | a fabricated id must be rejected, or it is a catch-all router |
| `reset-poisoning` | the same request without the forwarding header must not carry the host in a URL position |
| `nextjs-middleware-bypass`, `nosql-operator-injection`, `exposed-env-file`, `sensitive-path-probe`, `exposed-debug-endpoints` | named the control they already ran |

### A suppression bug found by these controls

Adding the `jwt-weak-secret` control exposed a defect in `lib/waf-block.js`:
`{"error":"forbidden"}` — the most common JSON body for a protected route — was
classified as a WAF block. The engine taints a run whose baseline looks blocked
and drops every finding from it, so a genuine escalation whose *control* request
returned 403 was silently discarded.

```
before: isBlocked({status:403, body:'{"error":"forbidden"}'}) === true   // wrong
after:  false                                                            // an app denial
```

`"blocked"` in a JSON body still fires, as do the CDN headers and challenge
pages; `forbidden`/`access_denied` as an *error string* no longer do. Both
directions are pinned (5 block cases, 3 clean) in `tests/waf-block-test.js`.

### A test asserting an unsound claim

The same control turned `tests/script-additions-test.js` red, and it was right
to: its fixture answered `200` to *every* request at `/api/me`, so "the forged
token is accepted" and "the original token is accepted" were indistinguishable.
The fixture now has `/api/admin-only`, which verifies the signature and the role,
and the test asserts the escalation it claims to prove.

---

## Files

```
lib/param-mine.js                       surface() extracted; Location-aware classify; all names fed back
lib/probe-stage.js                      delegates to surface() instead of a second copy
server.js                               discovery wired into ranking on every scan; stale queue gains has_control/reason
lib/scripts/templates/*.js              20 templates: controls added or named
lib/scripts/templates/security-headers.js  control earned, not stamped
lib/scripts/templates/clickjacking.js      control earned, not stamped
lib/waf-block.js                        {"error":"forbidden"} is not a WAF block
tests/param-mine-test.js                +18 assertions (surface, Location, caps)
tests/proof-contract-test.js            +17 assertions (earned control, clean answers, per-template FP guards)
tests/waf-block-test.js                 +2 clean cases pinning the suppression fix
tests/scripts-test.js                   +2 assertions pinning control coverage
tests/script-additions-test.js          role-enforcing fixture + a stronger JWT assertion
tests/provenance-repro-test.js          +2 assertions on has_control/reason
README.md                               gate count corrected (was 1,944/104)
```

## Verified, not assumed

- Lab E2E for the discovery: `mined next,id,file | 3 additive URL(s)`.
- Control-earned contract: earned / unproven / flaky, for both header templates.
- FP direction: five clean shapes across five templates, zero findings each.
- Classifier both directions: 5 block signatures, 3 clean bodies.
- Full gate and prover re-run after every edit that touched a live template.

## Still open (unchanged, and honestly out of scope here)

- The 6 stale leads need a re-run against a live authorised host; this install's
  `config/scope-targets.json` is empty, so nothing was contacted.
- 35 file-backed templates still lack a control (42/79 have one). The Critical
  set is complete and the floor is now asserted.
- The two new endpoints (`/api/proof/stale`, `/repro`) remain API-only.
- 4 `failed` scans still carry `unknown` with `"no diagnosis or stderr recorded"`.
