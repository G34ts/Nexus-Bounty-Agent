# Handoff — P0-B and P1 complete

**Continues:** `docs/HANDOFF-2026-11-18-continue.md`
**Branch:** `main` · **HEAD:** `322ef44` · remote verified in sync
**Gate:** `npm test` EXIT=0 · **94 suites · 1,722 assertions · 0 failures**

Every item in the previous handoff's P0-B and P1 queues is closed. P0-A remains
**data-blocked on this endpoint** — see §1.

---

## 1. Read this first: the two machines have different databases

The previous handoff's numbers describe the **office** DB. This endpoint has an
older one. Measured, not assumed:

| | handoff (office) | here |
|---|---:|---:|
| findings | 175 | **28** |
| reviews | 175 | **0** |
| experiments | 1,877 | **0** |
| labels | 20/40 | **0** |
| last scan | — | **2026-11-15** |

The lead IDs it names (#87, #173, #174, #146 …) **do not exist here** — findings
run 1–28. So **P0-A (Proof Lab on those 16 leads) cannot be run on this machine.**
It needs the office DB, or those scans re-run locally.

The code is current; only the data is behind. Do not "fix" the label gate.

---

## 2. P0-B — control coverage 2/20 → 20/20

All twenty priority verifiers now call `ctx.control()`, so their experiments
carry a `control_ref` instead of forcing `manual-confirmation`. 24 of 79
templates overall.

Each control is the specific thing that could make **that** class a false
positive. Several were real proof defects, not missing paperwork:

| template | defect | fix |
|---|---|---|
| `cmd-injection` | claimed "a reflected marker proves the shell parsed it" — `echo PING <host>` prints the host, so a bare marker reflects too | prove by **computation**: two random factors, response must carry their product (absent from the request), baseline confirms it is not already on the page |
| `ssti` | fixed `1337*7 → 9359`, which is page furniture (a price, an order id) | random factors + baseline absence; added smarty/velocity |
| `host-header-injection` | reported any reflection; a debug page echoes every header | canary must reach a **URL position** (href/src/action or absolute URL) or `Location` |
| `tls-certificate-audit` | `subjectaltname.includes(host)` — wrong both ways: a valid `*.example.com` was flagged, `notexample.com` passed for `example.com` | parse DNS entries, match exact-or-one-wildcard-label; `tests/tls-san-test.js` pins 10 cases |
| `api-auth-missing` | compared authed vs anon without checking an identity existed — with no credential both requests are identical | records `identityConfigured`; without one, requires account fields in the body and downgrades to `likely` |
| `request-smuggling` | timing baseline but no control for a generally slow endpoint | well-framed request with the same body must be fast |
| `exposed-files` | any 200 counted; an SPA answers 200 to `/.env` | fabricated-path shell comparison |
| `xxe` | marker presence only | same document **without** the entity declaration must not return the file |
| `sqli-error` | any DB error counted | benign value must produce no error (a broken app is not SQLi) |
| `open-redirect` | any off-host 302 counted | same-host value must stay on host |
| `default-creds` | success heuristic with no control | a nonsense pair must be refused first |
| `clickjacking`, `security-headers` | single-response observation | absence must **reproduce**; only stable gaps reported |
| `lfi-traversal` | marker presence only | markers must be absent from the baseline |
| `idor-numeric`, `nosql-injection`, `rate-limit-login` | already had correct controls, never recorded them | `ctx.control()` added |

---

## 3. P1 — all four items

### P1-1 scan-failure reasons + retry gate (`631b1e9`)

`lib/scan-failure.js` classifies a run from evidence it already records into 10
codes plus `unknown`, each with a remedy and a retryable verdict.

- **`unknown` stays unknown.** A wrong reason is worse than an absent one.
- **retryable follows the cause.** A missing binary fails identically forever.

`GET /api/scans/failures` → reason table + per-scan verdict.
`POST /api/scans/:id/retry` → 409 `PERMANENT_FAILURE` with the remedy for a
permanent cause; `force:true` overrides and is audited. Reuses `startScan`, so a
retry obeys the same scope guard and budget as a first run.

Scans view: "Why runs failed" card with reason chips, remedy, evidence, and a
Retry button **only** on retryable rows. Browser-verified against a seeded DB and
vision-checked for clipping.

Measured on the real DB: 11 failed/killed → 7 killed, 1 timeout, 3 unknown (those
three genuinely recorded no diagnosis).

### P1-2 batch undo + keyboard triage (`322ef44`)

The batch route recorded only what it changed, so a bulk refute was irreversible.
It now captures a per-row `before` snapshot and returns a `batchId`;
`POST /api/findings/proof/batch/:id/undo` restores from it.

**The undo skips any row whose assessment has moved since the batch.** Undoing an
old action must not erase a newer decision — asserted explicitly.

Keyboard: `j`/`k` cursor, `x` select, `Enter` open, `v`/`r`/`u` verdict. Ignored
while a text field has focus, scoped to the proof view.

### P1-3 withheld-candidates appendix (`322ef44`)

`GET /api/scans/:id/candidates.md` — every non-reportable row with its reason
(unreviewed / inconclusive / refuted / confirmed-but-excluded) and separate
reportable/withheld counts. An empty report no longer implies "clean".

**Separate export by design.** The writeup still carries only verified+eligible
rows; the test asserts candidates never leak into it.

### P1-4 demotion override (`322ef44`)

`includeDemoted` was accepted by the server and honoured by the stage but **no UI
sent it** — a dead option. Added the checkbox, wired the payload and preset
restore, and the stage now audits `precision.demotion` /
`precision.demotion.override` with the affected detector ids.

---

## 4. What is genuinely left

1. **P0-A: human review.** Still the bottleneck. 0 reviews on this DB, 39 proven
   attempts with no verdict on the office one. Nothing downstream moves without
   it, and no code change can produce it honestly.
2. **The remaining 55 templates without a control.** The 20 highest-value ones
   are done; the rest are lower-value recon checks.
3. **Nuclei ingest `control_ref: null`.** By design — a template match has no
   control request. Needs a template contract, not a fabricated ref.
4. **Phase E (browser egress)** for fingerprinting WAFs. Not started.
5. **WAF ladder.** The F5/Imperva exports are processed and remain a strategy
   prior; still not consulted by a scan, deliberately.

---

## 5. Traps confirmed again this round

1. **Adding a lab route can break an unrelated suite.** The evolve e2e run has a
   fixed 520-request budget tuned to the lab's surface; one extra discovered path
   starved the SSTI and SSRF probes. Use an **existing** route for a new negative
   control (`/xss` echoes `q` and never touches a shell). Bisected to confirm.
2. **A negative control that never reaches the code under test is not a control.**
   The first hardened-version BFLA case passed by taking an early exit.
3. **`\r\n` inside a `patch` string becomes a real newline** and breaks a regex or
   a string literal. Two files needed a Python follow-up fix. Always `node --check`.
4. **Invented APIs.** I called `startScanForTarget()` and
   `store.setProofAssessment()` — neither exists. The real contracts are
   `startScan` (returns `{scanId,status}`, **throws** on refusal) and
   `store.setReview` (validates an enum, no "clear" path).
5. **Fixture stream must match the real writer.** `q.operatorDiagnoses` reads
   `stream='operator'`; writing `'stdout'` made every diagnosis invisible and the
   route honestly returned `unknown`.
6. **`grep -c FAIL` counts PASS lines** whose detail contains
   `PERMANENT_FAILURE`. Read the actual lines before believing a count.
7. **A derived artifact can fail the gate on a clean pull.** `npm run kb:cves`
   then `npm run cve:catalog`. Rebuild before debugging.

---

## 6. Files touched

```
lib/scan-failure.js                      NEW  failure classification + retry verdict
lib/scripts/templates/*.js               MOD  16 verifiers (controls + proof fixes)
lib/library-stage.js                     MOD  demotion audit
server.js                                MOD  failures/retry/candidates/undo routes
public/{app.js,app.css,index.html}       MOD  failure card, undo bar, keys, 2 buttons
tests/tls-san-test.js                    NEW  14 assertions
tests/scan-failure-test.js               NEW  29 assertions
tests/candidates-export-test.js          NEW  16 assertions
tests/batch-undo-test.js                 NEW  20 assertions
tests/{scripts,precision}-test.js        MOD  +5 cmd/ssti, +8 wiring
tests/lab-server.js                      MOD  shell arithmetic ($(( )), expr)
package.json                             MOD  94 test targets
```
