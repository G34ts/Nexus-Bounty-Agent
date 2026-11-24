# Handover — queue cleared, 2026-11-18 (continuation)

**Continues:** `docs/HANDOFF-2026-11-18-endpoint-continuation.md`
**Branch:** `main` · **Gate:** `npm test` EXIT=0, 86 targets, 1683 assertions, 0 failures

The previous handover's remaining queue is closed. This note records what shipped,
what the measurement actually showed, and what is genuinely left.

---

## 1. Gate repair before any queue work

The gate came up **red** on a clean pull:

```
FAIL  manifest record count is honest -> index lines 405809 vs manifest 406610
```

Not a code defect. The committed `config/kb/cves.json` declared 406,610 records while
the local `config/.cache/cve-index.jsonl` held 405,809 — a stale derived artifact, exactly
the failure mode a fresh clone reproduces. Resolved by rebuilding, not by editing the
assertion:

```bash
npm run kb:cves       # NVD published newer feeds; 408,390 rows, 19,177 rejected dropped
npm run cve:catalog   # 408,390 catalogued · 145,670 testable · 18 families
```

The corpus is now 408,390 CVEs (was 406,610) and KEV 1,781. Both artifacts stay gitignored.

**Lesson for the next endpoint:** a red `kb-test` on a fresh checkout is almost always the
derived index, not the builder. Rebuild first; only then look for a real bug.

---

## 2. Queue item 3.2 — BFLA method/version matrix (done)

New template `lib/scripts/templates/bfla-method-version.js`.

**The three-leg rule.** A finding requires all of:

1. the low-privilege identity is **denied** on the plain request;
2. an **admin** identity **succeeds** on the same path (proves the function is real);
3. the low-privilege identity **succeeds** after a method switch or a version downgrade.

Any two of the three is a different, usually harmless, observation — and the template says
which leg failed in its log rather than staying silent:

| outcome | log line |
|---|---|
| low role already succeeds on GET | "horizontal/vertical access on the plain request, not a method bypass" |
| admin also denied | "not an admin function or the admin identity is not entitled" |
| denial body == admin body | "no privilege boundary was demonstrated" |
| <2 identities configured | refuses to run |

A `2xx` alone is not accepted: the bypass response must also **differ from the denial body**,
so a framework that answers 200 to every verb with an empty body cannot pass.

**Lab fixtures** (`tests/lab-server.js`):
- `/admin/users` — role gate on `GET` only; `PUT/PATCH/DELETE/POST` reach the handler.
- `/api/v1/admin/users` — pre-authorization handler; `/api/v2/...` correctly gated.
- `/hardened/admin/users` — role checked on **every** verb.
- `/api/v1/hardened/admin/users` and `/api/v2/hardened/admin/users` — older and newer
  versions both exist and both refuse.

Denial bodies are `400 {"error":"role not permitted"}` — deliberately **not** the word
"forbidden", because `lib/waf-block.js` classifies that as a block page and would suppress
the finding.

**Five assertions**, including both negative controls. One caught a real flaw in my own
test: the first hardened-version case hit a path with no `/v2/` segment, so it passed by
never reaching leg 3b. Rebuilt so the downgrade reaches a **real but gated** route and the
test asserts the `400` it actually receives — a 404 would have proved only that the route
was absent.

---

## 3. Queue item 3.3 — three-scan diff (done)

Added to `tests/lifecycle-api-test.js`. Three scans with controlled timestamps and a
dedicated throwaway target.

Fingerprints:
- **A** — in s1, absent s2, back in s3 → **regressed** at s3
- **B** — absent s1, added s2, absent s3 → **resolved** at s3
- **C** — in all three → **persistent**

Asserted: the three buckets individually, that a resolution timestamped *after* a scan does
not leak backwards into that scan's diff, and that a fingerprint absent from the baseline is
not reported as "resolved" over a wide window (it never existed there).

**Two mistakes in my own fixtures, both caught by the assertions:**

1. I first deleted the shared target's findings to isolate the buckets — which broke the
   later `GET /api/findings/:id` shape check. Fixed with a dedicated target. Cross-test
   contamination is exactly what this suite exists to catch.
2. I asserted A was "resolved" over s3-vs-s1; it is present in **both**, so it is
   persistent. Corrected the assertion to match the state machine rather than the state
   machine to match my expectation.

Suite: **54 passed, 0 failed**.

---

## 4. Queue item 3.1 — single-packet race (done, claim proven)

This was the item with a **transport claim** attached, so it was built in three layers.

### 4.1 A real HTTP/2 fixture

`tests/lab-h2-server.js` + `tests/fixtures/lab-h2-{cert,key}.pem` (self-signed, 10y,
`CN=127.0.0.1` with `subjectAltName=IP:127.0.0.1,DNS:localhost`).

```
POST /redeem-h2        vulnerable: read -> await 40ms -> write
POST /redeem-h2-safe   hardened:  compare-and-set, no await between read and write
GET  /state/:code      readback: commits + uses
GET  /health           protocol confirmation
```

Generated with:

```bash
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout tests/fixtures/lab-h2-key.pem -out tests/fixtures/lab-h2-cert.pem \
  -days 3650 -subj "/CN=127.0.0.1" \
  -addext "subjectAltName=IP:127.0.0.1,DNS:localhost"
```

### 4.2 The transport itself

`lib/scripts/h2.js` — `singlePacket(requests, opts)`:

1. one `http2.connect`;
2. open N streams with `endStream: false`, write each body, **do not** end;
3. one synchronous `for` loop calling `end()` on every stream, no `await` between calls;
4. collect.

Honest limitation documented in the file: Node exposes no explicit handle for the
`END_STREAM` flag, so "one packet" here means *one synchronous release pass on one
connection*, not a hand-built TCP segment. On HTTP/1.1 the equivalent is a last-byte sync
over N sockets — genuinely tighter than `Promise.all`, still N connections.

### 4.3 What the measurement actually showed

```
PASS  the lab speaks HTTP/2                                        200 {"ok":true,"protocol":"h2"}
PASS  sequential use of a one-use token commits exactly once       200/409
PASS  every stream got an answer                                   20/20
PASS  a single-packet release commits more than once               20 successes of 20
PASS  the readback agrees the token was consumed more than once    commits=20 uses=20
PASS  the hardened handler commits exactly once                    1 of 20
PASS  a serial client cannot trigger the race                      200/409/409/409/409
```

**The claim holds on this machine**: 20/20 commits against the vulnerable handler, 1/20
against the atomic one, 1/5 from a serial client. The serial control is the important one —
without it, a broken fixture would produce the same "20/20" and prove nothing.

### 4.4 The template

`lib/scripts/templates/race-single-packet.js` — deliberately **not** a rename of
`race-condition`:

- refuses an `http://` target outright ("no h2 path, not falling back to a labelled burst");
- control 1: one-use value commits exactly once;
- control 2: same value twice sequentially — if both succeed, the endpoint has no one-use
  semantics and the template stops;
- readback **before** and **after**; `confirmed` requires the commit count to rise by more
  than one;
- readback present but unchanged → **refuses to report**, because the 2xx count overstated
  what committed;
- no readback → `likely`, a lead, never `confirmed`.

Four template assertions, including the unverified-commit and plain-http refusals.

Registered as `node tests/h2-race-test.js` appended to `scripts.test` (86 targets).
**11 passed, 0 failed.** `race-condition` semantics untouched.

---

## 5. Queue item 3.4 — still data-blocked, unchanged

Adaptive ranking needs **40 labels / 2 classes / 2 contexts / 2 hosts**. The real DB still
has **0 reviews / 0 judged**. No code change opens this honestly. Do not fake labels or
lower the gate.

`proven = 39` attempts still carry **no human verdict**. The bottleneck is review, not
detection volume.

---

## 6. What is genuinely left

Ordered by value, with the reason:

1. **Human review of the 39 proven attempts.** Nothing downstream moves without it. This is
   a sitting-at-the-console task, not a coding task.
2. **Wire the review queue into a session habit** — the queue page and drawer controls exist
   (`9fa4f51`, `2715240`); they are unused on this DB.
3. **Nuclei ingest coverage** — a template match has no control request by design, so those
   rows honestly record `control_ref: null`. Reducing that gap needs a template contract,
   not a fabricated ref.
4. **Phase E (browser egress)** for fingerprinting WAFs — unchanged, still not started, and
   still the only answer to Cloudflare bot management / DataDome.
5. **WAF ladder** — the operator-supplied F5/Imperva exports are processed and remain a
   strategy prior. Still not consulted by a scan, by design, until the proof and review
   layers are in use.

---

## 7. Traps confirmed again this round

1. **A derived artifact can fail the gate on a clean pull.** `npm run kb:cves` +
   `npm run cve:catalog`. Rebuild before debugging.
2. **`taskkill //F //PID` fails in this shell** ("Invalid argument/option - '//F'"). Use
   `taskkill /F /PID <pid>`. Find the pid with
   `netstat -ano | grep ":<port>" | grep LISTENING`.
3. **A stale lab server silently fails the next suite** with `EADDRINUSE`. The h2 fixture
   binds 8141; kill it before rerunning after a crashed run.
4. **Deleting shared fixture rows breaks later assertions.** Use a dedicated target, as the
   three-scan block now does.
5. **A negative control that never reaches the code under test is not a control.** The first
   hardened-version case passed by taking an early exit; the assertion had to check *how*
   the refusal happened, not just that it did.
6. **`patch` still injects indentation drift** on this CRLF checkout. Always `node --check`
   after an edit — two of this round's edits needed a follow-up fix for a dropped brace.

---

## 8. Files touched

```
lib/scripts/h2.js                              NEW  HTTP/2 single-packet transport
lib/scripts/templates/race-single-packet.js    NEW  race template (readback-proven)
lib/scripts/templates/bfla-method-version.js   NEW  BFLA three-leg template
tests/lab-h2-server.js                         NEW  real TLS/h2 fixture
tests/fixtures/lab-h2-{cert,key}.pem           NEW  self-signed lab cert
tests/h2-race-test.js                          NEW  11 assertions
tests/lab-server.js                            MOD  BFLA fixtures (vulnerable + hardened)
tests/scripts-test.js                          MOD  5 BFLA assertions
tests/lifecycle-api-test.js                    MOD  three-scan diff block
package.json                                   MOD  h2-race-test appended (86 targets)
config/kb/cves.json, kev.json                  REBUILT 408,390 CVEs · 1,781 KEV
```