# Handover — endpoint continuation, 2026-11-18

**Repo:** `https://github.com/G34ts/Nexus-Bounty-Agent`
**Branch:** `main`
**HEAD at handover:** `7949a92` (`feat(parser): null-byte path truncation`)
**Remote state:** `origin/main` is identical to local HEAD.
**Runtime used:** Node `v24.22.1`, npm `11.19.1`, Windows git-bash. `package.json`
requires Node `>=22.5.0` (`node:sqlite` fallback).

This document is for the next endpoint/agent picking up the remaining work
today. Pull first, run the gate, then take the queue in order.

---

## 1. Pull and verify

```bash
git clone https://github.com/G34ts/Nexus-Bounty-Agent.git
cd Nexus-Bounty-Agent
git checkout main
git pull --ff-only origin main
npm install
npm test
```

If the checkout already exists:

```bash
git fetch origin
git checkout main
git pull --ff-only origin main
npm install
npm test
```

Expected: `npm test` exits `0`, zero failures. Do **not** start work on a red
gate; the last known-red state was before `5fe6b17`.

Sanity check the remote hash matches this document:

```bash
git ls-remote origin refs/heads/main
# 7949a928e8fd977ec6a5f603bd1ed6fcd39fbb33  refs/heads/main
```

---

## 2. What shipped today (do not redo)

| Commit | Change |
|---|---|
| `d55edcb` | Coverage ledger: funnel, detector states, report card |
| `5b7a90b` | Evidence contract, applicability, proof mechanisms, planner |
| `54cae63` | PDF coverage, `ctx.control`, bounded auto parameter discovery, UI regression |
| `a9467ec` | QA plan (125 objectives) + CSV |
| `5fe6b17` | Both P0s (scope seed bypass, string redaction) + family/evidence seam |
| `e69a273` | Planner-driven agent loop; asyncRoute on 3 routes; DATA-02/CLI-01 tests; WS cap notice persisted |
| `7b60139` | Two-account roles (BOLA/IDOR identities) in the console |
| `a6c753b` | `unicode-normalization-bypass`, `hpp-parser-differential` |
| `21a8990` | `workflow-step-skip` |
| `16f028c` | `json-duplicate-key` |
| `7949a92` | `null-byte-truncation` |

Library is now **98 templates**; `scripts-test` fires **54/54** with hardened
zero-finding controls for every new verifier.

---

## 3. Remaining queue for today

### 3.1 Single-packet race (next)

**Why:** `race-condition` uses `ctx.burst`, which is concurrent but not a true
HTTP/2 single-packet attack. Do not rename it. Build a separate verifier only
if the transport claim is real.

**Where:**
- `lib/scripts/templates/race-condition.js` — current burst + sequential control
- `lib/scripts/engine.js` — `ctx.burst`, HTTP client
- `tests/lab-server.js` — fixtures
- `tests/burst-test.js` — burst contract

**Approach:**
1. Add an HTTP/2 lab fixture with a one-use token (`/redeem-h2`) and a hardened
   sibling. Node `http2.createSecureServer` with a self-signed cert; the engine
   must accept `insecure` for the lab.
2. Open N streams, send headers and body **without** the final `END_STREAM`
   flag, then release the final frames together.
3. Sequential control must succeed exactly once; a broken endpoint must produce
   zero successes. Only “more than one success from a one-use token” is proof.
4. If the transport cannot be made deterministic, stop and record the negative
   result. A concurrent burst labelled “single-packet” is a false claim.

**Acceptance:** new template fires once on the vulnerable h2 fixture, zero on
the hardened sibling; `npm test` green; no change to `race-condition` semantics.

### 3.2 BFLA method/version matrix

**Why:** roles exist (`lib/scripts/roles.js`, console roles field) and the
single-role checks exist (`http-method-tamper`, `api-version-drift`), but there
is no verifier that proves a low-privilege identity can reach an admin function
through a method or API-version switch.

**Where:**
- `lib/scripts/templates/http-method-tamper.js`
- `lib/scripts/templates/api-version-drift.js`
- `lib/scripts/roles.js`, `lib/scripts/engine.js` (`as` identity)
- `tests/scan-roles-test.js`, `tests/roles-test.js`

**Approach:** one template, three requests:
1. low-priv role on the admin path → denied (control);
2. admin role on the same path → success marker (proves the function is real);
3. low-priv role with method switch (`GET`→`PUT/PATCH/DELETE`) or version
   downgrade (`/v2`→`/v1`) → success marker.

Report only when (1) denies, (2) succeeds, and (3) succeeds. A 403 control body
must not match the WAF signature (`lib/waf-block.js`), or the engine suppresses
the finding; use a neutral validation body in the fixture.

**Acceptance:** lab fixture with both bypass variants and a hardened sibling;
zero findings on the safe route; `scripts-test` case + control.

### 3.3 DATA-05 three-scan diff API fixture

**Why:** the lifecycle history is tested, but no test calls
`/api/scans/:id/diff` across three scans with controlled timestamps.

**Where:** `tests/lifecycle-api-test.js`, `database/db.js`,
`server.js` (`scanDiffFor` / diff route).

**Approach:** temp DB, one target, three scans with distinct `started_at`
values. Simulate: finding A in scan 1, absent in scan 2, present again in scan 3;
finding B added in scan 2 and absent in scan 3. Assert `added`, `resolved`,
`regressed`, and that a resolution from scan 3 does not leak backwards into the
scan 2 diff.

**Acceptance:** one API fixture covering all three buckets and the
no-backwards-leak rule; no real database touched.

### 3.4 Data-blocked, not code

Adaptive ranking still needs **40 labels / 2 classes / 2 contexts / 2 hosts**.
Real DB has 0 reviews / 0 judged. No code change can open this honestly; it needs
human review. Do not fake labels or lower the gate.

---

## 4. Push protocol

```bash
git status --short
npm test
git add -A
git commit -m "feat(...): ..."
git push origin main
git ls-remote origin refs/heads/main
```

Rules:
- Never push with a failing test gate.
- Never force-push `main`.
- If the push is rejected, `git pull --rebase origin main`, rerun `npm test`,
  then push.
- Report the pushed hash and the `git ls-remote` line in the final message.
- Local-only commits are not done; the other endpoint must push.

---

## 5. Traps that cost time today

1. **WAF classifier suppression.** `lib/waf-block.js` treats bodies like
   `{"error":"forbidden"}`, `"blocked"`, `"access denied"` as a block page and
   the engine suppresses the finding — even when the 403 is the application’s
   own authorization answer. Lab fixtures use `400` with a neutral body
   (`{"error":"role not permitted"}`), never the word “forbidden”.
2. **Double-escaped regexes.** Editing lab regexes through layered strings can
   produce `/\\s/` (literal backslash + s) instead of `/\s/`. Verify with
   `node --check` **and** a direct request; a passing syntax check does not mean
   the route behaves.
3. **CRLF checkout.** `patch` on this Windows checkout can inject 2–4 spaces of
   indentation. Prefer exact-string replacement; always `node --check`.
4. **Lab only.** QA and fixtures bind `127.0.0.1` / `.invalid`; never point them
   at public domains or the operator’s real `database/nexus.db`. Use throwaway
   DB/log paths.
5. **No OpenAPI.** The operator explicitly excluded OpenAPI ingestion from this
   queue. Do not reintroduce it as “open”.
6. **No fake evidence.** Every new verifier needs a vulnerable fixture, a
   hardened sibling, and a zero-finding control. A template that cannot say
   “not vulnerable” is not finished.

---

## 6. File map for the next verifier

```
lib/scripts/templates/<name>.js     template contract (id, params, run, finding)
lib/scripts/registry.js             auto-loads templates/
lib/scripts/engine.js               ctx.http, ctx.burst, ctx.control, evidence
lib/waf-block.js                    block classifier (status is not a signal)
tests/lab-server.js                 deliberately vulnerable + hardened routes
tests/scripts-test.js               CASES + clean-negative controls
docs/research-intake.md             promotion gates for new classes
```

Definition of done for every queue item: code + vulnerable fixture + hardened
control + test assertions + `npm test` green + commit + push + remote hash
verified.