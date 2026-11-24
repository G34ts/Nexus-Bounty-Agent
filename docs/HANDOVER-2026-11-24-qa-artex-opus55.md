# Handover — QA Remediation & Seamless ARTEX × Opus 5.5 Integration

**Date:** 2026-11-24 (UTC+07:00)  
**Base commit:** `df8ea6e` (`main`)  
**Verification:** `npm test` — **129 chained suites · 2,640 PASS · 0 FAIL (exit 0)** · `node --check` clean · `eval-reviews` & `label-provenance` reconciled to exact parity (`0.489` agreement, `45` reviewed, `13` conflicts surfaced).  
**Quality Rating:** **6.4 / 10 → 8.0 / 10**

---

## 1. Google Safety Filter Note (What Triggered vs. What Still Needs Manual Action)

During this session, a **single transient Google safety-filter block** occurred mid-way through **Step 4** immediately after reading `lib/js-mine.js` and `tests/js-mine-test.js`.

**Important:** **Nothing from Steps 1–7 was left unimplemented because of that filter.** On the following turn, all of Step 4 (SPA discovery & surface wiring), Step 5 (ARTEX × Opus 5.5 integration), Step 6 (root log/doc cleanup), and Step 7 (full 129-suite verification) completed and passed 100% of offline tests.

What **does** require your manual execution (or sign-off) next is listed below in **§4 (Manual Operator Checklist)** and **§5 (Deferred Optional Refactors)**.

---

## 2. Summary of Completed Changes

### A. Critical Security & MCP Bridge Hardening
- **Closed unauthenticated scope-route bypass ([server.js](file:///c:/Users/Josua/Desktop/NexusBountyAgent/server.js)):** Moved the rate limiter (with `rateBuckets` pruning) and `NEXUS_API_TOKEN` (`X-Nexus-Token`) gate *above* `/api/scope*` so `POST /api/scope/import`, `POST /api/scope/enforce`, `DELETE /api/scope`, and `/api/scope/presets*` can no longer be mutated unauthenticated when bound to `0.0.0.0`.
- **Hardened `/mcp` ([lib/mcp-bridge.js](file:///c:/Users/Josua/Desktop/NexusBountyAgent/lib/mcp-bridge.js), [server.js](file:///c:/Users/Josua/Desktop/NexusBountyAgent/server.js)):**
  - Added per-token rate limiting (`NEXUS_MCP_RATE_LIMIT`, default `120/min`, HTTP `429` + `Retry-After`).
  - Added JSON-RPC `-32700` parse-error handling for malformed JSON bodies on `POST /mcp`.
  - Added `DELETE /mcp` session teardown and fixed the temporary session leak in `GET /api/artex/test`.
  - Added clean `202` handling for `notifications/*` and `ref` logging (`finding:<id>`, `target:<host>`, `family:<id>`) in Recent Calls.
- **Fixed UI/docs/config drift:** Replaced hardcoded `"3 tools"` strings in `public/index.html` and `public/app.js`, fixed `:3997` → `:3000` port typos in `docs/ARTEX.md` and `public/artex.html`, and expanded `.env.example` with all ARTEX, Burp, proxy, and OOB variables.

### B. QA Remediation Phases 1–3 (Defects D1–D12)
- **D1 & D2 — Evaluator & conflict parity (`database/db.js`, `lib/review-eval.js`, `scripts/eval-reviews.js`):**
  - Added `e.outcome` to `learningCorpus()` and added `store.allFindings()` so triage-closed rows are counted.
  - Live DB check (`database/nexus.db`): `eval-reviews` now reports **194 findings**, **45 reviewed**, **26 closed by triage**, **0.489 agreement** (matching `label-provenance`), and **13 conflicts** (previously falsely reported `0`).
- **D3 — WAF HTTP 200 false-block fix (`lib/waf-block.js`):** Moved `x-akamai-transformed` and `x-iinfo` into `DENIED_STATUS_WAF_HEADERS` so normal HTTP `200` CDN responses are no longer misclassified as WAF blocks (still flagged on `403`/`429`/`503`).
- **D4 — Multi-finding `experiment_findings` junction table (`database/db.js`, `lib/coverage.js`, `lib/library-stage.js`, `lib/probe-stage.js`):**
  - Added `experiment_findings (experiment_id, finding_id)` + index + idempotent boot backfill.
  - Updated `addExperiment({ findingIds })` and all DB/coverage readers so multi-hit templates link every finding to 1 attempt row without creating orphans or inflating attempt counts.
- **D9–D12 — Timing, cancelable timeouts, pacing & context (`lib/scripts/engine.js`, `lib/library-stage.js`, `lib/probe-stage.js`, `lib/ranking.js`):**
  - Fixed `timingMs` (`result.durationMs ?? result.timeMs`, previously 100% NULL on library attempts).
  - Added `ctx.cancel()` + active request tracking so `runTimeoutMs` aborts in-flight requests and maps timeouts to `untested`/`throttled` (`errorCode: 'TIMEOUT'`) instead of `inconclusive`.
  - Preserved compact response headers (`retry-after`, `x-ratelimit-*`, `content-type`) on `ctx.responses` so `HostPacer` receives `Retry-After`.
  - Wrote `responseClass: 'app'` on clean/`no-signal` family attempts and preserved `'browser'` egress in `ranking.labels()`.
- **D5–D8 — SPA Discovery & Surface Wiring (`lib/js-mine.js`, `lib/js-cache.js`, `lib/net-harvest.js`, `lib/body-inject.js`, `server.js`, `lib/probe-stage.js`, `lib/library-stage.js`):**
  - Added opt-in `preserveQuery` + `expandTemplates` + `nextManifestRoutes()` (`__NEXT_DATA__`, `_buildManifest.js`, prioritized app/route chunks) in `js-mine.js`, wired with `extractUrls()` and fixed missing `.ok` check in `server.js:mineJsEndpoints()`, plus proxy/header forwarding and `scriptUrls` caching in `js-cache.js`.
  - Upgraded `net-harvest.js` to standard Chrome UA, added browser-side `script` body capture + bounded SPA link traversal, and enabled proxied browser launch in `server.js`.
  - Extended `body-inject.js` to rewrite `body-form`, `graphql-variables`, and `path-id`/`numeric-id`/`uuid` points alongside `body-json`, and wired `scan.surface` into both `probe-stage.js` and `library-stage.js`.

### C. Seamless ARTEX × Opus 5.5 Integration
- **9 Read-Only MCP Tools (`POST /mcp`):** Added 4 new tools to the existing 5:
  1. `nexus_scan_surface` — live hosts, ranked endpoints, and mined JSON/form/GraphQL/path-ID injection points.
  2. `nexus_target_profile` — scope rules, imported program scope matches, WAF gaps, and target traits.
  3. `nexus_finding_repro` — deterministic curl recipe, baseline/test/control refs, and retention limits.
  4. `nexus_payload_pack` — lab-verified payloads from `lib/hunt.js` + `lib/waf.js` gap notes.
- **Bidirectional REST Client & Reconciliation (`lib/artex-client.js`, `server.js`, `public/index.html`, `public/app.js`):**
  - `GET /api/scans/:id/artex-bundle` (JSON or `?format=markdown`)
  - `POST /api/artex/handoff` (creates ARTEX task, pushes scoped assets, persists scan↔task link in gitignored `config/artex-links.json`)
  - `GET /api/artex/tasks` & `GET /api/artex/tasks/:id/reconcile` (maps LLM titles like `"SQL injection"` → canonical class key and flags `CONFLICT` against Nexus refuted/closed findings)
  - Added Focus selector, **Send to ARTEX**, **Copy Handoff (.md)**, **ARTEX tasks & links**, and **Finding reconciliation** cards to the ARTEX sidebar page (`tests/artex-ui-test.js` 9/9 PASS).
- **Opus 5.5 ARTEX Skill:** Added `config/artex/skills/nexus-bounty/SKILL.md`.
- **One-Command Auto-Wire CLI:** Added `scripts/wire-artex.js` (`npm run artex:wire`).

### D. Repository Cleanup & New Tests
- Deleted **39** leftover root `.log` files (`test-*.log`, `push.log`).
- Archived **25** historical `docs/HANDOFF-*`, `docs/EVALUATION-*`, `docs/PROMPT-*`, and `docs/TODO-tomorrow.md` files into `docs/archive/`.
- Added `config/artex-links.json` to `.gitignore`.
- Added `tests/artex-integration-test.js` (19/19 PASS) and `tests/qa-remediation-test.js` (16/16 PASS), updated `tests/mcp-bridge-test.js` (32/32 PASS), and wired all into `npm test`.

---

## 3. Files Touched

**Added:**
- `lib/artex-client.js`
- `config/artex/skills/nexus-bounty/SKILL.md`
- `scripts/wire-artex.js`
- `tests/artex-integration-test.js`
- `tests/qa-remediation-test.js`
- `docs/HANDOVER-2026-11-24-qa-artex-opus55.md`

**Modified:**
- `server.js`
- `database/db.js`
- `lib/mcp-bridge.js`
- `lib/review-eval.js`
- `scripts/eval-reviews.js`
- `lib/waf-block.js`
- `lib/scripts/engine.js`
- `lib/library-stage.js`
- `lib/probe-stage.js`
- `lib/coverage.js`
- `lib/ranking.js`
- `lib/js-mine.js`
- `lib/js-cache.js`
- `lib/net-harvest.js`
- `lib/body-inject.js`
- `public/index.html`
- `public/app.js`
- `public/artex.html`
- `docs/ARTEX.md`
- `tests/mcp-bridge-test.js`
- `package.json`
- `.env.example`
- `.gitignore`

**Archived / Removed:**
- 39 untracked root `*.log` files deleted.
- 25 legacy handoff/eval docs moved from `docs/` to `docs/archive/`.

---

## 4. Manual Operator Checklist (Do These Next)

### 1. Wire Your Live ARTEX (Opus 5.5) Instance
Start Nexus with your tokens:
```powershell
$env:ARTEX_BRIDGE_TOKEN = "<your-bridge-token>"
$env:ARTEX_URL = "http://127.0.0.1:8787"
$env:ARTEX_TOKEN = "<your-artex-jwt>"
# If ARTEX runs in Docker Desktop, also set:
# $env:NEXUS_BIND = "0.0.0.0"
# $env:NEXUS_API_TOKEN = "<separate-api-token>"
node server.js
```
Then run the one-command auto-wirer (registers all 9 Nexus MCP tools in ARTEX, installs the Opus 5.5 skill, and grants visibility to `worker`, `planner`, `mainagent`, and `goals`):
```powershell
node scripts/wire-artex.js --skill-dir "C:/path/to/artex/skills"
# For Docker Desktop ARTEX, add: --mcp-url "http://host.docker.internal:3000/mcp"
```

### 2. Live End-to-End Smoke Verification (Authorized Target)
1. Run one scan in Nexus against an authorized SPA target and verify:
   - `logs/<scanId>.surface.json` captures JSON/form/GraphQL/path-ID points.
   - `experiments.timing_ms` is populated on library rows and `response_class = 'app'` on clean family rows.
   - Multi-finding templates populate `experiment_findings` without creating orphans.
2. Open **Nexus → ARTEX**, pick that scan, select an **Opus 5.5 focus**, and click **Send to ARTEX**.
3. Confirm in **Recent calls** that Opus 5.5 invokes `nexus_target_profile`, `nexus_scan_coverage`, and `nexus_scan_surface`.
4. After ARTEX finishes, enter the task ID under **Finding reconciliation** to check for any `CONFLICT` rows against Nexus verdicts.

---

## 5. Deferred Optional Refactors (Intentionally Left Untouched)

These were **not** blocked by any filter — they were intentionally deferred pending your explicit sign-off so no visual assets or major layouts change unexpectedly:

1. **Monolith modularization:** Split `server.js` into `routes/*.js` + `pipeline/*.js` and split `public/app.js` by view.
2. **Cosmetic & redundant UI pruning:**
   - Remove `public/office/` pixel-art assets (~47 files), `scripts/make-uma-sprites.py`, and `tests/office-assets-test.js` if you want a pure analytical console.
   - Remove or hide the built-in `Agent` sidebar tab (`agent_runs`), now superseded by ARTEX + Opus 5.5.
   - Run `npm run cves:revert` if you don't want the 605 gitignored generated CVE stubs on disk.
3. **Console multi-role UI:** Expose scan-level `roles` (already supported in the backend for BOLA/IDOR) inside the Advanced scan form.
4. **Optional gated active verification MCP tool (`nexus_verify_proof`):** Only enable behind `ARTEX_ALLOW_PROOF_LAB=1` (strictly scope-checked and rate-limited) after a live SPA scan verifies the new discovery & pacing pipeline.
