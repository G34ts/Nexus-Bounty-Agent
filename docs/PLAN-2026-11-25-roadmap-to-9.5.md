# NEXUS-BOUNTY × ARTEX — Execution Plan: Roadmap from 8.6 → 9.5+/10

**Date:** 2026-11-25  
**Baseline commit:** `e53439e` (`main`)  
**Scheduled execution:** Next Tuesday (or incremental phase-by-phase)  
**Target:** Close the three highest-leverage gaps identified after the `e53439e` audit — Private Egress & Auth-Traffic OPSEC, One-Click ARTEX → Nexus Proof Lab Promotion, and Monolith Modularization — while preserving 100% of existing guardrails and all 132+ test suites.

---

## 0. Non-Negotiable Invariants (Must Hold After Every Phase)

Every commit across Phases 1–3 MUST satisfy all of the following:

1. **Zero new npm dependencies** — Node.js built-ins + existing `package.json` only.
2. **Epistemic authority stays in Nexus** — `proofGate.isReportable()` and the 40/2/2/2 learning gate remain untouched. Neither ARTEX nor any promotion flow may auto-confirm a finding or override a `refuted` / `closed:*` Nexus verdict.
3. **Scope & SSRF firewall stays fail-closed** — `shell: false`, strict domain grammar, private/RFC1918/loopback/metadata CIDR blocking on every redirect hop, and no silent fallback from proxy egress to direct egress.
4. **Zero secret persistence in git or SQLite** — proxy credentials, cookies, `ARTEX_TOKEN`, `ARTEX_BRIDGE_TOKEN`, and LLM keys never appear in tracked files, logs, SSE frames, or API status responses (`lib/redact.js` first).
5. **UI layout regression invariants** — `tests/artex-ui-test.js` must pass in real Microsoft Edge at `1440px` and `760px`:
   - `desktop.cards[0].w === desktop.cards[1].w` (`<= 2px` delta)
   - `#artex-chat-card` stays in the middle of `#view-artex` (`index >= 2` and not last)
   - Every `#view-artex .btn` is visible (`0 < width < 220`) — never place `.btn` inside `[hidden]` panels
   - `overflow === false` at both desktop and narrow viewports.
6. **Phase gate** — run targeted suites + `cmd /c "npm test"` (all 132+ suites, 0 failures) before moving to the next phase.

---

## Phase 1 — Private Egress Presets & Authenticated-Traffic OPSEC Guard

**Goal:** Keep the scraped public proxy pool for unauthenticated recon, while adding first-class **Private Egress Profiles** (VPN local proxy, residential proxy, SSH SOCKS5 tunnel, Tor, Burp upstream) and a **hard OPSEC guard** that prevents authenticated requests (`Cookie`, `Authorization`, `roles`) from leaking through untrusted public proxies.

### 1.1 Files to Create / Modify
- **Create:** `lib/egress-profiles.js` — CRUD + validation + credential-safe storage + live health check for private egress profiles.
- **Create:** `routes/egress-profiles.js` — REST routes mounted behind Nexus's rate limiter and `X-Nexus-Token` gate.
- **Modify:** `.gitignore` — ignore `config/egress-profiles.json` (operator-local presets, never committed).
- **Modify:** `server.js` —
  - Mount `registerEgressProfileRoutes`.
  - Enforce the **Auth-on-Public-Proxy OPSEC Guard** inside `normaliseScanOptions` / `startScan` / `runPipeline` and `/api/probe` / `/api/scripts/run`: if `proxyMode === 'auto'` (public scraped pool) AND any authenticated header (`Cookie`, `Authorization`, `roles`, or `browserSession` cookies) is present, **fail closed** with HTTP `422` (`PUBLIC_PROXY_AUTH_BLOCKED`) unless the operator selects a `private` egress profile or `direct`.
  - Support `proxyMode: 'profile'` + `proxyProfileId` resolving cleanly into a verified `options.proxy` string.
- **Modify:** `routes/artex-chat.js` — extend `POST /api/artex/proxy/sync` to accept `mode: 'profile'` + `profileId` (pushes the resolved private proxy to ARTEX `PUT /api/settings`, disables public pool auto-rotation, and records `egressClass: 'private'` in status).
- **Modify:** `public/index.html`, `public/app.js`, `public/artex-chat.js` —
  - Add `Private profile` option to `#proxy-mode` in the Console scan form with a profile picker dropdown + quick **"Manage private exits"** drawer/modal.
  - Display clear `PUBLIC (recon only)` vs `PRIVATE (auth-safe)` vs `DIRECT` pill on both Console Egress and ARTEX `Bridge state`.
  - Allow selecting a saved private profile in ARTEX `Bridge state` (one click masks both Nexus & ARTEX with the same private exit).
- **Create:** `tests/egress-profiles-test.js` and register it in `package.json` `npm test`.

### 1.2 Storage & Secret-Safety Contract (`config/egress-profiles.json`)
Store non-secret metadata + optional environment-variable indirection so raw proxy passwords never have to sit in plaintext JSON:
```json
{
  "profiles": [
    {
      "id": "egress_wg_sg",
      "name": "SG WireGuard SOCKS5",
      "kind": "private",
      "scheme": "socks5",
      "host": "127.0.0.1",
      "port": 1080,
      "authEnv": "NEXUS_EGRESS_SG_AUTH",
      "allowAuthTraffic": true,
      "syncArtexDefault": true,
      "notes": "Local SSH/WireGuard tunnel",
      "lastCheck": { "ok": true, "ip": "203.0.113.10", "ms": 84, "at": "2026-12-01T10:00:00Z" }
    }
  ]
}
```
- **Validation rules:**
  - `scheme` ∈ `{ 'http', 'https', 'socks5', 'socks5h' }`
  - `host` must pass strict hostname / IP grammar (no whitespace, `@`, `/`, or control chars); loopback (`127.0.0.1`) is explicitly allowed because local tunnels (SSH `-D`, WireGuard proxy, Tor, Burp) bind loopback.
  - `authEnv` (optional): env var name matching `/^[A-Z][A-Z0-9_]{1,63}$/` containing `user:pass` in process memory only. Never returned by any `GET` response.
  - Atomic temp-file + rename writes (`mode 0o600` on POSIX).

### 1.3 API Endpoints (`routes/egress-profiles.js`)
| Method & Path | Auth | Purpose |
|---|---|---|
| `GET /api/egress/profiles` | Read | List saved profiles (redacted; reports `hasAuth: boolean`, never credentials). |
| `POST /api/egress/profiles` | `X-Nexus-Token` | Create or update a private egress profile with strict schema validation. |
| `DELETE /api/egress/profiles/:id` | `X-Nexus-Token` | Remove a profile. |
| `POST /api/egress/profiles/:id/test` | `X-Nexus-Token` | Run `proxyPool.check()` through the profile, persist `lastCheck` (`ip`, `ms`, `ok`), optionally sync to ARTEX if `syncArtex: true`. |

### 1.4 Acceptance Criteria & Tests (`tests/egress-profiles-test.js`)
- [ ] Profile CRUD validates schemes, ports, `authEnv` grammar, and never leaks credentials in `GET` or error payloads.
- [ ] `POST /api/scans` with `proxyMode: 'auto'` + `cookie` (or `roles`) returns `422 PUBLIC_PROXY_AUTH_BLOCKED`.
- [ ] `POST /api/scans` with `proxyMode: 'profile'` + valid private profile + `cookie` is permitted.
- [ ] `POST /api/artex/proxy/sync` with `{ mode: 'profile', profileId }` pushes the resolved proxy to fake ARTEX `PUT /api/settings`, disables public auto-rotation, and reports `egressClass: 'private'`.
- [ ] `tests/artex-ui-test.js` passes 10/10 in Edge at `1440px` and `760px`.

---

## Phase 2 — One-Click Finding Promotion (ARTEX → Nexus Proof Lab)

**Goal:** Turn ARTEX discoveries directly into Nexus-verified, submission-ready writeups in one click — **without** letting ARTEX bypass Nexus's Proof Contract or overwrite human-refuted verdicts.

### 2.1 End-to-End Flow
```mermaid
flowchart LR
  A["ARTEX Finding Card\n(Findings tab in Nexus)"] -->|"Click: Verify in Proof Lab"| B["POST /api/artex/tasks/:id/findings/:fid/promote"]
  B --> C{"Reconcile against\nNexus ledger"}
  C -->|"Matches REFUTED / closed:*"| D["409 CONFLICT_REFUTED\nShow prior Nexus #id + reason\n(require explicit override)"]
  C -->|"Matches existing open row"| E["Return existing Nexus #id\n+ attach ARTEX provenance note"]
  C -->|"New candidate"| F["Insert unreviewed candidate\n(technical_assessment='unreviewed',\nreporting_disposition='not_assessed')"]
  F --> G["Fetch ARTEX bound traffic\n(/api/exploration/findings/:fid/traffic)"]
  G --> H["Open Nexus Finding Drawer\non Proof Lab tab (pre-filled replay)"]
  H --> I["Operator runs baseline/test/control\n-> confirms -> Export MD/HTML/PDF"]
```

### 2.2 Files to Create / Modify
- **Create:** `lib/artex-promote.js` — pure promotion planner & traffic-to-proof-lab normalizer:
  - `normalizeArtexFindingForNexus(artexFinding, { taskId, scanId, traffic })` — maps severity (`critical`→`Critical`, `high`→`High`, `medium`→`Med`, `low`→`Low`, else `Info`), builds scrubbed `raw_proof` JSON (`{ source: 'artex', artexTaskId, artexFindingId, vulnclass, poeLevel, verificationStatus, summary, replayRequest }`), and computes shared identity key via `artexClient.findingIdentityKey()`.
  - `extractReplayDraft(trafficData, artexFinding)` — extracts scrubbed `{ method, url, headers, body }` from ARTEX's `/api/exploration/findings/:fid/traffic` (stripping `Cookie`/`Authorization` placeholders cleanly via `lib/redact.js` so Proof Lab can replay safely).
  - `planPromotion({ nexusFindings, artexFinding, forceConflict = false })` — deterministic verdict:
    - `action: 'conflict'` when a matching key has `technical_assessment === 'refuted'` or `triage.startsWith('closed:')` and `!forceConflict`.
    - `action: 'existing'` when an open/confirmed Nexus row already exists on the same `(origin + path + class)`.
    - `action: 'create'` when new (or `forceConflict: true`, tagged `conflictOverride: true` in `raw_proof` + audit trail).
- **Modify:** `lib/artex-client.js` — add `findingTraffic: (findingId) => authed('GET', '/api/exploration/findings/' + encodeURIComponent(String(findingId)) + '/traffic')` and `findingDetail: (findingId) => authed('GET', '/api/exploration/findings/' + encodeURIComponent(String(findingId)))`.
- **Modify:** `routes/artex-chat.js` —
  - Add `GET /api/artex/tasks/:id/findings/:findingId/traffic` (redacted preview of captured HTTP exchanges for a finding).
  - Add `POST /api/artex/tasks/:id/findings/:findingId/promote` (protected by `X-Nexus-Token`):
    1. Fetches ARTEX finding detail + traffic (graceful if traffic is 404/empty).
    2. Resolves target & scan from `artexClient.readLinks()` (or explicit `req.body.scanId`).
    3. Validates endpoint against Nexus's scope guard (`assertPublicHost` / `isOutOfScope`) before persisting — never imports out-of-scope URLs!
    4. Runs `planPromotion()`:
       - On `'conflict'`: returns HTTP `409` `{ ok: false, error: 'CONFLICT_REFUTED', conflictingFinding, detail }` (never creates a duplicate behind a refuted verdict).
       - On `'existing'`: returns HTTP `200` `{ ok: true, created: false, finding, replayDraft }`.
       - On `'create'`: inserts via `store.addFinding(...)` (which defaults to `unreviewed` / `not_assessed`, **never reportable** until proven in Proof Lab!), writes `store.audit('artex.finding.promote', ...)`, and returns HTTP `201` `{ ok: true, created: true, finding, replayDraft }`.
- **Modify:** `public/artex-chat.js` & `public/app.js` —
  - On each finding card in the ARTEX `Findings` tab, add a `.artex-pill-btn` (**`Verify in Proof Lab`**) — remember: use `.artex-pill-btn`, NOT `.btn`, because the `Findings` tab is `[hidden]` on initial load (`tests/artex-ui-test.js` invariant!).
  - Clicking **`Verify in Proof Lab`** calls `POST /api/artex/tasks/:id/findings/:fid/promote`:
    - If `409 CONFLICT_REFUTED`, shows an inline warning banner naming the prior refused Nexus `#id` with a button to open that prior finding's reconstruction (and an explicit secondary *"Promote anyway as unverified candidate"* button).
    - If `200`/`201`, calls `window.nexusOpenFinding(finding.id, { tab: 'proof', replayDraft })` (expose a small clean hook from `public/app.js`) to open the Finding Drawer directly on **Proof Lab** with the URL/method/body pre-populated!
- **Create:** `tests/artex-promote-test.js` and add to `package.json` `npm test`.

### 2.3 Acceptance Criteria & Tests (`tests/artex-promote-test.js`)
- [ ] `POST .../promote` enforces `X-Nexus-Token` (`401` without token).
- [ ] Promoted finding is ALWAYS stored as `technical_assessment = 'unreviewed'`, `reporting_disposition = 'not_assessed'`, and `proofGate.isReportable(finding) === false`.
- [ ] Re-promoting the same `(origin + path + class)` returns `created: false` and reuses the existing Nexus row (idempotent, zero duplicates).
- [ ] Promoting an ARTEX finding that matches a Nexus `refuted` row returns `409 CONFLICT_REFUTED` with the prior Nexus ID.
- [ ] Promoting an out-of-scope / private-CIDR endpoint is rejected with `403 OUT_OF_SCOPE`.
- [ ] Bound traffic headers/cookies are scrubbed via `lib/redact.js` before returning `replayDraft` or storing `raw_proof`.
- [ ] `tests/artex-ui-test.js` passes 10/10 in Edge.

---

## Phase 3 — Zero-Behavior-Change Monolith Modularization

**Goal:** Bring every oversized file down to clean, navigable modules while preserving 100% of existing exports, route signatures, DOM IDs, and all 132+ test suites. Execute in small, independently tested commits (one sub-phase per commit!).

### Current Measured Line Counts (at `e53439e`)
| File | Current LOC | Target LOC | Extraction Strategy |
|---|---:|---:|---|
| `server.js` | 9,507 | ~3,200 | Extract 6 self-contained modules (3B) |
| `lib/program-intake-llm.js` | 2,108 | ~120 (barrel) | Split into 5 focused files under `lib/intake/` (3A) |
| `routes/artex-chat.js` | 1,620 | ~450 | Split stream + proxy + promote into dedicated route modules (3C) |
| `public/artex-chat.js` | 2,350 | ~600 (coordinator) | Split sessions, results/graph, and proxy modules (3D) |
| `public/app.js` | 7,057 | ~4,800 | Extract Proof Lab + Findings Drawer into `public/finding-drawer.js` (3E, optional stretch) |

### Sub-Phase 3A — Split `lib/program-intake-llm.js` (2,108 LOC → `lib/intake/*`)
Keep `lib/program-intake-llm.js` exporting the exact same symbols (`module.exports`) so zero callers or tests change:
1. `lib/intake/scope-filter.js` (lines `43–396`): `resolveScopePrecedence`, `filterScriptsAndCve`, `EXCLUSION_FILTER_RULES`, host/CIDR validators.
2. `lib/intake/yeswehack.js` (lines `397–654`): `stripHtml`, `parseYesWeHackUrl`, `extractUrlFromText`, `mapYesWeHackScopeType`, `extractHostsAndPathsFromItem`, `parseYesWeHackProgramJson`.
3. `lib/intake/fetch.js` (lines `655–916`): `looksLikeChallengeOrLogin`, `readBoundedText`, `safeHttpsGet`, `fetchProgramUrl` (SSRF-hardened fetcher).
4. `lib/intake/deterministic.js` (lines `917–1207`): prose extractors + `buildDeterministicRecommendation`.
5. `lib/intake/artex-turn.js` (lines `1208–1867`): `buildIntakePrompt`, `extractJsonBlock`, `mergeRecommendations`, `resolveArtexAgentForProfile`, `runArtexConversationTurn`, `chatWithArtexIntake`.
6. `lib/intake/apply.js` (lines `1868–2108`): `persistOutOfScopeToScopeJson`, `applyProgramRecommendation`.
- **Gate:** `node tests/program-intake-llm-test.js` (8/8 pass) + `node tests/program-policy-test.js`.

### Sub-Phase 3B — Extract Core Subsystems from `server.js` (9,507 LOC → ~3,200 LOC)
Preserve `server.js`'s `module.exports` (`{ app, server, detectChallenge, edgeBodyVendor, redact, validateDomain, parseScanTarget, isOutOfScope, vetTarget, killTree, recommendFor, parseProof, familiesForTags, normaliseScanOptions, agentOptions, mineJsEndpoints }`) by re-exporting from extracted modules:
1. `lib/scope-firewall.js` (from `server.js:371–748`): `validateDomain`, `parseScanTarget`, `inApexScope`, `isOutOfScope`, `cidrContains`, `isBlockedAddress`, `assertPublicHost`, `vetTarget`, `validateDiscoveredHost`, `katanaScopeRegex`.
2. `lib/toolchain.js` (from `server.js:749–917`): `toolConfig`, `resolveTool`, `discoverTool`, `toolIdentity`, `toolReport`, `killTree`.
3. `lib/endpoint-funnel.js` (from `server.js:1444–2027`): `stripAnsi`, `parseDnsxRecord`, `parseNucleiStats`, `endpointScore`, `normaliseEndpoint`, `isStaticEndpoint`, `rankNucleiEndpoints`, `endpointSelectionStats`, `countNucleiTemplates`, `fitEndpointsToBudget`, `planStageTimeout`.
4. `lib/pipeline-runner.js` (from `server.js:2557–4960`): `checkEgress`, `mineJsEndpoints`, `runPipeline`, `runActiveProbeStage`, `executeScriptRun`, `startScriptRun`.
5. `routes/artex-handoff.js` (from `server.js:6284–6673`): `/api/artex/bundle`, `/api/artex/handoff`, `/api/artex/tasks`, `/api/artex/tasks/:id/reconcile`, feedback ingest routes.
6. `routes/agent-loop.js` (from `server.js:9114–9375`): `agentOptions`, `runAgentLoop`, `/api/agent/loop`, `/api/agent/runs`, `/api/agent/runs/:id`.
- **Gate after EACH extraction:** `node --check server.js` + affected unit tests; full `cmd /c "npm test"` after 3B completes.

### Sub-Phase 3C — Split `routes/artex-chat.js` (1,620 LOC)
- `routes/artex-stream.js`: `GET /api/artex/tasks/:id/stream`, SSE frame classifier, polling fallback, `GET .../sessions/:session/activity`, `GET .../activity/:seq`.
- `routes/artex-proxy.js`: `GET /api/artex/proxy`, `POST /api/artex/proxy/sync`, safe IP auto-rotation timer, `app.locals.syncArtexProxy`.
- `routes/artex-chat.js`: `/api/artex/context`, `GET/POST .../chat`, `GET .../workspace`, `GET .../report`, `POST /api/artex/approvals/:id/decision`, and Phase 2's `POST .../promote` (delegating to `registerArtexStreamRoutes` & `registerArtexProxyRoutes` so `server.js` needs only one registration call).
- **Gate:** `node tests/artex-chat-test.js` + `node tests/artex-integration-test.js` + `node tests/artex-promote-test.js`.

### Sub-Phase 3D — Modularize `public/artex-chat.js` (2,350 LOC)
Split into clean browser modules loaded with `defer` in `public/index.html` (sharing a tiny `window.NexusArtex` namespace, zero bundler required):
- `public/artex-graph.js` — horizontal exploration graph & broadcast renderer
- `public/artex-results.js` — Overview, Findings (+ Verify in Proof Lab), Coverage, Approvals, Report renderers
- `public/artex-chat.js` — Sessions split-pane, SSE EventSource client, steering composer, and Egress proxy controls
- **Gate:** `node tests/artex-ui-test.js` (10/10 in real Microsoft Edge at `1440px` and `760px`).

---

## Phase 4 — High-ROI Complementary Capabilities (Niche Bounty Add-Ons)

Ordered from fastest/highest cost-savings to deepest discovery power. Each sub-phase is standalone, zero new npm dependencies, and ships with its own offline test file.

### 4.1 Target Recon Scratchpad (Shared with ARTEX via MCP)
- **Why:** Lets the operator jot human intuition once per target (e.g. test account names, custom CSRF header names, out-of-band quirks, known dead paths) so every future ARTEX task inherits it automatically without re-prompting.
- **Files:**
  - `database/db.js` — add nullable `operator_notes TEXT` column (safe `ALTER TABLE` migration) on `targets` (or JSON file `config/target-notes.json` redacted through `lib/redact.js`, max 8 KB per target, explicitly warns never to paste raw secrets).
  - `routes/scope.js` or `routes/profile.js` — `GET/PUT /api/targets/:id/notes` (`X-Nexus-Token` on `PUT`, scrubbed via `lib/redact.js`).
  - `lib/mcp-bridge.js` & `server.js` (`buildTargetProfilePayload`) — include `operatorNotes` in `nexus_target_profile` output.
  - `public/index.html` & `public/app.js` — compact collapsible **Target scratchpad** textarea on the Console/ARTEX Coverage preview.
- **Tests:** `tests/target-notes-test.js` (redaction, 8 KB cap, auth enforcement, surfaced in `nexus_target_profile`).

### 4.2 ARTEX Burn-Rate & Stall Watchdog
- **Why:** Prevents runaway tasks from burning millions of tokens on a WAF dead-end or looping worker before hitting the wall-clock timeout.
- **Files:**
  - `routes/artex-stream.js` (or `routes/artex-chat.js`) — compute rolling `tokensPerMin` from sequential `usage` snapshots and track per-worker consecutive `tool_use` calls without a new finding/fact (`stallThreshold`, default `15`). Emit `event: watchdog` `{ tokensPerMin, stalledWorkers: [...], budgetPct }` over the existing SSE stream.
  - `lib/artex-client.js` — add `controlTask(taskId, action)` (`POST /api/tasks/:id/control` for `pause` / `resume` / `stop`).
  - `routes/artex-chat.js` — `POST /api/artex/tasks/:id/control` (protected by `X-Nexus-Token`, audited as `artex.control`).
  - `public/artex-chat.js` — display live `tok/min` in the telemetry strip + subtle warning pill on stalled workers + **Pause / Resume** pill button in the session pane header.
- **Tests:** extend `tests/artex-chat-test.js` with mock stall detection, `tokensPerMin`, and `POST .../control` auth & forwarding.

### 4.3 New-Deploy JS & Route Diff Watcher ("Send Only New Surface to ARTEX")
- **Why:** First-to-report wins bug bounties; handing *only* newly deployed JS routes, endpoints, and feature flags since the last scan cuts ARTEX token burn by ~80–90%.
- **Files:**
  - `lib/surface-diff.js` — compares two scans of the same target (`currentScanId` vs `previousScanId`): diffs live hosts, discovered endpoints, mined JS chunks/routes (`lib/js-mine.js`), and injectable parameters, returning `{ addedHosts, addedEndpoints, addedPoints, removedEndpoints, summary }`.
  - `routes/artex-handoff.js` — `GET /api/scans/:id/surface-diff` + add `focus: 'new-deploy'` in `lib/artex-client.js` (`FOCUS_GOALS['new-deploy']`) so `POST /api/artex/handoff` can push *only* newly deployed endpoints + a delta-focused Opus/Sonnet goal.
  - `public/index.html` & `public/app.js` — add **`New deploy delta (only new routes)`** option to `#artex-focus-select` and display `+N new endpoints since last scan` in Coverage preview.
- **Tests:** `tests/surface-diff-test.js` (multi-scan delta computation, empty-delta handling, `focus: 'new-deploy'` handoff bundle generation).

### 4.4 OpenAPI / Swagger / GraphQL Schema Extractor
- **Why:** Feeds exact API operations, HTTP methods, body schemas, and ID parameters directly into Nexus's surface ledger and `nexus_scan_surface` so ARTEX workers don't waste turns guessing field names or mutations.
- **Files:**
  - `lib/schema-mine.js` — pure parser for OpenAPI 3.x / Swagger 2.0 JSON and GraphQL introspection responses (`__schema.types`, queries, mutations, input args); flags object-ID routes (`/{id}`, `/{userId}`, `/{orderId}`) as BOLA/IDOR candidates. Strict bounded size (max 2 MB) and SSRF/scope-checked before any fetch.
  - `lib/pipeline-runner.js` (or `lib/js-mine.js`) — trigger automatically when crawled endpoints match `/openapi\.json|swagger\.json|v[23]\/api-docs|\/graphql/i`.
  - `lib/mcp-bridge.js` — include extracted `apiOperations` summary (capped cleanly) in `nexus_scan_surface`.
- **Tests:** `tests/schema-mine-test.js` (OpenAPI 3, Swagger 2, GraphQL introspection fixtures, IDOR-candidate tagging, oversized payload cap).

### 4.5 Visual Role Access Matrix (IDOR / BOLA / BFLA Heatmap)
- **Why:** Automates cross-account authorization diffing across `{anon, userA, userB, admin}` and highlights exact BOLA/BFLA anomalies visually before handing them to ARTEX or Proof Lab.
- **Files:**
  - `lib/auth-matrix.js` — bounded replay runner (reuses `lib/scripts/roles.js` + scope firewall + private egress guard from Phase 1: **refuses public proxies!**) comparing status code, normalized body length, and top-level JSON keys across configured roles. Flags `bola_suspect` (`userB` gets `200` matching `userA`'s structure on an object-ID path) and `bfla_suspect` (`userA`/`anon` matches `admin` `200`).
  - `routes/auth-matrix.js` — `POST /api/auth-matrix/run` (`X-Nexus-Token`, capped max endpoints & request budget, redacts all cookies/tokens before returning rows).
  - `public/index.html`, `public/app.css`, `public/app.js` — compact matrix table in the Console/Scripts view with one-click **"Open in Proof Lab"** or **"Send flagged rows to ARTEX"**.
- **Tests:** `tests/auth-matrix-test.js` (local loopback mock server testing BOLA, BFLA, clean 403 isolation, public-proxy refusal, and cookie redaction).

### 4.6 Correlated OOB Callback Inbox
- **Why:** Correlates blind SSRF, blind XXE, and async webhook callbacks on `NEXUS_OOB_DOMAIN` back to the exact `(scanId, endpoint, param, ARTEX intentId)` that generated the token, turning blind hits into Proof Lab evidence.
- **Files:**
  - `lib/oob-inbox.js` — lightweight token registry + ingestion store (`config/.cache/oob-events.json` or SQLite table `oob_events`), mapping generated nonce tokens → `{ scanId, target, endpoint, param, artexTaskId, artexIntentId, createdAt }` and storing incoming redacted callback metadata (`protocol`, `sourceIp`, `path`, `receivedAt`).
  - `routes/oob-inbox.js` — `GET /api/oob/events`, `POST /api/oob/webhook` (token-authenticated receiver for self-hosted OOB forwarder / Interactsh poller), `POST /api/oob/tokens` (generate correlated nonce).
  - `public/index.html` & `public/app.js` — compact **OOB Inbox** card with live badge count & one-click attach to Proof Lab.
- **Tests:** `tests/oob-inbox-test.js` (token generation, callback correlation, secret redaction, unknown-token handling).

### 4.7 Platform Export Presets + CVSS 3.1 / CWE Auto-Tagger
- **Why:** Cuts final writeup formatting time to seconds with platform-native sections and a pre-submit exclusion sanity check.
- **Files:**
  - `lib/report-presets.js` — deterministic CWE lookup table by normalized `vulnclass` / `family`, pure CVSS 3.1 base-score calculator from vector string (`CVSS:3.1/AV:N/AC:L/...`), and platform Markdown templates for **YesWeHack**, **HackerOne**, **Bugcrowd**, and **Intigriti**.
  - `lib/writeup-export.js` — accept `?platform=yeswehack|hackerone|bugcrowd|intigriti` and run a pre-export checklist verifying no finding violates the active program's excluded classes.
  - `public/index.html` & `public/app.js` — platform dropdown + CVSS vector badge in the Report **Writeup builder** card.
- **Tests:** `tests/report-presets-test.js` (CVSS 3.1 vector math verified against FIRST.org reference vectors, CWE mapping, all 4 platform templates, exclusion gate check).

---

## Phase 5 — Execution Sequence & Verification Checklist (For Next Tuesday)

When resuming next Tuesday, execute in this exact order (one clean commit per completed phase/sub-phase):

1. **Pre-flight:**
   - `git status -sb` & `git pull --ff-only origin main`
   - Run baseline check: `node tests/artex-chat-test.js`, `node tests/artex-ui-test.js`, `node tests/program-intake-llm-test.js`
2. **Execute Phase 1** (Private Egress Presets + Auth-Traffic OPSEC Guard) → verify `tests/egress-profiles-test.js` + `tests/artex-chat-test.js` + `tests/artex-ui-test.js` → commit & push.
3. **Execute Phase 2** (One-Click ARTEX → Nexus Proof Lab Promotion) → verify `tests/artex-promote-test.js` + `tests/proof-lab-test.js` + `tests/artex-ui-test.js` → live-test promotion on a real ARTEX finding → commit & push.
4. **Execute Phase 3** (Modularization: 3A → 3B → 3C → 3D) → verify affected tests after each sub-phase, then run full `cmd /c "npm test"` → commit & push.
5. **Execute Phase 4** (High-ROI Add-Ons: 4.1 Scratchpad → 4.2 Burn-Rate/Stall Watchdog → 4.3 New-Deploy JS Diff → 4.4 OpenAPI/GraphQL Extractor → 4.5 Role Access Matrix → 4.6 OOB Inbox → 4.7 Platform Export Presets) → one commit & test gate per sub-phase → full `cmd /c "npm test"` at the end.
6. **Final Live Verification:**
   - Verify Nexus (`127.0.0.1:3000`) + WSL2 ARTEX (`127.0.0.1:8787`) live end-to-end:
     - Private egress profile test + sync to ARTEX (and public-proxy auth refusal check)
     - Promote 1 ARTEX finding → opens Proof Lab pre-filled → remains `unreviewed` until operator confirms
     - Full ARTEX live SSE terminal + burn-rate/watchdog + results tabs + Edge layout check (`1440px` & `760px`).
