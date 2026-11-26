# Handover — Infomaniak Session, Multi-Model Neon Setup, Scope/Seed Fixes & ARTEX Findings Sync

**Date:** 2026-11-26 (UTC+07:00)  
**Base commit:** `7e1d773` (`origin/main` pulled cleanly before today's edits)  
**Active Engagement:** Infomaniak Bug Bounty Program (YesWeHack) — Nexus scan `scan_mwx3679a_ddfdb5` → ARTEX **Task #14** (`running` at handover time; **not interrupted**)  
**Hot Session Backup:** `backups/session-2026-11-26/` (gitignored; see **§5** for transfer & 1-command restore on the other endpoint)

---

## 1. Summary of Today's Changes (Uncommitted on Local Working Tree)

### A. ARTEX Multi-Model Routing (Neon Primary, Failover-Only)
- Added 3 missing LLM profiles to local ARTEX (`127.0.0.1:8787`, PostgreSQL `127.0.0.1:5433` DB `artex`) and verified live latency against `https://anthropic.platfrom-claude.com/v1`:
  - `#14` **Gemini 4 Neon** (`is_default: true`) → bound to `worker`, `pentest`, `retester`
  - `#15` **opus[1m]** → bound to `planner`, `mainagent`
  - `#16` **Gemini 3.8 Flash** → bound to `goals`, `reporter`, `auto`
  - Retained `#10` Opus 5.5, `#11` Sonnet-5.5 (failover backup), `#12` Haiku-5.5, and `#13` Fable-5.1 (unbound, reserved for extreme single-concentration escalations only).
- Windows User environment configured for **price/performance failover-only** (no blind round-robin):
  - `ARTEX_LLM_PROFILE_IDS=14,11`
  - `ARTEX_LLM_ROTATE=0`
- Added `neon` (cyan) and `flash` (emerald) model badge tones in `public/artex-chat.js` and `public/app.css`.
- Synced `config/artex/skills/nexus-bounty/SKILL.md` into ARTEX's live skills folder.

### B. Mid-Label Host Globs, Schemeless Path Globs & `SEED_OUT_OF_SCOPE` Fix
- **`lib/scope-targets.js`:**
  - Added `globToRegex()` so mid-label host globs (`swiss-backup*.infomaniak.com`, `storage*.infomaniak.com`) classify as `WILDCARD` with `entry.glob`, and schemeless path globs (`manager.infomaniak.com/v3/*`, `kdrive.infomaniak.com/app/*/preview/*`) classify as `URL` with `entry.pathGlob`.
  - Fixed deduplication key to include `entry.glob` and `entry.pathGlob` so `storage*.infomaniak.com` is no longer silently dropped after `swiss-backup*.infomaniak.com`.
- **`lib/program-intake-llm.js`:**
  - Added `extractLeadingWildcardRoot()` + `alignTargetAndSeeds()` and fixed `toConcreteSeedUrl()` to match strictly against the active `scanSettings.target` host (mirroring `server.js`'s `validateDiscoveredHost` verbatim).
  - Eliminated `SEED_OUT_OF_SCOPE: ksuite.infomaniak.com: host escapes apex scope login.infomaniak.com` on discrete-subdomain programs while promoting subdomain targets to a true parent wildcard root (`*.example.com` → `example.com`) only when that bare wildcard is genuinely in scope.
- **`public/app.js`:**
  - Added `filterSeedsForTargetHost()` in `applyIntakeRecommendationToUI()`, `startScan()`, and `startScanFor()` so stale/sibling seed URLs from another host are skipped automatically with a toast notice instead of blocking scans (while keeping the backend `SEED_OUT_OF_SCOPE` guardrail untouched).
- Re-synced `config/scope-targets.json` (**40** Infomaniak entries active, including both `swiss-backup*.infomaniak.com` and `storage*.infomaniak.com`).

### C. ARTEX Live Terminal — Findings Tab Bug (Root Cause, Fix & Remaining Polish)
- **Observed bug (screenshot):** During live SSE streaming of Task #14, the **`Findings`** tab badge showed `1` (and KPI tile showed `1 found · 340 calls`), yet clicking **Findings** displayed:
  > `No findings recorded by ARTEX for this task yet.`
- **Root cause:**
  1. `startStream()`'s SSE `snapshot` and `sessions` events updated `currentOutcome.findings.total` (updating the tab badge and KPI tile) **without** hydrating `currentFindings` or `currentCoverage` from `/api/artex/tasks/:id/workspace`.
  2. `setTab()` auto-fetched `graph`, `broadcast`, and `report` on tab switch, but never refreshed `findings` or `coverage`.
  3. `sanitizeFindingList()` in `routes/artex-chat.js` omitted `evidence` (the worker's PoC JSON) and `ts`, so finding cards only showed title + summary without expandable PoC details.
- **Implemented fix (live-safe — no backend restart required for the UI fix):**
  - **`public/artex-chat.js`:** Added throttled `refreshWorkspaceResults()` invoked on SSE `snapshot`, whenever `outcome.findings.total !== currentFindings.length`, and whenever switching to the `findings`, `coverage`, or `overview` tabs — updating Findings, Coverage, and Model breakdown cleanly without interrupting live SSE or clearing the Sessions terminal. Also added collapsible `<details>` **Evidence / PoC** rendering on each finding card.
  - **`routes/artex-chat.js`:** Added scrubbed `evidence` (max 4,000 chars) and `ts` to `sanitizeFindingList()`. *(Takes effect on next Nexus restart; current running Nexus on `:3000` was intentionally left untouched while Task #14 runs.)*
- **Optional follow-up polish for the other endpoint:**
  - Add a dedicated lightweight `GET /api/artex/tasks/:id/findings` route (so Findings refreshes don't have to pull full coverage/sessions via `/workspace`), plus finding filter chips (severity / verification status / dedupe grouping for related findings like `#353` & `#363`) and a one-click **Import to Nexus Findings / Reconcile** action per card.

---

## 2. Live ARTEX Task #14 State (Snapshot at 2026-11-26 16:38 +07:00)

- **Task:** `#14` — `Nexus: infomaniak.com (auth-bola)` (`status: running`, linked to Nexus scan `scan_mwx3679a_ddfdb5`)
- **Tokens & Model Usage:**
  - Total: **95,991,325** input (**87,184,512** cache read ≈ **91% cache hit**), **1,507,407** output
  - `Gemini 4 Neon`: 1,552 calls · 93.5M in · 1.34M out
  - `opus[1m]`: 133 calls · 5.25M in · 206K out
  - `Gemini 3.8 Flash`: 4 calls · 20.2K in · 3.1K out
- **Activity & Coverage:**
  - **44** sessions · **120** graph nodes / **152** edges · **120** broadcasts
  - Asset coverage: **235 / 366 (64%)** (`180/295` endpoints, `34/43` subdomains, `16/23` services, `3/3` root domains, `2/2` IPs) · **20** open follow-up gaps
- **Recorded Findings (2 Medium, `pending`):**
  1. **#353 (`medium`, `idor`, `pending`):** Broken object-level authorization (BOLA) on the `etickets`/`infomaniak.events` booking object (`order` reference).
  2. **#363 (`medium`, `idor`, `pending`):** Freshly re-verified live traffic bound to #353 — `https://etickets.infomaniak.com/shop/BBKPS5BJP6` authorizes booking/cart reads (`GET /cart`, `POST /user/order`) and cross-session writes (`POST /cart/set-name`) solely via the client-supplied `order` UUID header with no session/cookie binding (note: random UUIDv4 reference; no unauthenticated leak of other buyers' UUIDs found yet).
- **Notable Open `needs_follow_up` Leads in Coverage:**
  - `euria.infomaniak.com/api/1/shares/{shareId}` & `/files/{fileId}` (IDOR)
  - `shop.infomaniak.com/api/order/cart/{uuid}` (authenticated/account-owned cart authz)
  - `kdrive.infomaniak.com` + `api.kdrive.infomaniak.com` share-link data API
  - `welcome.infomaniak.com` invitations & conference routes
  - `www.swisstransfer.com` / `swisstransfer.infomaniak.com` transfer manage routes
  - `login.infomaniak.com/authorize` (OAuth state/PKCE) & `/en/oauth-success?r=` (open redirect)
  - `manager.infomaniak.com/v3/*` (vertical privesc / role checks with low-priv account)

---

## 3. Modified Files & Verification (Measured)

**Modified (ready to commit when you choose; `config/scope.json` and deleted `tests/payload-proof.json` are pre-existing local state — leave uncommitted):**
- `.gitignore` (added `backups/`)
- `lib/scope-targets.js`
- `lib/program-intake-llm.js`
- `routes/artex-chat.js`
- `public/app.js`
- `public/artex-chat.js`
- `public/app.css`
- `tests/program-intake-llm-test.js`
- `docs/HANDOVER-2026-11-26-infomaniak-artex-session.md` (new)

**Verified Test Runs (all passing, 0 failures):**
- `node --check public/app.js && node --check public/artex-chat.js && node --check routes/artex-chat.js` → exit `0`
- `node tests/program-intake-llm-test.js` → **10 passed, 0 failed**
- `node tests/scope-csv-test.js` → **9 passed, 0 failed**
- `node tests/scope-seed-guard-test.js` → **5 passed, 0 failed**
- `node tests/artex-chat-test.js` → **26 passed, 0 failed**

---

## 4. Running Services Left Live (Do Not Kill Until Task #14 Completes)

- Portable PostgreSQL 17.0 on `127.0.0.1:5433` (DB `artex`, user `artex`)
- ARTEX 0.7.0 on `127.0.0.1:8787` (proxy `127.0.0.1:8788`, actively executing Task #14)
- Nexus-Bounty backend on `http://localhost:3000` (static `public/artex-chat.js` fix is already live on browser hard-refresh `Ctrl+Shift+R`)

---

## 5. Session Backup & Exact History Restore on the Other Endpoint

A complete, consistent hot online backup was taken at **2026-11-26 16:38 (+07:00)** without interrupting PostgreSQL, ARTEX, or Nexus. It is stored locally under **`backups/session-2026-11-26/`** (excluded from git via `.gitignore` because it contains live engagement data and database dumps):

| File | Size | Contents |
|---|---:|---|
| `artex-db-full.dump` | 14.66 MB | PostgreSQL `pg_dump -Fc` snapshot of entire `artex` DB (all 14 tasks, graph, broadcasts, findings, sessions, messages, coverage, token records, LLM profiles & agent bindings) |
| `nexus-db-backup.sqlite` | 62.57 MB | Consistent online SQLite `.backup()` of `database/nexus.db` (163 scans, 194 findings, targets, events, learnings, audit) |
| `artex-task-14-snapshot.json` | 0.18 MB | Human-readable JSON snapshot of Task #14 (findings #353 & #363, 64% coverage, model breakdown, graph/broadcast counts, report, all 14 tasks) |
| `nexus-summary.json` | 0.01 MB | Recent Nexus targets & scans index |
| `config-snapshot/` | ~0.04 MB | `scope-targets.json`, `artex-links.json`, `SKILL.md`, `programs/` (`infomaniak-bug-bounty-program.json`, `dana-bug-bounty-program.json`), plus sanitized `llm-profiles-sanitized.json` & `agents-sanitized.json` (zero API keys) |
| `RESTORE.ps1` | — | 1-command PowerShell restore script for the target endpoint |

### Steps to Transfer & Restore on the Other Endpoint
> **Security note:** `artex-db-full.dump` is a full PostgreSQL backup (including ARTEX's `llm_profiles` table) and `nexus-db-backup.sqlite` contains engagement scan history — transfer `backups/session-2026-11-26/` privately (e.g. USB, Tailscale/SCP, encrypted archive), **never** push it to a public git remote.

1. On the **other endpoint**, pull the latest code (`git pull`) and copy `backups/session-2026-11-26/` into `<repo>\backups\session-2026-11-26\`.
2. Stop ARTEX and Nexus on the other endpoint (keep PostgreSQL running on `:5433`).
3. Run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\backups\session-2026-11-26\RESTORE.ps1
   ```
   *(Pass `-PgBinDir`, `-PgPort`, or `-ArtexSkillDest` if paths differ on the other machine.)*
4. Ensure User env vars are set on the other endpoint:
   - `ARTEX_LLM_PROFILE_IDS=14,11`
   - `ARTEX_LLM_ROTATE=0`
5. Start ARTEX (`:8787`) and Nexus (`:3000`), open `http://localhost:3000` → **ARTEX** → **Task `14`**, and click **Continue directly** if Task #14 was still mid-run when backed up (or take one more `pg_dump` right after Task #14 finishes if you want the final completed state too!).
