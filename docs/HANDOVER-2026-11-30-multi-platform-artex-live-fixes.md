# Handover — 2026-11-30 (Universal Bug Bounty URL Intake & Live ARTEX UX Fixes)

**Date:** 2026-11-30 (UTC+07:00)  
**Transfer backup branch:** `origin/backup/session-2026-11-30` (`backups/session-2026-11-30/git-bundle/`, secret-scrubbed)

---

## 1. What Landed Today

1. **Multi-Platform Bug Bounty Program Intake (`Program conditions · ARTEX`):**
   - Added `lib/intake/platforms.js` and updated `lib/intake/fetch.js`, `lib/intake/scope-filter.js`, `lib/intake/yeswehack.js`, `lib/intake/artex-turn.js`, `lib/program-intake-llm.js`, `public/index.html`, and `public/program-chat.js`.
   - Supports dropping or pasting program URLs from **HackerOne**, **Bugcrowd**, **Intigriti**, **YesWeHack**, **Immunefi**, **Federacy**, **HackenProof**, **Yogosha**, **OpenBugBounty**, **Cantina**, **Huntr**, **BugRap**, **BugBase**, **Code4rena**, **Sherlock**, **Patchstack**, **Synack**, **Cobalt**, **Inspectiv**, **StandOff365**, RFC 9116 `security.txt` (follows one SSRF-guarded `Policy:` link), and any custom HTTPS policy URL.
   - Uses official public APIs / scope CSVs + cached `arkadiyt/bounty-targets-data` feeds + Next.js `__NEXT_DATA__` extraction with clean `needsPaste` fallback for private/invite-only programs.
   - Expanded `PLATFORM_HOSTS` so bug bounty platform hostnames never leak into target scope, and fixed missing `net` / `redactor` imports in `lib/intake/fetch.js`.
2. **Live ARTEX Terminal Fixes (Nexus ↔ ARTEX 0.7.0):**
   - **Operator Requests (`ask_operator`) Panel:** Added `#artex-operator-requests` banner above the live terminal (`routes/artex-stream.js`, `routes/artex-chat.js`, `public/artex-chat.js`, `public/index.html`, `public/app.css`) surfacing paused worker questions with full hydrated text and inline **Reply & resume worker** controls.
   - **Session-Aware Chat Routing:** `POST /api/artex/tasks/:id/chat` now routes `intent:<id>` sessions directly to ARTEX 0.7.0's `POST /api/tasks/:id/intents/:iid/messages` (waking paused `ask_operator` workers) and routes Main Agent/Planner messages to `POST /api/tasks/:id/chat` (before `/api/chat`).
   - **Continue Directly on Terminal / Timed-Out Tasks:** `POST /api/artex/tasks/:id/continue` now skips in-place `rerun-blocked` / `rerunIntent` for terminal tasks (`timeout`, `failed`, `stopped`, `done`), spawns a linked continuation (`source_task_ids`, `seed_first_intent: true`, fresh 4h budget), copies parent scope + constraints + LLM failover chain, and kicks the new task so it starts immediately.

---

## 2. Active Scans & ARTEX State Backed Up (`session-2026-11-30`)

- **Nexus completed scans:**
  - `scan_mx2vfm5s_c7912c` (`www.bumble.com`)
  - `scan_mx2mf4t8_d01d14` (`wolt.com`)
  - `scan_mwydk4nf_7974b4` (`www.onedoc.ch`)
- **ARTEX tasks included in sanitized PostgreSQL dump (`Tasks #1–#17`):**
  - **Task #17 (`Nexus: www.bumble.com (business-logic)`):** 15 confirmed facts, 11 done intents, active exploration.
  - **Task #16 (`Nexus: wolt.com (business-logic)`):** 30 confirmed facts, 12 done intents (note: manual lead `coverage_ledger` #430 on `authentication.wolt.com/v1/wauth2/consumer-google?audience=merchant-admin` ready for manual OAuth check).
  - **Task #15 (`www.onedoc.ch`)** & **Task #14 (`infomaniak.com`, 3 Medium BOLA/IDOR findings)**.
- **Tip for independent ARTEX runs:** Disable free public proxy auto-rotation (**Direct (off)** or use a clean residential/private proxy) on CloudFront/Cloudflare targets so ARTEX workers don't get WAF-blocked and repeatedly pause on `ask_operator`.

---

## 3. Restore Latest Session on Another Endpoint

```powershell
# 1. Pull latest code on main + fetch the 2026-11-30 sanitized backup bundle
git pull --ff-only origin main
git fetch origin backup/session-2026-11-30
git checkout origin/backup/session-2026-11-30 -- backups/session-2026-11-30/git-bundle
git reset HEAD backups/

# 2. Stop ARTEX & Nexus (keep PostgreSQL running), then restore:
powershell -ExecutionPolicy Bypass -File .\backups\session-2026-11-30\git-bundle\RESTORE-FROM-GIT.ps1
```
*(All existing local API keys, `ARTEX_BRIDGE_TOKEN`, and ARTEX auth settings are automatically preserved and re-applied.)*
