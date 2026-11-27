# Handover — 2026-11-27 (Cairn Upgrades, `$0` Playbooks Generator, Phase 3B Fix & OneDoc Session)

**Date:** 2026-11-27 (UTC+07:00)  
**Latest `main` commit:** `d85b7c6` (plus this handover doc)  
**Latest transfer backup branch:** `origin/backup/session-2026-11-27` (`backups/session-2026-11-27-final/git-bundle/`, secret-scrubbed)

---

## 1. What Landed Today (`94295ee..d85b7c6`)

1. **Pulled & Restored Other Endpoint State:**
   - Merged Phases 1–4.7 + Phase 3 modularization + DeepSeek 3-pass confirmation (`94295ee`).
   - Restored `backup/session-2026-11-27` (Infomaniak Task #14 with 3 Medium findings & 71.4% coverage; DeepSeek v4.1 Flash `#19` default + DeepSeek v4 Pro `#20` on `planner`/`mainagent`/`retester`; `ARTEX_LLM_PROFILE_IDS=19,20,14`, `ARTEX_LLM_ROTATE=0`).
2. **Phase 3B Scan Pipeline Regression Fixes:**
   - Exported missing `readLines` (+ added missing `require('node:fs')`) from `lib/endpoint-funnel.js` and `rewriteLabAlias` from `lib/scope-firewall.js`, and wired both back into `server.js`.
3. **3 Cairn-Inspired Upgrades (without adding Cairn's AGPL runtime):**
   - **Graceful `90s` Conclude / Flush before Pause:** `lib/artex-watchdog.js` (`buildConcludePrompt`, `markConcluding`), `POST /api/artex/tasks/:id/control` (`action: 'conclude'`), and **`Flush & pause (90s)`** button in the ARTEX terminal.
   - **One-Click Live `Drop Hint` Steering Bar:** `POST /api/artex/tasks/:id/hints` + `dropTaskHint()` / `sendIntentMessage()` targeting either the active worker `intent:<id>` or the exploration board without pausing.
   - **Focused `max_intents=2` Planner Cap:** Updated live ARTEX `planner` prompt (`agent_prompts` v2, `current_prompt_id = 13`), `config/artex/skills/nexus-bounty/SKILL.md`, and `lib/artex-client.js` handoff goals.
4. **Zero-Token Attack Playbook & A→B Chain Generator (`Playbooks ($0)`):**
   - `lib/attack-playbooks.js` + `GET /api/artex/playbooks` + **`Playbooks ($0)`** tray in the Hint bar with one-click **`Drop as hint`** cards respecting program exclusions.

---

## 2. Active Engagement State (OneDoc — Cleanly Paused)

- **Active scope (`config/scope-targets.json`):** Enforced 4 exact hosts (`www.onedoc.ch`, `api.onedoc.ch`, `pro.onedoc.ch`, `telehealth.onedoc.ch`), `<= 5 req/s`, `User-Agent: -BugBounty-onedoc-31337`, **Dr Bug Bounty** (`pcpcn/dr-bug-bounty`) only.
- **Completed Nexus scan:** `scan_mwydk4nf_7974b4` (`www.onedoc.ch`, 40 public pages, 0 API injection points).
- **ARTEX Task #15 (`Nexus: www.onedoc.ch (gaps)`):** Cleanly `paused` (`in_flight=0`).
- **Recommended next steps on the other endpoint:**
  1. Scan `api.onedoc.ch` and `pro.onedoc.ch` in Nexus (`<= 5 req/s`).
  2. Register 2 owned test patient accounts via **Dr Bug Bounty** only (`Patient A` & `Patient B`).
  3. Run Nexus's **Role Access Matrix** (\$0 tokens) and drop targeted BOLA / `telehealth` room / `pro.onedoc.ch` hints via **`Playbooks ($0)`** into DeepSeek Flash (`#19`).

---

## 3. Restore Latest Session on the Other Endpoint

```powershell
# 1. Pull latest code on main + fetch the updated 2026-11-27 final backup bundle
git pull --ff-only origin main
git fetch origin backup/session-2026-11-27
git checkout origin/backup/session-2026-11-27 -- backups/session-2026-11-27-final/git-bundle
git reset HEAD backups/

# 2. Stop ARTEX & Nexus (keep PostgreSQL running), then restore:
powershell -ExecutionPolicy Bypass -File .\backups\session-2026-11-27-final\git-bundle\RESTORE-FROM-GIT.ps1
```
*(All existing local API keys for Claude Platform & Tokenizer.id, `ARTEX_BRIDGE_TOKEN`, and ARTEX auth settings are automatically preserved and re-applied.)*
