# Session Backup — 2026-12-04 (Finding #6 Retests #1 & #2 Reproduced + Tasks #1–#24)

## Instant Access (No DB Restore Needed)
- **[`finding-6-retest-report.md`](./finding-6-retest-report.md)**: Complete Markdown export of **Finding #6** (`staging.hosted.mender.io` client-controlled trial plan), both **Retest #1 (conv #32)** & **Retest #2 (conv #33)** (`verdict: reproduced`), and the HackerOne submission draft!
- **[`finding-6-retests.json`](./finding-6-retests.json)**: Full redacted JSON payload of Finding #6 and both completed Retest records.

## Full Endpoint Restore (PostgreSQL + Nexus SQLite + ARTEX Workspaces)
1. Pull latest code on `main` and fetch this backup branch:
   ```powershell
   git fetch origin main backup/session-2026-12-04
   git checkout main
   git pull origin main
   git checkout origin/backup/session-2026-12-04 -- backups/session-2026-12-04/git-bundle
   ```
2. Stop **ARTEX** and **Nexus** (keep **PostgreSQL** on `:5433` running), then run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\backups\session-2026-12-04\git-bundle\RESTORE-FROM-GIT.ps1
   ```
   *(Automatically preserves the other endpoint's existing LLM API keys, ARTEX admin password, and local `nexus` MCP bridge token.)*
3. Start **ARTEX (`:8787`)** and **Nexus (`:3000`)** and refresh MCP `#24`.
