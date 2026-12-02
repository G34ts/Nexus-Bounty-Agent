# Session Backup — 2026-12-02 (Paused Task #22: `staging.hosted.mender.io`)

## What's Inside
- **`artex-db-sanitized.sql.gz`**: Full ARTEX PostgreSQL state (Tasks `#1–#22`, Findings `#1–#6` incl. Task `#22` Finding `#6`, Neon `#14` Planner + DeepSeek `#19` Worker bindings, Planner/Worker v3 prompts, Nexus 14-tool MCP `#24`, skills visibility). All API keys, auth hashes, MCP tokens, and `task_credentials` secrets are scrubbed.
- **`nexus-db-backup.sqlite.gz`**: Consistent online Nexus SQLite snapshot (`172` scans, `196` findings, including `staging.hosted.mender.io` scan `scan_mx5w4rrm_6f9db6`).
- **`artex-data-core.tar.gz`**: ARTEX `sessions/`, `spill/`, `transcripts/`, `exec-scripts/`.
- **`artex-data-tasks-18-22.tar.gz`**: ARTEX task workspaces for Tasks `#18` (`api.aegeanair.com`), `#19` (`vimeo.com`), `#20` (`gotinder.com`), `#22` (`staging.hosted.mender.io`, paused). *(Local proxy `traffic/_ca` private key is excluded from Git; ARTEX regenerates it on the new endpoint.)*
- **`config-snapshot/`**: `scope-targets.json`, `artex-links.json`, `programs/*` (incl. Northern.tech), and both ARTEX `SKILL.md` files (`nexus-bounty` + `evidence-and-workflow-discipline`).

## Restore on the Other Endpoint
1. Pull latest code on `main` AND fetch the backup branch:
   ```powershell
   git fetch origin main backup/session-2026-12-02
   git checkout main && git pull origin main
   git checkout origin/backup/session-2026-12-02 -- backups/session-2026-12-02/git-bundle
   ```
2. Stop **ARTEX** and **Nexus** (keep **PostgreSQL** on `:5433` running), then run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\backups\session-2026-12-02\git-bundle\RESTORE-FROM-GIT.ps1
   ```
   *(Your other endpoint's existing LLM API keys, ARTEX admin password, and local `nexus` MCP bridge token are preserved automatically.)*
3. Start **ARTEX (`:8787`)** and **Nexus (`:3000`)**.
4. Re-enter your 2 `staging.hosted.mender.io` test account tokens in Task `#22` (scrubbed for Git safety) and resume the paused Task `#22` sprint!
