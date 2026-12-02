<#
.SYNOPSIS
  Restore the 2026-12-02 Nexus + ARTEX session backup (Tasks #1-#22,
  including paused Task #22 staging.hosted.mender.io (auth-bola) + Finding #6,
  Task #20 gotinder.com, Task #19 vimeo.com, Task #18 api.aegeanair.com,
  Neon #14 Planner + DeepSeek v4.1 Flash #19 Worker, Planner/Worker v3 prompts,
  Nexus 14-tool MCP #24, and both ARTEX skills).

.DESCRIPTION
  Automatically captures and re-applies THIS endpoint's existing:
    - LLM provider API keys (matching by base_url)
    - ARTEX login settings (`auth.password_hash`, `auth.password_version`, `python_interpreter`, `global_proxy`)
    - Local `nexus` MCP server config (`ARTEX_BRIDGE_TOKEN`)

  IMPORTANT: Stop ARTEX and Nexus BEFORE running this script (keep PostgreSQL running).
#>
[CmdletBinding()]
param(
  [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path,
  [string]$PgBinDir = 'C:\Users\Josua\AppData\Local\hermes\cache\scratch\artex-test\pgsql\pgsql\bin',
  [string]$PgHost = '127.0.0.1',
  [int]$PgPort = 5433,
  [string]$PgUser = 'artex',
  [string]$PgDb = 'artex',
  [string]$ArtexDataDir = 'C:\Users\Josua\AppData\Local\hermes\cache\scratch\artex-test\artex\artex-0.7.0-windows-amd64\data',
  [string]$ArtexSkillsDir = 'C:\Users\Josua\AppData\Local\hermes\cache\scratch\artex-test\artex\artex-0.7.0-windows-amd64\skills',
  [switch]$SkipPostgres,
  [switch]$SkipArtexData,
  [switch]$SkipNexusDb,
  [switch]$SkipConfigs
)

$ErrorActionPreference = 'Stop'
$bundleDir = $PSScriptRoot
$psql = Join-Path $PgBinDir 'psql.exe'
$env:PGCLIENTENCODING = 'UTF8'

Write-Host "==> Restoring 2026-12-02 session bundle from $bundleDir" -ForegroundColor Cyan

# 1. Restore ARTEX PostgreSQL DB (preserving existing machine auth, API keys, python_interpreter & MCP)
if (-not $SkipPostgres) {
  if (-not (Test-Path $psql)) { throw "psql.exe not found at $psql (pass -PgBinDir)" }
  $sqlGz = Join-Path $bundleDir 'artex-db-sanitized.sql.gz'
  if (-not (Test-Path $sqlGz)) { throw "Missing $sqlGz" }

  $tmpDir = Join-Path $env:TEMP ("artex-restore-" + (Get-Date -Format 'yyyyMMddHHmmss'))
  New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
  try {
    $savedSettings = try { & $psql -h $PgHost -p $PgPort -U $PgUser -d $PgDb -t -A -c "SELECT COALESCE(json_agg(json_build_object('key', key, 'value', value)), '[]'::json) FROM public.settings WHERE key IN ('auth.password_hash','auth.password_version','python_interpreter','global_proxy');" 2>$null } catch { '[]' }
    $savedKeys = try { & $psql -h $PgHost -p $PgPort -U $PgUser -d $PgDb -t -A -c "SELECT COALESCE(json_agg(DISTINCT jsonb_build_object('base_url', base_url, 'api_key', api_key, 'api_key_hint', api_key_hint)), '[]'::json) FROM public.llm_profiles WHERE api_key <> '';" 2>$null } catch { '[]' }
    $savedMcp = try { & $psql -h $PgHost -p $PgPort -U $PgUser -d $PgDb -t -A -c "SELECT COALESCE(json_agg(row_to_json(m)), '[]'::json) FROM public.mcp_servers m WHERE name = 'nexus';" 2>$null } catch { '[]' }

    $tmpSql = Join-Path $tmpDir 'restore.sql'
    node -e "const fs=require('fs'),zlib=require('zlib'); fs.writeFileSync(process.argv[2], zlib.gunzipSync(fs.readFileSync(process.argv[1])));" $sqlGz $tmpSql

    Write-Host "`n[1/4] Restoring sanitized ARTEX PostgreSQL DB..." -ForegroundColor Yellow
    & $psql -h $PgHost -p $PgPort -U $PgUser -d $PgDb -v ON_ERROR_STOP=1 -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
    & $psql -h $PgHost -p $PgPort -U $PgUser -d $PgDb -v ON_ERROR_STOP=1 -f $tmpSql | Out-Null

    $reapply = Join-Path $tmpDir 'reapply.sql'
    Set-Content (Join-Path $tmpDir 's.json') ($savedSettings -join '') -Encoding UTF8
    Set-Content (Join-Path $tmpDir 'k.json') ($savedKeys -join '') -Encoding UTF8
    Set-Content (Join-Path $tmpDir 'm.json') ($savedMcp -join '') -Encoding UTF8
    node -e "
      const fs = require('fs'), path = require('path');
      const d = process.argv[1];
      const esc = (s) => String(s ?? '').replace(/'/g, \"''\");
      const out = [];
      const readJ = (f) => { try { return JSON.parse(fs.readFileSync(path.join(d, f), 'utf8').trim() || '[]') || []; } catch { return []; } };
      for (const r of readJ('s.json')) out.push(\"INSERT INTO public.settings(key,value,updated_at) VALUES ('\" + esc(r.key) + \"','\" + esc(r.value) + \"',NOW()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value, updated_at=NOW();\");
      for (const k of readJ('k.json')) out.push(\"UPDATE public.llm_profiles SET api_key='\" + esc(k.api_key) + \"', api_key_hint='\" + esc(k.api_key_hint) + \"' WHERE base_url='\" + esc(k.base_url) + \"';\");
      for (const m of readJ('m.json')) {
        const envJ = typeof m.env === 'string' ? m.env : JSON.stringify(m.env || {});
        out.push(\"UPDATE public.mcp_servers SET transport='\" + esc(m.transport) + \"', command='\" + esc(m.command) + \"', url='\" + esc(m.url) + \"', env='\" + esc(envJ) + \"', enabled=true WHERE name='nexus';\");
      }
      fs.writeFileSync(process.argv[2], out.join('\n') + '\n', 'utf8');
    " $tmpDir $reapply
    & $psql -h $PgHost -p $PgPort -U $PgUser -d $PgDb -v ON_ERROR_STOP=1 -f $reapply | Out-Null
    Write-Host "    PostgreSQL restore OK (preserved existing local keys, auth & MCP config)." -ForegroundColor Green
  } finally {
    Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}

# 2. Restore ARTEX -data (supports split artex-data-*.tar.gz archives)
if (-not $SkipArtexData) {
  $tars = Get-ChildItem $bundleDir -Filter 'artex-data-*.tar.gz' -File | Sort-Object Name
  if ($tars.Count -gt 0) {
    Write-Host "`n[2/4] Extracting $($tars.Count) ARTEX -data archive(s) -> $ArtexDataDir..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path $ArtexDataDir | Out-Null
    foreach ($t in $tars) {
      & tar -xzf $t.FullName -C $ArtexDataDir
      if ($LASTEXITCODE -ne 0) { throw "tar extract failed for $($t.Name) ($LASTEXITCODE)" }
      Write-Host "    Extracted $($t.Name)"
    }
    Write-Host "    ARTEX -data restored OK." -ForegroundColor Green
  }
}

# 3. Restore Nexus SQLite DB
if (-not $SkipNexusDb) {
  $nxGz = Join-Path $bundleDir 'nexus-db-backup.sqlite.gz'
  $dstDb = Join-Path $RepoRoot 'database\nexus.db'
  if (Test-Path $nxGz) {
    Write-Host "`n[3/4] Restoring Nexus SQLite DB -> $dstDb..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path (Split-Path $dstDb -Parent) | Out-Null
    if (Test-Path $dstDb) { Copy-Item $dstDb "${dstDb}.pre-restore-$(Get-Date -Format 'yyyyMMdd-HHmmss').bak" -Force }
    foreach ($ext in @('-wal', '-shm')) { if (Test-Path "${dstDb}${ext}") { Remove-Item "${dstDb}${ext}" -Force } }
    node -e "const fs=require('fs'),zlib=require('zlib'); fs.writeFileSync(process.argv[2], zlib.gunzipSync(fs.readFileSync(process.argv[1])));" $nxGz $dstDb
    Write-Host "    Nexus SQLite restored OK." -ForegroundColor Green
  }
}

# 4. Restore engagement configs & ARTEX skills
if (-not $SkipConfigs) {
  $cfgDir = Join-Path $bundleDir 'config-snapshot'
  Write-Host "`n[4/4] Restoring engagement configs & ARTEX skills..." -ForegroundColor Yellow
  foreach ($kv in @{
    'scope-targets.json' = (Join-Path $RepoRoot 'config\scope-targets.json')
    'artex-links.json'   = (Join-Path $RepoRoot 'config\artex-links.json')
    'SKILL.md'           = (Join-Path $RepoRoot 'config\artex\skills\nexus-bounty\SKILL.md')
  }.GetEnumerator()) {
    $src = Join-Path $cfgDir $kv.Key
    if (Test-Path $src) {
      New-Item -ItemType Directory -Force -Path (Split-Path $kv.Value -Parent) | Out-Null
      Copy-Item $src $kv.Value -Force
    }
  }
  $progSrc = Join-Path $cfgDir 'programs'
  if (Test-Path $progSrc) {
    $progDst = Join-Path $RepoRoot 'config\programs'
    New-Item -ItemType Directory -Force -Path $progDst | Out-Null
    Copy-Item (Join-Path $progSrc '*') $progDst -Recurse -Force
  }
  $skillsSrc = Join-Path $cfgDir 'skills'
  if (Test-Path $skillsSrc) {
    $repoSkillsDst = Join-Path $RepoRoot 'config\artex\skills'
    New-Item -ItemType Directory -Force -Path $repoSkillsDst | Out-Null
    Copy-Item (Join-Path $skillsSrc '*') $repoSkillsDst -Recurse -Force
    if (Test-Path $ArtexSkillsDir) {
      Copy-Item (Join-Path $skillsSrc '*') $ArtexSkillsDir -Recurse -Force
    }
  }
  Write-Host "    Configs & ARTEX skills restored OK." -ForegroundColor Green
}

Write-Host "`nDone! Note: task_credentials secrets were scrubbed from the git bundle — re-enter test account tokens in ARTEX Task #22 before resuming." -ForegroundColor Yellow
Write-Host "Start ARTEX (:8787) and Nexus (:3000), refresh MCP #24, and resume Task #22 (staging.hosted.mender.io)." -ForegroundColor Green
