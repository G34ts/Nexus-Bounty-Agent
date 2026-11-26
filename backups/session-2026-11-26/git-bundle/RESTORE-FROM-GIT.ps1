<#
.SYNOPSIS
  Restore paused ARTEX Task #14 + Nexus history from the GitHub backup branch
  (`backup/session-2026-11-26`), preserving this machine's local API keys & bridge token!

.DESCRIPTION
  Before wiping the local `artex` PostgreSQL DB, this script automatically captures
  this machine's existing LLM API keys (by base_url) and MCP `ARTEX_BRIDGE_TOKEN`,
  restores the sanitized Task #14 database + ARTEX `-data` transcripts/tasks +
  Nexus SQLite DB + configs, and re-applies your local API keys & bridge token so
  you can immediately start ARTEX + Nexus and click "Continue directly" on Task #14!

  IMPORTANT: Stop ARTEX and Nexus on this endpoint BEFORE running this script
  (keep PostgreSQL running on port 5433).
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
  [string]$ArtexSkillDest = 'C:\Users\Josua\AppData\Local\hermes\cache\scratch\artex-test\artex\artex-0.7.0-windows-amd64\skills\nexus-bounty\SKILL.md',
  [string]$ApiKeyOverride = '',
  [switch]$SkipPostgres,
  [switch]$SkipArtexData,
  [switch]$SkipNexusDb,
  [switch]$SkipConfigs
)

$ErrorActionPreference = 'Stop'
$bundleDir = $PSScriptRoot
$psql = Join-Path $PgBinDir 'psql.exe'

Write-Host "==> Restoring paused Task #14 session bundle from $bundleDir" -ForegroundColor Cyan

# 1. Restore ARTEX PostgreSQL DB (preserving existing machine API keys & bridge token)
if (-not $SkipPostgres) {
  if (-not (Test-Path $psql)) { throw "psql.exe not found at $psql (pass -PgBinDir)" }
  $sqlGz = Join-Path $bundleDir 'artex-db-sanitized.sql.gz'
  if (-not (Test-Path $sqlGz)) { throw "Missing $sqlGz" }

  # Capture existing local API keys (per base_url) + local ARTEX_BRIDGE_TOKEN before restore
  $savedKeyByUrl = @{}
  $savedHintsByUrl = @{}
  try {
    $rows = & $psql -h $PgHost -p $PgPort -U $PgUser -d $PgDb -t -A -F '|' -c "SELECT base_url, api_key, api_key_hint FROM public.llm_profiles WHERE api_key <> '';" 2>$null
    foreach ($r in $rows) {
      $p = $r -split '\|', 3
      if ($p.Length -ge 2 -and $p[0] -and $p[1]) {
        $savedKeyByUrl[$p[0]] = $p[1]
        if ($p.Length -ge 3) { $savedHintsByUrl[$p[0]] = $p[2] }
      }
    }
  } catch { }
  $localBridgeToken = [Environment]::GetEnvironmentVariable('ARTEX_BRIDGE_TOKEN', 'User')
  if (-not $localBridgeToken) { $localBridgeToken = $env:ARTEX_BRIDGE_TOKEN }

  Write-Host "`n[1/4] Decompressing & restoring sanitized ARTEX PostgreSQL DB..." -ForegroundColor Yellow
  $tmpSql = Join-Path $env:TEMP "artex-restore-$(Get-Date -Format 'yyyyMMddHHmmss').sql"
  node -e "const fs=require('fs'),zlib=require('zlib'); fs.writeFileSync(process.argv[2], zlib.gunzipSync(fs.readFileSync(process.argv[1])));" $sqlGz $tmpSql
  try {
    & $psql -h $PgHost -p $PgPort -U $PgUser -d $PgDb -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
    & $psql -h $PgHost -p $PgPort -U $PgUser -d $PgDb -f $tmpSql | Out-Null
  } finally {
    Remove-Item $tmpSql -Force -ErrorAction SilentlyContinue
  }

  # Re-apply local API keys so ARTEX LLM profiles work immediately without re-typing
  if ($ApiKeyOverride) {
    $esc = $ApiKeyOverride.Replace("'", "''")
    $hint = if ($ApiKeyOverride.Length -ge 8) { $ApiKeyOverride.Substring(0,6) + '...' + $ApiKeyOverride.Substring($ApiKeyOverride.Length - 4) } else { '' }
    & $psql -h $PgHost -p $PgPort -U $PgUser -d $PgDb -c "UPDATE public.llm_profiles SET api_key = '$esc', api_key_hint = '$hint';" | Out-Null
    Write-Host "    Applied -ApiKeyOverride to all LLM profiles." -ForegroundColor Green
  } elseif ($savedKeyByUrl.Count -gt 0) {
    foreach ($u in $savedKeyByUrl.Keys) {
      $escU = $u.Replace("'", "''")
      $escK = $savedKeyByUrl[$u].Replace("'", "''")
      $escH = ([string]$savedHintsByUrl[$u]).Replace("'", "''")
      & $psql -h $PgHost -p $PgPort -U $PgUser -d $PgDb -c "UPDATE public.llm_profiles SET api_key = '$escK', api_key_hint = '$escH' WHERE base_url = '$escU';" | Out-Null
    }
    Write-Host "    Preserved & re-applied this endpoint's existing API key(s) for $($savedKeyByUrl.Count) provider URL(s)." -ForegroundColor Green
  } else {
    Write-Warning "    No existing API key found on this endpoint. Re-enter your API key in ARTEX Settings -> LLM Profiles (or re-run with -ApiKeyOverride 'sk-...')."
  }

  if ($localBridgeToken) {
    $escTok = $localBridgeToken.Replace("'", "''")
    & $psql -h $PgHost -p $PgPort -U $PgUser -d $PgDb -c "UPDATE public.mcp_servers SET env = replace(env::text, 'REDACTED_REFILL_ON_RESTORE', '$escTok')::jsonb WHERE env::text LIKE '%REDACTED_REFILL_ON_RESTORE%';" | Out-Null
    Write-Host "    Re-applied local ARTEX_BRIDGE_TOKEN into MCP server config." -ForegroundColor Green
  }
}

# 2. Restore ARTEX -data (transcripts, traffic, sessions, tasks/14)
if (-not $SkipArtexData) {
  $tarGz = Join-Path $bundleDir 'artex-data-task14.tar.gz'
  if (Test-Path $tarGz) {
    Write-Host "`n[2/4] Extracting artex-data-task14.tar.gz -> $ArtexDataDir..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path $ArtexDataDir | Out-Null
    & tar -xzf $tarGz -C $ArtexDataDir
    if ($LASTEXITCODE -ne 0) { throw "tar extract failed (exit=$LASTEXITCODE)" }
    Write-Host "    ARTEX -data restored OK." -ForegroundColor Green
  }
}

# 3. Restore Nexus SQLite database
if (-not $SkipNexusDb) {
  $nxGz = Join-Path $bundleDir 'nexus-db-backup.sqlite.gz'
  $dstDb = Join-Path $RepoRoot 'database\nexus.db'
  if (Test-Path $nxGz) {
    Write-Host "`n[3/4] Decompressing & restoring Nexus SQLite DB -> $dstDb..." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path (Split-Path $dstDb -Parent) | Out-Null
    if (Test-Path $dstDb) {
      Copy-Item $dstDb "${dstDb}.pre-restore-$(Get-Date -Format 'yyyyMMdd-HHmmss').bak" -Force
    }
    foreach ($ext in @('-wal', '-shm')) {
      if (Test-Path "${dstDb}${ext}") { Remove-Item "${dstDb}${ext}" -Force }
    }
    node -e "const fs=require('fs'),zlib=require('zlib'); fs.writeFileSync(process.argv[2], zlib.gunzipSync(fs.readFileSync(process.argv[1])));" $nxGz $dstDb
    Write-Host "    Nexus SQLite restored OK." -ForegroundColor Green
  }
}

# 4. Restore engagement configs
if (-not $SkipConfigs) {
  $cfgDir = Join-Path $bundleDir 'config-snapshot'
  Write-Host "`n[4/4] Restoring engagement config snapshots..." -ForegroundColor Yellow
  $copyMap = @{
    'scope-targets.json' = (Join-Path $RepoRoot 'config\scope-targets.json')
    'artex-links.json'   = (Join-Path $RepoRoot 'config\artex-links.json')
    'proposals.json'     = (Join-Path $RepoRoot 'config\research\proposals.json')
    'SKILL.md'           = (Join-Path $RepoRoot 'config\artex\skills\nexus-bounty\SKILL.md')
  }
  foreach ($k in $copyMap.Keys) {
    $src = Join-Path $cfgDir $k
    if (Test-Path $src) {
      New-Item -ItemType Directory -Force -Path (Split-Path $copyMap[$k] -Parent) | Out-Null
      Copy-Item $src $copyMap[$k] -Force
    }
  }
  $progSrc = Join-Path $cfgDir 'programs'
  if (Test-Path $progSrc) {
    $progDst = Join-Path $RepoRoot 'config\programs'
    New-Item -ItemType Directory -Force -Path $progDst | Out-Null
    Copy-Item (Join-Path $progSrc '*') $progDst -Recurse -Force
  }
  if ((Test-Path (Join-Path $cfgDir 'SKILL.md')) -and (Test-Path (Split-Path $ArtexSkillDest -Parent))) {
    Copy-Item (Join-Path $cfgDir 'SKILL.md') $ArtexSkillDest -Force
  }
  Write-Host "    Config snapshots restored OK." -ForegroundColor Green
}

Write-Host "`nAll done! Next steps to resume Task #14:" -ForegroundColor Green
Write-Host "  1. Ensure User env vars: ARTEX_LLM_PROFILE_IDS=14,11 and ARTEX_LLM_ROTATE=0"
Write-Host "  2. Start ARTEX (:8787) and Nexus (:3000)"
Write-Host "  3. Open http://localhost:3000 -> ARTEX -> Task 14 -> click 'Continue directly'!"
Write-Host "  4. Once verified, you can switch back to main and delete the transfer branch:"
Write-Host "       git checkout main && git push origin --delete backup/session-2026-11-26"
