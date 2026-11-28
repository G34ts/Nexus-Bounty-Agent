<#
.SYNOPSIS
  Install optional zero-LLM-cost security enricher binaries for Nexus-Bounty-Agent:
    - gau               (lc/gau — official Windows amd64 release, 0 target traffic)
    - interactsh-client (projectdiscovery/interactsh — official Windows amd64 release)
    - trufflehog        (trufflesecurity/trufflehog — official Windows amd64 release)
    - jsluice           (BishopFox/jsluice — installed via `go install` when Go is present)
    - ffuf              (ffuf/ffuf — optional via -IncludeFfuf)

.DESCRIPTION
  Downloads official Windows amd64 binaries directly into `$env:LOCALAPPDATA\NexusBounty\bin`
  (or -InstallDir) without requiring Go for release-backed tools, and updates `config/tools.json`
  automatically if present.
#>
[CmdletBinding()]
param(
  [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'NexusBounty\bin'),
  [string]$RepoRoot = '',
  [switch]$IncludeFfuf,
  [switch]$SkipTrufflehog,
  [switch]$NoConfigUpdate
)

$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path }
if (-not (Test-Path $InstallDir)) { New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null }
$headers = @{ 'User-Agent' = 'Nexus-Bounty-Agent' }
$installed = @{}

function Install-GitHubReleaseBinary {
  param(
    [string]$ToolName,
    [string]$Repo,
    [string]$AssetRegex,
    [string]$ExeName
  )
  Write-Host "[github release] $ToolName ($Repo)..." -ForegroundColor Yellow
  try {
    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers
    $asset = $rel.assets | Where-Object { $_.name -match $AssetRegex } | Select-Object -First 1
    if (-not $asset) { throw "No matching Windows amd64 asset ($AssetRegex) in $($rel.tag_name)" }

    $tmp = Join-Path $env:TEMP ("nexus-dl-$ToolName-" + (Get-Date -Format 'yyyyMMddHHmmss'))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
      $archive = Join-Path $tmp $asset.name
      Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $archive -UseBasicParsing -Headers $headers
      if ($archive -match '\.zip$') {
        Expand-Archive -Path $archive -DestinationPath $tmp -Force
      } elseif ($archive -match '\.tar\.gz$|\.tgz$') {
        & tar -xzf $archive -C $tmp
        if ($LASTEXITCODE -ne 0) { throw "tar extract failed ($LASTEXITCODE)" }
      } else {
        throw "Unsupported archive format: $($asset.name)"
      }
      $exe = Get-ChildItem $tmp -Filter $ExeName -Recurse -File | Select-Object -First 1
      if (-not $exe) { throw "$ExeName not found inside $($asset.name)" }
      $dest = Join-Path $InstallDir $ExeName
      Copy-Item $exe.FullName $dest -Force
      $script:installed[$ToolName] = ($dest -replace '\\', '/')
      Write-Host "    OK: $dest ($($rel.tag_name))" -ForegroundColor Green
    } finally {
      Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
  } catch {
    Write-Warning "Failed to install ${ToolName}: $($_.Exception.Message)"
  }
}

Write-Host "==> Installing Nexus optional enrichers into $InstallDir" -ForegroundColor Cyan

Install-GitHubReleaseBinary -ToolName 'gau' -Repo 'lc/gau' -AssetRegex 'windows_amd64\.zip$' -ExeName 'gau.exe'
Install-GitHubReleaseBinary -ToolName 'interactsh-client' -Repo 'projectdiscovery/interactsh' -AssetRegex '^interactsh-client_.*windows_amd64\.zip$' -ExeName 'interactsh-client.exe'
if (-not $SkipTrufflehog) {
  Install-GitHubReleaseBinary -ToolName 'trufflehog' -Repo 'trufflesecurity/trufflehog' -AssetRegex 'windows_amd64\.tar\.gz$' -ExeName 'trufflehog.exe'
}
if ($IncludeFfuf) {
  Install-GitHubReleaseBinary -ToolName 'ffuf' -Repo 'ffuf/ffuf' -AssetRegex 'windows_amd64\.zip$' -ExeName 'ffuf.exe'
}

# BishopFox/jsluice has no prebuilt GitHub release; build via Go when available.
$go = Get-Command go -ErrorAction SilentlyContinue
if ($go) {
  Write-Host "[go install] jsluice <- github.com/BishopFox/jsluice/cmd/jsluice@latest" -ForegroundColor Yellow
  $prevGoBin = $env:GOBIN
  $env:GOBIN = $InstallDir
  try {
    & go install github.com/BishopFox/jsluice/cmd/jsluice@latest
    $jl = Join-Path $InstallDir 'jsluice.exe'
    if ($LASTEXITCODE -eq 0 -and (Test-Path $jl)) {
      $installed['jsluice'] = ($jl -replace '\\', '/')
      Write-Host "    OK: $jl" -ForegroundColor Green
    } else {
      Write-Warning "go install jsluice failed (exit $LASTEXITCODE)"
    }
  } finally {
    $env:GOBIN = $prevGoBin
  }
} else {
  Write-Host "[skip] jsluice requires Go (no prebuilt release); install Go from https://go.dev/dl/ and re-run to add jsluice." -ForegroundColor DarkYellow
}

$toolsJson = Join-Path $RepoRoot 'config\tools.json'
if (-not $NoConfigUpdate -and $installed.Count -gt 0) {
  $cfg = @{}
  if (Test-Path $toolsJson) {
    try {
      $parsed = Get-Content $toolsJson -Raw | ConvertFrom-Json
      foreach ($p in $parsed.PSObject.Properties) { $cfg[$p.Name] = $p.Value }
    } catch {}
  }
  foreach ($kv in $installed.GetEnumerator()) { $cfg[$kv.Key] = $kv.Value }
  $jsonOut = $cfg | ConvertTo-Json -Depth 4
  [System.IO.File]::WriteAllText($toolsJson, $jsonOut + "`n", [System.Text.UTF8Encoding]::new($false))
  Write-Host "`nUpdated $toolsJson with $($installed.Count) installed optional tool(s)." -ForegroundColor Green
}

Write-Host "`nDone! Verify via GET /api/health -> optionalTools." -ForegroundColor Cyan
