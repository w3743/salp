# Salp one-line installer for Windows (PowerShell 5.1+ / 7+)
# Usage: irm https://w3743.github.io/salp/install.ps1 | iex
param(
    [string]$Version = $env:SALP_VERSION,
    [switch]$VerifyOnly
)

$ErrorActionPreference = "Stop"
$Repo = "w3743/salp"
$FallbackManifest = "https://w3743.github.io/salp/official-fallback-v2.json"

function Resolve-SalpArch {
    $raw = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    switch ($raw) {
        "x64"   { return "amd64" }
        "amd64" { return "amd64" }
        "arm64" { return "arm64" }
        default { throw "Unsupported Windows architecture: $raw" }
    }
}

function Resolve-SalpTag {
    param([string]$Requested)
    if ($Requested -and $Requested.Trim() -ne "") {
        $t = $Requested.Trim()
        if (-not $t.StartsWith("v")) { $t = "v$t" }
        return $t
    }
    try {
        $latest = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "salp-installer" } -TimeoutSec 15
        if ($latest.tag_name) { return [string]$latest.tag_name }
    } catch {
        Write-Warning "GitHub API unavailable, falling back to mirror manifest..."
    }
    $manifest = Invoke-RestMethod -Uri $FallbackManifest -TimeoutSec 15
    if (-not $manifest.core_version) {
        throw "Could not determine latest Salp release version."
    }
    $v = [string]$manifest.core_version
    if (-not $v.StartsWith("v")) { $v = "v$v" }
    return $v
}

$arch = Resolve-SalpArch
$tag = Resolve-SalpTag -Requested $Version
$asset = "salp-windows-$arch.zip"
$baseUrl = "https://github.com/$Repo/releases/download/$tag"

$localApp = $env:LOCALAPPDATA
if (-not $localApp) {
    $localApp = [Environment]::GetFolderPath("LocalApplicationData")
}
$installDir = Join-Path $localApp "Salp\bin"
$targetExe = Join-Path $installDir "salp.exe"
$tmpDir = Join-Path $env:TEMP ("salp-install-" + [Guid]::NewGuid().ToString("N"))

try {
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    $zipPath = Join-Path $tmpDir $asset
    $sumsPath = Join-Path $tmpDir "SHA256SUMS"

    Write-Host "Downloading Salp $tag ($asset)..."
    Invoke-WebRequest -Uri "$baseUrl/$asset" -OutFile $zipPath -UseBasicParsing
    Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS" -OutFile $sumsPath -UseBasicParsing

    $expectedLine = Get-Content $sumsPath | Where-Object { $_ -match "\s+\*?$([Regex]::Escape($asset))$" } | Select-Object -First 1
    if (-not $expectedLine) {
        throw "Checksum entry for $asset not found in SHA256SUMS."
    }
    $expectedHash = ($expectedLine -split "\s+")[0].Trim().ToLowerInvariant()
    $actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 verification failed for $asset (expected $expectedHash, got $actualHash)."
    }

    # SALP-L4 cross-channel: compare against the signed fallback manifest
    # (artifact_sha256) when the release carries it; missing manifest warns.
    $osArch = "windows/$arch"
    $manifestPath = Join-Path $tmpDir "official-fallback-v2.json"
    try {
        Invoke-WebRequest -Uri "$baseUrl/official-fallback-v2.json" -OutFile $manifestPath -UseBasicParsing
        $manifest = Get-Content $manifestPath -Raw | ConvertFrom-Json
        $entry = $manifest.artifacts.$osArch
        if ($entry -and $entry.artifact_sha256) {
            if ($entry.artifact_sha256 -ne $actualHash) {
                throw "Manifest cross-check failed for $osArch (manifest $($entry.artifact_sha256), zip $actualHash)."
            }
            Write-Host "Cross-channel manifest check passed for $osArch."
        }
    } catch {
        Write-Warning "official-fallback-v2.json not on the release yet (mirror stage-2 pending); SHA256SUMS channel alone."
    }

    if ($VerifyOnly) {
        Write-Host "Verification only ($asset sha $actualHash); not installing."
        return
    }

    $extractDir = Join-Path $tmpDir "extract"
    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force
    $extractedExe = Join-Path $extractDir "salp.exe"
    if (-not (Test-Path $extractedExe)) {
        throw "salp.exe not found inside $asset."
    }

    New-Item -ItemType Directory -Force -Path $installDir | Out-Null
    & $extractedExe install | Out-Null

    # Ensure current PowerShell session can run `salp` immediately.
    $parts = $env:Path -split ";" | Where-Object { $_.Trim() -ne "" }
    $hasDir = $parts | Where-Object { $_.TrimEnd("\") -ieq $installDir.TrimEnd("\") }
    if (-not $hasDir) {
        $env:Path = "$installDir;$env:Path"
    }

    Write-Host "Installed Salp $tag to $targetExe"
    & $targetExe version
    Write-Host "Run 'salp' in any terminal to open Salp."
} finally {
    if (Test-Path $tmpDir) {
        Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
    }
}
