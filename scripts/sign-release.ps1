<#
.SYNOPSIS
    One-command local offline signing & mirror publication helper for Salp releases.

.DESCRIPTION
    Automates the stage-1 -> offline sign -> local verify -> release upload -> stage-2
    workflow without ever reading private keys into shell arguments, command history,
    logs, or the repository.

    Pass -DryRun to verify everything locally without uploading to GitHub or triggering
    stage-2 deployment.

.EXAMPLE
    pwsh ./scripts/sign-release.ps1 -Tag v0.0.12 -Sequence 12 -KeysDir C:\secure\salp-roots

.EXAMPLE
    pwsh ./scripts/sign-release.ps1 -Tag v0.0.12 -Sequence 12 -KeyFiles C:\secure\root1.key,C:\secure\root2.key -DryRun
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Tag,

    [Parameter(Mandatory = $true)]
    [uint64]$Sequence,

    [string]$KeysDir = $env:SALP_ROOT_KEYS_DIR,

    [string[]]$KeyFiles = @(),

    [string]$ManifestPath = "",

    [string]$Roots = "",

    [switch]$DryRun,

    [switch]$NoWait
)

$ErrorActionPreference = "Stop"

function Assert-SafeKeyPath {
    param(
        [string]$KeyPath,
        [string]$RepoRoot
    )
    $fullKey = [System.IO.Path]::GetFullPath($KeyPath)
    $fullRepo = [System.IO.Path]::GetFullPath($RepoRoot).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    if ($fullKey.StartsWith($fullRepo, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing key file inside the git repository: $fullKey. Move offline root keys outside the repo."
    }
    $item = Get-Item -LiteralPath $fullKey -Force
    if ($item.Length -le 0 -or $item.Length -gt 4096) {
        throw "Unexpected key file size ($($item.Length) bytes) for $fullKey; expected a seed file <= 4096 bytes."
    }
    if ($fullKey -match '(?i)\\(OneDrive|Dropbox|iCloudDrive|Nutstore|BaiduNetdisk)(\\|$)') {
        Write-Warning "Key file appears to be inside a cloud-sync folder: $fullKey. Consider moving it to an unsynced local directory."
    }
}

function Resolve-KeyFiles {
    param([string]$RepoRoot)
    if ($KeyFiles.Count -gt 0) {
        $resolved = @()
        foreach ($f in $KeyFiles) {
            if (-not (Test-Path -LiteralPath $f -PathType Leaf)) {
                throw "Key file not found: $f"
            }
            Assert-SafeKeyPath -KeyPath $f -RepoRoot $RepoRoot
            $resolved += (Resolve-Path -LiteralPath $f).Path
        }
        return $resolved
    }
    if (-not $KeysDir) {
        throw "Provide -KeyFiles <file1,file2> or -KeysDir <dir> (or set `$env:SALP_ROOT_KEYS_DIR)."
    }
    if (-not (Test-Path -LiteralPath $KeysDir -PathType Container)) {
        throw "Keys directory not found: $KeysDir"
    }
    $candidates = @(
        Get-ChildItem -LiteralPath $KeysDir -File |
            Where-Object { $_.Name -match '\.(key|seed|priv|txt)$' -or $_.Name -match 'root.*key' } |
            Sort-Object Name |
            Select-Object -ExpandProperty FullName
    )
    if ($candidates.Count -lt 2) {
        throw "Expected at least 2 key files in $KeysDir (found $($candidates.Count)). Pass -KeyFiles explicitly if needed."
    }
    foreach ($c in $candidates) {
        Assert-SafeKeyPath -KeyPath $c -RepoRoot $RepoRoot
    }
    return $candidates
}

function Wait-WorkflowRun {
    param(
        [string]$WorkflowFile,
        [datetime]$StartedAfterUtc
    )
    $deadline = (Get-Date).ToUniversalTime().AddMinutes(20)
    $runId = $null
    while ((Get-Date).ToUniversalTime() -lt $deadline) {
        $json = gh run list --workflow $WorkflowFile --limit 10 --json databaseId,createdAt,status,conclusion
        if ($LASTEXITCODE -ne 0) { throw "gh run list failed" }
        $runs = $json | ConvertFrom-Json
        $match = $runs | Where-Object { ([datetime]$_.createdAt).ToUniversalTime() -ge $StartedAfterUtc.AddSeconds(-15) } | Select-Object -First 1
        if ($match) {
            $runId = $match.databaseId
            break
        }
        Start-Sleep -Seconds 5
    }
    if (-not $runId) {
        throw "Timed out waiting for $WorkflowFile run to appear."
    }
    Write-Host "Watching workflow run $runId ($WorkflowFile)..."
    gh run watch $runId --exit-status
    if ($LASTEXITCODE -ne 0) {
        throw "Workflow run $runId failed."
    }
    return $runId
}

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
$tmp = Join-Path $env:TEMP ("salp-sign-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
        throw "gh CLI is required."
    }
    if ($Tag -notmatch '^v[0-9]') {
        throw "Tag must start with 'v' followed by version number (got: $Tag)."
    }

    $resolvedKeys = @(Resolve-KeyFiles -RepoRoot $repoRoot)
    Write-Host "Using $($resolvedKeys.Count) local key file(s) (contents are never printed)."

    # Resolve pinned public root keys (from parameter or GitHub repo variable).
    if (-not $Roots) {
        $Roots = (gh variable get SALP_FALLBACK_ROOT_PUBLIC_KEYS).Trim()
        if ($LASTEXITCODE -ne 0 -or -not $Roots) {
            throw "Failed to read SALP_FALLBACK_ROOT_PUBLIC_KEYS repo variable; pass -Roots explicitly."
        }
    }
    $rootArgs = @()
    foreach ($r in ($Roots -split ',')) {
        $trimmed = $r.Trim()
        if ($trimmed) { $rootArgs += "--root=$trimmed" }
    }
    if ($rootArgs.Count -lt 3) {
        throw "Expected at least 3 root public keys, got $($rootArgs.Count)."
    }

    # Ensure target GitHub Release exists.
    gh release view $Tag *> $null
    if ($LASTEXITCODE -ne 0) {
        throw "GitHub Release $Tag not found. Wait for release.yml to finish first."
    }

    # Build local salp.exe helper into temp dir.
    $salpExe = Join-Path $tmp "salp.exe"
    Write-Host "Building temporary salp CLI..."
    go build -o $salpExe ./cmd/salp
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }

    # Obtain unsigned official-fallback-v2.json.
    $workManifest = Join-Path $tmp "official-fallback-v2.json"
    if ($ManifestPath) {
        if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
            throw "Manifest file not found: $ManifestPath"
        }
        Copy-Item -LiteralPath $ManifestPath -Destination $workManifest -Force
        Write-Host "Using provided manifest: $ManifestPath"
    } else {
        $stage1Start = (Get-Date).ToUniversalTime()
        Write-Host "Dispatching stage-1 release-mirrors.yml (tag=$Tag, sequence=$Sequence)..."
        gh workflow run release-mirrors.yml -f "tag=$Tag" -f "sequence=$Sequence"
        if ($LASTEXITCODE -ne 0) { throw "Failed to dispatch stage-1 workflow" }
        $runId = Wait-WorkflowRun -WorkflowFile "release-mirrors.yml" -StartedAfterUtc $stage1Start
        $artDir = Join-Path $tmp "artifact"
        New-Item -ItemType Directory -Path $artDir | Out-Null
        gh run download $runId --name fallback-signing-input --dir $artDir
        if ($LASTEXITCODE -ne 0) { throw "Failed to download fallback-signing-input artifact from run $runId" }
        $dlManifest = Join-Path $artDir "official-fallback-v2.json"
        if (-not (Test-Path -LiteralPath $dlManifest -PathType Leaf)) {
            throw "official-fallback-v2.json not found in fallback-signing-input artifact."
        }
        Copy-Item -LiteralPath $dlManifest -Destination $workManifest -Force
    }

    # Download Release archives + SHA256SUMS and verify pending manifest matches actual Release binaries.
    $relDir = Join-Path $tmp "release"
    New-Item -ItemType Directory -Path $relDir | Out-Null
    Write-Host "Downloading Release assets for $Tag..."
    gh release download $Tag --dir $relDir --clobber --pattern "salp-*.tar.gz" --pattern "salp-*.zip" --pattern "SHA256SUMS"
    if ($LASTEXITCODE -ne 0) { throw "gh release download failed" }

    Write-Host "Verifying unsigned manifest matches Release binaries (pending mode)..."
    & $salpExe fallback verify-release --mode=pending "--tag=$Tag" "--seq=$Sequence" "--release-dir=$relDir" "--manifest=$workManifest" @rootArgs
    if ($LASTEXITCODE -ne 0) { throw "Pending release verification failed; aborting before signing." }

    # Sign using --key-file (no private key material on command line).
    $keyFileArgs = @($resolvedKeys | ForEach-Object { "--key-file=$_" })
    Write-Host "Signing manifest with local key files..."
    & $salpExe fallback sign-mirror $workManifest @keyFileArgs
    if ($LASTEXITCODE -ne 0) { throw "sign-mirror failed" }

    # Verify signed manifest locally against pinned production roots BEFORE uploading anything.
    Write-Host "Verifying signed manifest against pinned production roots..."
    & $salpExe fallback verify-release --mode=verify "--tag=$Tag" "--seq=$Sequence" "--release-dir=$relDir" "--manifest=$workManifest" @rootArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Signed manifest failed verification against SALP_FALLBACK_ROOT_PUBLIC_KEYS. Wrong key set or insufficient signatures."
    }

    if ($DryRun) {
        Write-Host "[DryRun] Local signing and verification PASSED. Skipping Release upload and stage-2 dispatch."
        return
    }

    Write-Host "Uploading signed official-fallback-v2.json to Release $Tag..."
    gh release upload $Tag $workManifest --clobber
    if ($LASTEXITCODE -ne 0) { throw "gh release upload failed" }

    $stage2Start = (Get-Date).ToUniversalTime()
    Write-Host "Dispatching stage-2 release-mirrors.yml (tag=$Tag, sequence=$Sequence, use_release_manifest=true)..."
    gh workflow run release-mirrors.yml -f "tag=$Tag" -f "sequence=$Sequence" -f "use_release_manifest=true"
    if ($LASTEXITCODE -ne 0) { throw "Failed to dispatch stage-2 workflow" }

    if ($NoWait) {
        Write-Host "Stage-2 workflow dispatched. Exiting because -NoWait was specified."
        return
    }
    [void](Wait-WorkflowRun -WorkflowFile "release-mirrors.yml" -StartedAfterUtc $stage2Start)
    Write-Host "DONE: $Tag (sequence=$Sequence) signed, uploaded, deployed, and verified."
} finally {
    Pop-Location
    if (Test-Path -LiteralPath $tmp) {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
}
