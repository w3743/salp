# Cross-build Salp 2.0 daemon, CLI and desktop single-file binary.
# Usage (from repository root): pwsh ./scripts/build-cross.ps1 [-OutDir dist/cross]
param([string]$OutDir = "dist/cross")

$ErrorActionPreference = "Stop"
$moduleRoot = Split-Path -Parent $PSScriptRoot
Push-Location $moduleRoot
try {
    $targets = @(
        @{ OS = "linux"; Arch = "amd64" },
        @{ OS = "linux"; Arch = "arm64" },
        @{ OS = "windows"; Arch = "amd64" },
        @{ OS = "windows"; Arch = "arm64" }
    )
    foreach ($t in $targets) {
        $env:GOOS = $t.OS
        $env:GOARCH = $t.Arch
        $dir = Join-Path $OutDir ($t.OS + "-" + $t.Arch)
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $ext = if ($t.OS -eq "windows") { ".exe" } else { "" }
        go build -trimpath -ldflags "-s -w" -o (Join-Path $dir ("salpd" + $ext)) ./cmd/salpd
        if ($LASTEXITCODE -ne 0) { throw "salpd build failed for $($t.OS)/$($t.Arch)" }
        go build -trimpath -ldflags "-s -w" -o (Join-Path $dir ("salpctl" + $ext)) ./cmd/salpctl
        if ($LASTEXITCODE -ne 0) { throw "salpctl build failed for $($t.OS)/$($t.Arch)" }
        $desktopArgs = @("build", "-trimpath", "-ldflags", "-s -w", "-o", (Join-Path $dir ("salp-desktop" + $ext)))
        if ($t.OS -eq "windows") { $desktopArgs += "-tags"; $desktopArgs += "builtin_official_plugins" }
        $desktopArgs += "./cmd/salp-desktop"
        go @desktopArgs
        if ($LASTEXITCODE -ne 0) { throw "salp-desktop build failed for $($t.OS)/$($t.Arch)" }
        Write-Host "OK $($t.OS)/$($t.Arch) -> $dir"
    }
} finally {
    Remove-Item Env:GOOS -ErrorAction SilentlyContinue
    Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
    Pop-Location
}
