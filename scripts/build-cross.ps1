param([string]$OutDir = "dist/cross")
$ErrorActionPreference = "Stop"
$old = @($env:GOOS,$env:GOARCH,$env:CGO_ENABLED)
$version = if ($env:SALP_VERSION) { $env:SALP_VERSION } else { "dev" }
$roots = if ($env:SALP_UPDATE_ROOTS) { $env:SALP_UPDATE_ROOTS } else { "" }
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    $env:CGO_ENABLED = "0"
    foreach ($target in @("linux/amd64","linux/arm64","windows/amd64","windows/arm64","darwin/arm64")) {
        $env:GOOS,$env:GOARCH = $target.Split("/")
        $dir = Join-Path $OutDir ($target.Replace("/","-"))
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $name = if ($env:GOOS -eq "windows") { "salp.exe" } else { "salp" }
        $ldflags = "-s -w -X github.com/w3743/salp/internal/agentcli.Version=$version -X github.com/w3743/salp/internal/appnode.ReleaseUpdateRoots=$roots"
        go build -trimpath -tags builtin_official_plugins -ldflags $ldflags -o (Join-Path $dir $name) ./cmd/salp
        if ($LASTEXITCODE -ne 0) { throw "salp build failed for $target" }
        Write-Host "OK $target -> $dir"
    }
} finally {
    $env:GOOS,$env:GOARCH,$env:CGO_ENABLED = $old
    Pop-Location
}
