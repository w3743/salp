# Salp 2.0 cross-platform verification & regression check.
# Usage (from repository root): pwsh ./scripts/regression.ps1
$ErrorActionPreference = "Stop"
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    $files = @(gofmt -l . | Where-Object { $_ -and $_ -notmatch '^\.git[\\/]' })
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    if ($files) {
        Write-Error ("Unformatted Go files:`n" + ($files -join "`n"))
    }
    go vet ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    go test -count=1 -timeout 300s ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}
