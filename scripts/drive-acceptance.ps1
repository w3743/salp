# Salp Drive closed-loop acceptance check.
# Usage (from repository root, with Go on PATH): pwsh ./scripts/drive-acceptance.ps1
#
# Runs the Drive package against real on-disk manifests/chunks and the real
# wire codec with the builtin_official_plugins build tag, plus the TUI trio of
# Drive states. Node-to-node transport in these tests is an in-memory pipe
# standing in for the private-network stream; a physical two-device run is
# still recorded separately (see docs/IM_WORKSPACE.md).
$ErrorActionPreference = "Stop"
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    $files = @(gofmt -l plugins/drive internal/tui | Where-Object { $_ })
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    if ($files) {
        Write-Error ("Unformatted Go files:`n" + ($files -join "`n"))
    }
    go vet -tags builtin_official_plugins ./plugins/drive ./internal/tui
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    go test -count=1 -timeout 300s -tags builtin_official_plugins -run 'TestReplicateFile3MiBAndOfflineIndependentCopy|TestDriveWireDuplicateDeliveryIsIdempotent|TestPushChunkRetriesTransientFailure|TestFetchRejectsCorruptChunkFromWire|TestLiveReplicaHealthAndConfirmHTTP|TestReplicateFailsWhenNoHolderAvailable|TestDriveStatusBarSeparatesLocalAndRemoteReplicas|TestStreamUploadDownloadResumeAndRestart|TestStreamUploadCancelAndMismatchCleanUp|TestStreamDownloadPullsMissingChunksFromPeerOnDemand|TestDriveStreamUploadRetriesChunkAndDownloadResumesRange' -v ./plugins/drive ./internal/tui
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    go test -count=1 -timeout 300s -tags builtin_official_plugins ./plugins/drive ./internal/tui
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}
