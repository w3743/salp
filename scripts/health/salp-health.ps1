$log = Join-Path $env:LOCALAPPDATA 'Salp\health.log'
foreach ($e in @('local-stderr.log','c3743-stderr.log')) {
  $p = Join-Path $env:LOCALAPPDATA "Salp\$e"
  if ((Get-Item $p -ErrorAction SilentlyContinue).Length -gt 5MB) { Move-Item $p "$p.1" -Force }
}
$sha = (Get-FileHash (Join-Path $env:LOCALAPPDATA 'Salp\bin\salp.exe') -Algorithm SHA256).Hash.Substring(0,12)
$s = Invoke-RestMethod -Uri http://127.0.0.1:8848/api/status -TimeoutSec 5 -ErrorAction SilentlyContinue
$sess = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object RemotePort -eq 11010).Count
$t = (Get-Content (Join-Path $env:APPDATA 'salp\desktop\agent\admin-token') -Raw).Trim()
$rooms = 0
try { $r = Invoke-RestMethod -Uri http://127.0.0.1:8848/api/desktop/voice/api/rooms -Headers @{Authorization="Bearer $t"} -TimeoutSec 5 -ErrorAction Stop; $rooms = @($r.rooms).Count } catch {}
Add-Content -Path $log -Value ("=== " + (Get-Date -Format o) + " === version=" + $s.version + " flp=" + $s.fabric_listen_port + " sessions11010=" + $sess + " rooms=" + $rooms + " sha=" + $sha + " sig=" + $s.voice_strict_sig + " replay=" + $s.voice_strict_replay)
$bpath = Join-Path (Split-Path $log -Parent) 'baseline.json'
if (Test-Path $bpath) {
  $b = Get-Content $bpath -Raw | ConvertFrom-Json
  if ($b.windows_sha -and $b.windows_sha -ne $sha) {
    Add-Content -Path $log -Value ("=== DRIFT sha=" + $sha + " baseline=" + $b.windows_sha + " ===")
  }
}