# Resolve the AppData roots from the script's own location (the script lives in
# AppData\Local\Salp): under a SYSTEM principal $env:LOCALAPPDATA points at
# systemprofile, which silently broke every path.
$localApp = $env:LOCALAPPDATA
$appData = $env:APPDATA
$localParent = Split-Path $PSScriptRoot -Parent
if ((Split-Path $localParent -Leaf) -eq 'Local') {
  $localApp = $localParent
  $appData = Split-Path $localParent -Parent
}
$log = Join-Path $localApp 'Salp\health.log'
foreach ($e in @('local-stderr.log','c3743-stderr.log')) {
  $p = Join-Path $localApp "Salp\$e"
  if ((Get-Item $p -ErrorAction SilentlyContinue).Length -gt 5MB) { Move-Item $p "$p.1" -Force }
}
$sha = (Get-FileHash (Join-Path $localApp 'Salp\bin\salp.exe') -Algorithm SHA256).Hash.Substring(0,12)
$s = Invoke-RestMethod -Uri http://127.0.0.1:8848/api/status -TimeoutSec 5 -ErrorAction SilentlyContinue
if ($null -eq $s) {
  # SALP: a dead desktop node otherwise reports an empty line forever; restart
  # through whichever bootstrap task exists on this node and retry once.
  $taskName = 'salp-local-bootstrap'
  if (-not (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)) {
    $taskName = 'salp-installed-bootstrap'
  }
  if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    Add-Content -Path $log -Value ("=== HEAL restarting via " + $taskName + " ===")
    # Prefer the scheduler launch: the task runs under its own principal and
    # profile. This health script can run under SYSTEM (session 0), where a
    # Start-Process'd node loses the owner's DPAPI/session context: the healed
    # node then loads no account (systemprofile APPDATA) or, with the profile
    # env corrected by hand, hangs the API on the sealed-store path.
    Start-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 12
    $s = Invoke-RestMethod -Uri http://127.0.0.1:8848/api/status -TimeoutSec 5 -ErrorAction SilentlyContinue
    if ($null -eq $s) {
      # Fallback: the scheduler-spawned wrapper has exited silently on some
      # hosts; launch the task's own action directly with the owner's profile
      # env corrected (the task's principal context is not inherited that way).
      $act = (Get-ScheduledTask -TaskName $taskName).Actions[0]
      Add-Content -Path $log -Value ("=== HEAL fallback via Start-Process " + $taskName + " ===")
      $env:APPDATA = $appData
      $env:LOCALAPPDATA = $localApp
      $env:USERPROFILE = Split-Path $appData -Parent
      Start-Process -FilePath $act.Execute -ArgumentList @('-NoProfile', '-Command', $act.Arguments) -WindowStyle Hidden
      Start-Sleep -Seconds 12
      $s = Invoke-RestMethod -Uri http://127.0.0.1:8848/api/status -TimeoutSec 5 -ErrorAction SilentlyContinue
    }
  }
}
# WeChat library resync visibility (wechat-resync-capture skill §1): record the
# newest message_0.db mtime so a PC-library re-sync shows up in this health log
# and can be diffed against the recorded capture cutoff. Empty on nodes without
# the WeChat library.
$wechat = ""
try {
  $db = Get-ChildItem (Join-Path $env:USERPROFILE 'Documents\xwechat_files') -Directory -ErrorAction Stop |
    ForEach-Object { Join-Path $_.FullName 'db_storage\message\message_0.db' } |
    Where-Object { Test-Path $_ } |
    Get-Item -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
  if ($db) { $wechat = $db.LastWriteTime.ToString('yyyy-MM-dd HH:mm') }
} catch {}
$sess = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object RemotePort -eq 11010).Count
$t = (Get-Content (Join-Path $appData 'salp\desktop\agent\admin-token') -Raw).Trim()
$rooms = 0
try { $r = Invoke-RestMethod -Uri http://127.0.0.1:8848/api/desktop/voice/api/rooms -Headers @{Authorization="Bearer $t"} -TimeoutSec 5 -ErrorAction Stop; $rooms = @($r.rooms).Count } catch {}
Add-Content -Path $log -Value ("=== " + (Get-Date -Format o) + " === version=" + $s.version + " flp=" + $s.fabric_listen_port + " sessions11010=" + $sess + " rooms=" + $rooms + " sha=" + $sha + " sig=" + $s.voice_strict_sig + " replay=" + $s.voice_strict_replay + " wechat=" + $wechat)
$bpath = Join-Path (Split-Path $log -Parent) 'baseline.json'
if (Test-Path $bpath) {
  $b = Get-Content $bpath -Raw | ConvertFrom-Json
  # F1: an empty baseline sha used to skip the drift check silently.
  if (-not $b.windows_sha) {
    Add-Content -Path $log -Value "=== WARN baseline windows_sha empty — drift detection disabled ==="
  } elseif ($b.windows_sha -ne $sha) {
    Add-Content -Path $log -Value ("=== DRIFT sha=" + $sha + " baseline=" + $b.windows_sha + " ===")
  }
}