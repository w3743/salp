#!/bin/bash
# deploy-fleet.sh: build tagged binaries and deploy the salp fleet (local, C3743, VPS).
#
# Idempotent: a node already running the built version is skipped unless --force.
# Deterministic Windows sequence per node: stop -> wait-empty -> move-aside -> copy ->
# start scheduled task -> poll /api/status version. VPS uses systemd stop/replace/start.
#
# Usage: scripts/deploy-fleet.sh [--force]
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
STAGE="${TMPDIR:-/tmp}/wxwork-deploy-fleet"
mkdir -p "$STAGE"
FORCE=0
if [ "${1:-}" = "--force" ]; then FORCE=1; fi

V="$(git -C "$REPO" describe --tags --always)"
WIN_STAGE="$(cygpath -w "$STAGE")"
echo "== deploy-fleet: version $V force=$FORCE"
( cd "$REPO" && GOOS=windows GOARCH=amd64 go build -trimpath -tags builtin_official_plugins \
  -ldflags="-s -w -X github.com/w3743/salp/internal/agentcli.Version=$V" -o "$WIN_STAGE/salp.exe" ./cmd/salp )
( cd "$REPO" && GOOS=linux GOARCH=amd64 go build -trimpath -tags builtin_official_plugins \
  -ldflags="-s -w -X github.com/w3743/salp/internal/agentcli.Version=$V" -o "$WIN_STAGE/salp-linux" ./cmd/salp )

ver_local() { powershell -NoProfile -Command "(Invoke-RestMethod -Uri http://127.0.0.1:8848/api/status -TimeoutSec 5).version" 2>/dev/null | tr -d '\r' || true; }
ver_c3743() {
  local out
  out="$(ssh -o BatchMode=yes -o ConnectTimeout=6 wangj@10.126.126.50 "curl.exe -sS -m 5 http://127.0.0.1:8848/api/status" 2>/dev/null | python -c "import json,sys; print(json.load(sys.stdin).get('version',''))" | tr -d '\r' || true)"
  [ -n "$out" ] || out="$(ssh -o BatchMode=yes -o ConnectTimeout=6 wangj@10.126.126.50 "curl.exe -sS -m 5 http://127.0.0.1:8848/api/status" 2>/dev/null | python -c "import json,sys; print(json.load(sys.stdin).get('version',''))" | tr -d '\r' || true)"
  echo "$out"
}
ver_vps() { ssh -o BatchMode=yes -o ConnectTimeout=6 relay-us "curl -sS -m 5 http://127.0.0.1:18848/api/status | python3 -c \"import json,sys; print(json.load(sys.stdin).get('version',''))\" | tr -d '\r' 2>/dev/null || true"; }

deploy_local() {
  if [ "$FORCE" = 0 ] && [ "$(ver_local)" = "$V" ]; then echo "== local: already $V, skip"; return 0; fi
  # Transient ssh/powershell hiccups can leave a node on the old build (seen
  # once on the VPS step): verify after the push and retry once on mismatch.
  local got=""
  for attempt in 1 2; do
    powershell -NoProfile -Command "Stop-Process -Name salp -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 3; for (\$i=0; \$i -lt 20; \$i++) { if (-not (Get-Process salp -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Seconds 1 }; Copy-Item '$WIN_STAGE\salp.exe' C:\Users\S3743\AppData\Local\Salp\bin\salp.exe -Force; Start-ScheduledTask -TaskName salp-local-bootstrap; Start-Sleep -Seconds 10" >/dev/null 2>&1 || true
    got="$(ver_local)"
    [ "$got" = "$V" ] && break
    echo "== local: attempt $attempt left '$got', retrying"
  done
  if [ -z "$got" ] && [ -f /c/Users/S3743/AppData/Local/Salp/salp-local-health.ps1 ]; then
    # The scheduler-spawned bootstrap wrapper dies silently on this host; the
    # health script's HEAL path (Start-Process) is the proven survivor.
    powershell -NoProfile -File C:/Users/S3743/AppData/Local/Salp/salp-local-health.ps1 >/dev/null 2>&1 || true
    got="$(ver_local)"
  fi
  echo "== local deployed: $got"
}

deploy_c3743() {
  if [ "$FORCE" = 0 ] && [ "$(ver_c3743)" = "$V" ]; then echo "== c3743: already $V, skip"; return 0; fi
  local got=""
  for attempt in 1 2; do
    ssh -o BatchMode=yes -o ConnectTimeout=6 wangj@10.126.126.50 "cat > C:/Users/wangj/AppData/Local/Temp/salp-fleet-new.exe" < "$STAGE/salp.exe"
    ssh -o BatchMode=yes -o ConnectTimeout=6 wangj@10.126.126.50 'powershell -NoProfile -Command "Stop-Process -Name salp -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 3; for (\$i=0; \$i -lt 20; \$i++) { if (-not (Get-Process salp -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Seconds 1 }; Move-Item C:\Users\wangj\AppData\Local\Salp\bin\salp.exe C:\Users\wangj\AppData\Local\Salp\bin\salp.exe.bak-fleet -Force -ErrorAction SilentlyContinue; Copy-Item C:\Users\wangj\AppData\Local\Temp\salp-fleet-new.exe C:\Users\wangj\AppData\Local\Salp\bin\salp.exe -Force; Start-ScheduledTask -TaskName salp-installed-bootstrap; Start-Sleep -Seconds 10"' >/dev/null 2>&1 || true
    got="$(ver_c3743)"
    [ "$got" = "$V" ] && break
    echo "== c3743: attempt $attempt left '$got', retrying"
  done
  echo "== c3743 deployed: $got"
}

deploy_vps() {
  if [ "$FORCE" = 0 ] && [ "$(ver_vps)" = "$V" ]; then echo "== vps: already $V, skip"; return 0; fi
  local got=""
  for attempt in 1 2; do
    ssh -o BatchMode=yes -o ConnectTimeout=6 relay-us "cat > /root/salp-fleet-new" < "$STAGE/salp-linux"
    ssh -o BatchMode=yes -o ConnectTimeout=6 relay-us 'systemctl stop salp-vps; mv /root/salp-test /root/salp-test.bak-fleet; mv /root/salp-fleet-new /root/salp-test; chmod +x /root/salp-test; systemctl start salp-vps; sleep 12' >/dev/null 2>&1 || true
    got="$(ver_vps)"
    [ "$got" = "$V" ] && break
    echo "== vps: attempt $attempt left '$got', retrying"
  done
  echo "== vps deployed: $got"
}

deploy_local
deploy_c3743
deploy_vps

# health scripts are version-controlled in scripts/health/ (#94) and pushed to
# the nodes on every deploy run: parameterized ps1 (env-derived paths, works on
# both Windows nodes) and the VPS mesh probe (with drift self-check).
HDIR="$(cd "$(dirname "$0")" && pwd)/health"
cp "$HDIR/salp-health.ps1" "/c/Users/S3743/AppData/Local/Salp/salp-local-health.ps1"
cp "$HDIR/salp-win-config-backup.ps1" "/c/Users/S3743/AppData/Local/Salp/salp-win-config-backup.ps1"
ssh -o BatchMode=yes -o ConnectTimeout=6 wangj@10.126.126.50 "cat > C:/Users/wangj/AppData/Local/Salp/salp-c3743-health.ps1" < "$HDIR/salp-health.ps1"
ssh -o BatchMode=yes -o ConnectTimeout=6 wangj@10.126.126.50 "cat > C:/Users/wangj/AppData/Local/Salp/salp-win-config-backup.ps1" < "$HDIR/salp-win-config-backup.ps1"
ssh -o BatchMode=yes -o ConnectTimeout=6 relay-us "cat > /usr/local/bin/salp-mesh-health.sh" < "$HDIR/salp-mesh-health.sh"
ssh -o BatchMode=yes -o ConnectTimeout=6 relay-us "cat > /usr/local/bin/salp-backup.sh" < "$HDIR/salp-backup.sh"
ssh -o BatchMode=yes -o ConnectTimeout=6 relay-us "chmod +x /usr/local/bin/salp-mesh-health.sh /usr/local/bin/salp-backup.sh"
# hub-gz hosts only the easytier health scripts (not salp baseline consumers)
# and is the one push target whose reachability is independent of the three
# deploy steps above — a hub failure must not abort the baseline write (F2).
ssh -o BatchMode=yes -o ConnectTimeout=6 hub-gz "sudo tee /usr/local/bin/easytier-health.sh >/dev/null" < "$HDIR/easytier-health.sh" || echo "== WARN hub-gz easytier-health push failed (non-fatal)"
ssh -o BatchMode=yes -o ConnectTimeout=6 hub-gz "sudo tee /usr/local/bin/health-log-backup.sh >/dev/null" < "$HDIR/easytier-health-log-backup.sh" || echo "== WARN hub-gz health-log-backup push failed (non-fatal)"
ssh -o BatchMode=yes -o ConnectTimeout=6 hub-gz "sudo chmod +x /usr/local/bin/easytier-health.sh /usr/local/bin/health-log-backup.sh" || echo "== WARN hub-gz chmod failed (non-fatal)"

# sha baseline automation (#93): record per-platform sha of the deployed binaries
# and push baseline.json next to each node's health script so every health run
# self-checks drift (no manual log-reading chore per deploy).
collect_win_sha() { powershell -NoProfile -Command "(Get-FileHash C:\Users\S3743\AppData\Local\Salp\bin\salp.exe -Algorithm SHA256).Hash.Substring(0,12)" 2>/dev/null | tr -d '\r' || true; }
collect_linux_sha() { ssh -o BatchMode=yes -o ConnectTimeout=6 relay-us 'sha256sum /root/salp-test | cut -c1-12' 2>/dev/null | tr -d '\r' || true; }
# F1: an empty sha silently disables drift detection in the health scripts
# (they guard on non-empty), so retry once and warn loudly when still empty.
win_sha="$(collect_win_sha)"
[ -n "$win_sha" ] || win_sha="$(collect_win_sha)"
linux_sha="$(collect_linux_sha)"
[ -n "$linux_sha" ] || linux_sha="$(collect_linux_sha)"
if [ -z "$win_sha" ] || [ -z "$linux_sha" ]; then
  echo "== WARN baseline sha incomplete (windows='$win_sha' linux='$linux_sha') — drift detection degraded until the next successful deploy"
fi
BASELINE="{\"version\":\"$V\",\"windows_sha\":\"$win_sha\",\"linux_sha\":\"$linux_sha\"}"
# F11: temp+mv keeps concurrent health readers from seeing a truncated file.
baseline_local="/c/Users/S3743/AppData/Local/Salp/baseline.json"
printf '%s' "$BASELINE" > "$baseline_local.tmp" && mv -f "$baseline_local.tmp" "$baseline_local"
ssh -o BatchMode=yes -o ConnectTimeout=6 wangj@10.126.126.50 "cat > C:/Users/wangj/AppData/Local/Salp/baseline.json" <<< "$BASELINE"
ssh -o BatchMode=yes -o ConnectTimeout=6 relay-us "cat > /root/salp-mesh-baseline.json" <<< "$BASELINE"
echo "== baseline: windows=$win_sha linux=$linux_sha version=$V"
echo "== deploy-fleet done"