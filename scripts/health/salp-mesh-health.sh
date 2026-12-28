#!/bin/bash
# salp mesh health probe (VPS hub side): overlay probe + version + gossip room count.
LOG=/var/log/salp-mesh-health.log
TOK=$(cat /root/salp-vps/agent/admin-token | tr -d '[:space:]')
# F3 (REPORT-4): capture the HTTP status alongside the probe body so auth
# failures can be told apart from an unresponsive API or a real overlay
# disconnect.
PROBE_RAW=$(curl -sS -m 10 -w '\n%{http_code}' -X POST -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" -d '{}' http://127.0.0.1:18848/api/network/probe 2>/dev/null)
PROBE_STATUS="${PROBE_RAW##*$'\n'}"
PROBE="${PROBE_RAW%$'\n'*}"
VER=$(curl -sS -m 5 http://127.0.0.1:18848/api/status 2>/dev/null | python3 -c "import json,sys; print(json.load(sys.stdin).get('version',''))" 2>/dev/null)
FLAGS=$(curl -sS -m 5 http://127.0.0.1:18848/api/status 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin); print(str(d.get('voice_strict_sig'))+'-'+str(d.get('voice_strict_replay')))" 2>/dev/null)
ROOMS=$(curl -sS -m 5 -H "Authorization: Bearer $TOK" http://127.0.0.1:18848/api/desktop/voice/api/rooms 2>/dev/null | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('rooms',[])))" 2>/dev/null)
SHA=$(sha256sum /root/salp-test 2>/dev/null | cut -c1-12)
echo "=== $(date -Is) === probe=$PROBE status=$PROBE_STATUS version=$VER rooms=$ROOMS sha=$SHA flags=$FLAGS" >> "$LOG"
# systemd Restart=always covers crashes but not a hung process whose API
# stopped answering: restart the unit when the probe cannot confirm the
# overlay connection, then log the post-restart probe.
CONNECTED=$(printf '%s' "$PROBE" | python3 -c "import json,sys
try:
    d = json.load(sys.stdin)
except Exception:
    d = {}
print('yes' if d.get('connected') else 'no')" 2>/dev/null || echo no)
# F3: an auth-class failure (token missing/rotated) is not healable by
# restarting the unit — log it and skip HEAL. Empty/unparseable responses
# (API not answering) and genuine connected=false keep the heal semantics.
if [ "$PROBE_STATUS" = "401" ] || [ "$PROBE_STATUS" = "403" ]; then
  echo "=== WARN probe auth failed (status=$PROBE_STATUS, token?) — skip heal ===" >> "$LOG"
elif [ "$CONNECTED" != "yes" ]; then
  echo "=== HEAL probe not connected ($PROBE); restarting salp-vps.service ===" >> "$LOG"
  systemctl restart salp-vps.service >> "$LOG" 2>&1
  # A restarted node needs a few seconds to re-establish overlay and admission;
  # a single too-early probe reports connected=false as a timing artifact.
  PROBE2=""
  for attempt in 1 2 3; do
    sleep 8
    PROBE2=$(curl -sS -m 10 -X POST -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" -d '{}' http://127.0.0.1:18848/api/network/probe 2>/dev/null)
    printf '%s' "$PROBE2" | grep -q '"connected":true' && break
  done
  echo "=== post-restart probe=$PROBE2 (attempts=$attempt) ===" >> "$LOG"
fi
BASE=/root/salp-mesh-baseline.json
if [ -f "$BASE" ]; then
  BSHA=$(python3 -c "import json;print(json.load(open('$BASE')).get('linux_sha',''))" 2>/dev/null || true)
  # F1: an empty baseline sha used to skip the drift check silently.
  if [ -z "$BSHA" ]; then
    echo "=== WARN baseline linux_sha empty — drift detection disabled ===" >> "$LOG"
  elif [ "$BSHA" != "$SHA" ]; then
    echo "=== DRIFT sha=$SHA baseline=$BSHA ===" >> "$LOG"
  fi
fi