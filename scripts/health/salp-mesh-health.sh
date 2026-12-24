#!/bin/bash
# salp mesh health probe (VPS hub side): overlay probe + version + gossip room count.
LOG=/var/log/salp-mesh-health.log
TOK=$(cat /root/salp-vps/agent/admin-token | tr -d '[:space:]')
PROBE=$(curl -sS -m 10 -X POST -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" -d '{}' http://127.0.0.1:18848/api/network/probe 2>/dev/null)
VER=$(curl -sS -m 5 http://127.0.0.1:18848/api/status 2>/dev/null | python3 -c "import json,sys; print(json.load(sys.stdin).get('version',''))" 2>/dev/null)
FLAGS=$(curl -sS -m 5 http://127.0.0.1:18848/api/status 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin); print(str(d.get('voice_strict_sig'))+'-'+str(d.get('voice_strict_replay')))" 2>/dev/null)
ROOMS=$(curl -sS -m 5 -H "Authorization: Bearer $TOK" http://127.0.0.1:18848/api/desktop/voice/api/rooms 2>/dev/null | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('rooms',[])))" 2>/dev/null)
SHA=$(sha256sum /root/salp-test 2>/dev/null | cut -c1-12)
echo "=== $(date -Is) === probe=$PROBE version=$VER rooms=$ROOMS sha=$SHA flags=$FLAGS" >> "$LOG"
BASE=/root/salp-mesh-baseline.json
if [ -f "$BASE" ]; then
  BSHA=$(python3 -c "import json;print(json.load(open('$BASE')).get('linux_sha',''))" 2>/dev/null || true)
  if [ -n "$BSHA" ] && [ "$BSHA" != "$SHA" ]; then echo "=== DRIFT sha=$SHA baseline=$BSHA ===" >> "$LOG"; fi
fi