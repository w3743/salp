#!/bin/bash
# Weekly backup of salp-vps data dir (identity/sealed config); keep 4 latest.
set -euo pipefail
D=/root/salp-vps
OUT=/root/backups/salp-vps
mkdir -p "$OUT"
T="$OUT/salp-vps-$(date +%F).tar.gz"
tar -czf "$T" -C /root salp-vps salp-mesh-baseline.json -C /etc/systemd/system salp-vps.service.d -C /usr/local/bin salp-mesh-health.sh
# prune to 4
ls -1t "$OUT"/salp-vps-*.tar.gz 2>/dev/null | tail -n +5 | xargs -r rm -f
echo "$(date -Is) backup ok: $T ($(stat -c%s "$T") bytes)"
