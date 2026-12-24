#!/bin/bash
# Periodic mesh health snapshot: service state + peer table append-log.
set -euo pipefail
LOG=/var/log/easytier-health.log
{
  echo "=== $(date -Is) ==="
  for s in easytier-anchor-salp easytier-relay; do
    printf "%s: %s\n" "$s" "$(systemctl is-active "$s")"
  done
  easytier-cli peer 2>/dev/null | tail -n +2 | awk -F"|" "{gsub(/^ +| +$/,\"\",\$2); gsub(/^ +| +$/,\"\",\$4); gsub(/^ +| +$/,\"\",\$5); gsub(/^ +| +$/,\"\",\$6); if (\$2 ~ /^[0-9]/) print \$2, \$4, \$5, \$6}"
} >> "$LOG"
tail -n 2000 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
