#!/bin/bash
# Weekly snapshot of the easytier health log (cap-rotated by the health cron).
set -euo pipefail
mkdir -p /home/ubuntu/backups
tar -czf "/home/ubuntu/backups/easytier-health-$(date +%Y%m%d).tar.gz" -C /var/log easytier-health.log
ls -1t /home/ubuntu/backups/easytier-health-*.tar.gz 2>/dev/null | tail -n +9 | xargs -r rm -f
