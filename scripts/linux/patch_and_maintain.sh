#!/usr/bin/env bash
# =============================================================================
# InfraSentinel — Linux OS Patching, Log Rotation & Post-Patch Verification
# Usage: ./patch_and_maintain.sh [--apply]   (defaults to --dry-run)
# =============================================================================
set -euo pipefail

DRY_RUN=true
if [ "${1:-}" = "--apply" ]; then
  DRY_RUN=false
fi

LOG_FILE="/tmp/infrasentinel_patch_$(date '+%Y%m%d_%H%M%S').log"
log() { printf "[%s] %s\n" "$(date '+%Y-%m-%d %H:%M:%S')" "$*" | tee -a "$LOG_FILE"; }

log "Starting Linux Maintenance (DRY_RUN=$DRY_RUN)"

# 1. Check pending security/OS updates
if command -v apt-get >/dev/null 2>&1; then
  if [ "$DRY_RUN" = true ]; then
    log "[DRY-RUN] Checking upgradable packages via apt..."
    apt list --upgradable 2>/dev/null | head -n 20 || true
  else
    log "[APPLY] Updating apt cache and applying upgrades..."
    sudo apt-get update -y && sudo apt-get upgrade -y
  fi
elif command -v dnf >/dev/null 2>&1; then
  if [ "$DRY_RUN" = true ]; then
    dnf check-update || true
  else
    sudo dnf upgrade -y
  fi
fi

# 2. Clean stale log files older than 14 days in /var/log (dry-run safe)
if [ -d /var/log ]; then
  STALE_COUNT=$(find /var/log -type f -name "*.gz" -mtime +14 2>/dev/null | wc -l || echo 0)
  log "Found $STALE_COUNT compressed log archive(s) older than 14 days"
  if [ "$DRY_RUN" = false ] && [ "$STALE_COUNT" -gt 0 ]; then
    sudo find /var/log -type f -name "*.gz" -mtime +14 -delete
    log "Pruned $STALE_COUNT stale log archive(s)"
  fi
fi

# 3. Post-maintenance service verification
if command -v systemctl >/dev/null 2>&1; then
  for svc in sshd systemd-resolved cron; do
    if systemctl list-unit-files | grep -q "^${svc}\.service"; then
      log "Post-check $svc: $(systemctl is-active "$svc" || true)"
    fi
  done
fi

log "Maintenance run completed. Log saved to $LOG_FILE"
