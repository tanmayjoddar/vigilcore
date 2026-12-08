#!/usr/bin/env bash
# =============================================================================
# InfraSentinel — Linux Server Health, DNS, DHCP & Service Audit Script
# Target OS: Ubuntu / Debian / RHEL / CentOS
# =============================================================================
set -euo pipefail

DISK_WARN=${DISK_WARN:-80}
MEM_WARN=${MEM_WARN:-80}
DNS_TARGET=${DNS_TARGET:-"google.com"}
REPORT_FILE=${REPORT_FILE:-"/tmp/infrasentinel_linux_audit.log"}

log() {
  local level="$1"
  shift
  printf "[%s] [%-8s] %s\n" "$(date '+%Y-%m-%d %H:%M:%S')" "$level" "$*" | tee -a "$REPORT_FILE"
}

log "INFO" "Starting Linux Server Infrastructure Audit on host: $(hostname)"

# 1. CPU Load & Uptime
UPTIME_STR=$(uptime -p 2>/dev/null || uptime)
LOAD_AVG=$(awk '{print $1, $2, $3}' /proc/loadavg 2>/dev/null || echo "N/A")
log "INFO" "Uptime: $UPTIME_STR | Load Average (1m 5m 15m): $LOAD_AVG"

# 2. Memory Utilization
if command -v free >/dev/null 2>&1; then
  MEM_PCT=$(free | awk '/Mem:/ {printf("%.1f", $3/$2 * 100.0)}')
  log "INFO" "Memory Utilization: ${MEM_PCT}%"
  if awk "BEGIN {exit !($MEM_PCT >= $MEM_WARN)}"; then
    log "WARN" "Memory utilization (${MEM_PCT}%) exceeds threshold (${MEM_WARN}%)"
  fi
fi

# 3. Disk Space Audit
df -P -h | awk 'NR>1 {print $5 " " $6}' | while read -r pct mount; do
  num=${pct%\%}
  if [ "$num" -ge "$DISK_WARN" ] 2>/dev/null; then
    log "WARN" "Disk usage high on $mount: $pct (threshold: ${DISK_WARN}%)"
  else
    log "INFO" "Disk $mount usage OK: $pct"
  fi
done

# 4. Critical Services Check (systemd)
SERVICES=("sshd" "systemd-resolved" "cron" "isc-dhcp-server" "named")
if command -v systemctl >/dev/null 2>&1; then
  for svc in "${SERVICES[@]}"; do
    if systemctl list-unit-files | grep -q "^${svc}\.service"; then
      status=$(systemctl is-active "$svc" || true)
      if [ "$status" = "active" ]; then
        log "INFO" "Service $svc is active"
      else
        log "WARN" "Service $svc is $status"
      fi
    fi
  done
fi

# 5. DNS Resolution Check
if command -v dig >/dev/null 2>&1; then
  if dig +short +time=2 +tries=1 "$DNS_TARGET" | grep -q .; then
    log "INFO" "DNS resolution OK for $DNS_TARGET"
  else
    log "ERROR" "DNS resolution FAILED for $DNS_TARGET"
  fi
elif command -v getent >/dev/null 2>&1; then
  if getent hosts "$DNS_TARGET" >/dev/null 2>&1; then
    log "INFO" "DNS resolution OK for $DNS_TARGET (via getent)"
  else
    log "ERROR" "DNS resolution FAILED for $DNS_TARGET"
  fi
fi

# 6. DHCP Lease Summary (if ISC DHCPD is present)
DHCP_LEASES="/var/lib/dhcp/dhcpd.leases"
if [ -f "$DHCP_LEASES" ]; then
  ACTIVE_COUNT=$(grep -c "binding state active;" "$DHCP_LEASES" || true)
  log "INFO" "ISC DHCP active leases: $ACTIVE_COUNT"
fi

# 7. Recent SSH Failed Logins
AUTH_LOG="/var/log/auth.log"
if [ -r "$AUTH_LOG" ]; then
  FAILED_SSH=$(grep -c "Failed password" "$AUTH_LOG" || true)
  log "INFO" "Failed SSH login attempts in auth.log: $FAILED_SSH"
fi

log "INFO" "Linux Server Infrastructure Audit completed."
