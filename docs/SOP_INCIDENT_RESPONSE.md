# Standard Operating Procedures (SOPs) — Server Infrastructure Incident Response

## 1. High Disk Utilization (`CRITICAL >= 90%`)
1. **Verify:** Run `df -h` (Linux) or `Get-PSDrive` (Windows) and check `infrasentinel_disk_used_percent`.
2. **Identify Large Files:**
   - Linux: `du -ahx /var | sort -rh | head -n 20`
   - Windows: Inspect `$env:TEMP` and `C:\inetpub\logs`
3. **Remediate:** Run `patch_and_maintain.sh --apply` or `patch_and_maintain.ps1 -ApplyCleanup` to purge archives >14 days old.
4. **Confirm:** Re-run `python -m src.cli` and verify the `Disk` incident auto-resolves in `telemetry.db`.

## 2. DNS Resolution Failure / High Latency (`> 150ms`)
1. **Verify:** Run `dig @127.0.0.1 google.com` (Linux) or `Resolve-DnsName google.com` (Windows).
2. **Check Service:** Ensure `systemd-resolved` / `named` (Linux) or `Dnscache` / `DNS` (Windows) is running.
3. **Escalate:** If local resolver is healthy but upstream times out, check firewall/port `53` (UDP/TCP) and upstream forwarders.

## 3. DHCP Pool Exhaustion (`>= 80%`) or Abandoned Leases
1. **Verify:** Inspect `dhcp_audit.utilization_percent` and `abandoned_hosts` in InfraSentinel output.
2. **Conflict Check:** Ping/ARP-scan abandoned IPs to verify whether a rogue static host is causing IP conflicts.
3. **Remediate:** Reclaim expired leases, shorten lease duration if transient, or expand subnet scope.

## 4. Active Directory Account Hygiene Risks
1. **Stale Accounts (`> 90 days`):** Disable inactive user accounts (`Disable-ADAccount`) after owner confirmation.
2. **Locked Accounts:** Check Security Event ID `4740` on the PDC Emulator before unlocking (`Unlock-ADAccount`).
3. **Privileged Groups (`Server-Admins` / `Domain Admins`):** Audit quarterly and remove temporary vendor accounts immediately after maintenance windows.
