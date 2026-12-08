# InfraSentinel — Cross-Platform Server Infrastructure & Monitoring Suite

A production-style **Server Infrastructure Automation, Auditing, and Monitoring** toolkit covering **Linux**, **Windows Server**, **DNS**, **DHCP**, **Active Directory**, **Shell Scripting (Bash & PowerShell)**, and **Prometheus-compatible Server Monitoring**.

## Features

- **Cross-Platform Server Monitoring (`src/system_monitor.py`)**: Collects CPU, memory, disk utilization, and TCP port reachability (`53/DNS`, `445/SMB-AD`, etc.), evaluates `WARN`/`CRITICAL` thresholds, and exports JSON or Prometheus exposition metrics (`--prometheus`).
- **Linux Shell Audit (`scripts/linux/server_health_audit.sh`)**: Bash script auditing uptime, load average, memory/disk thresholds, `systemd` services (`sshd`, `systemd-resolved`, `isc-dhcp-server`, `named`), DNS resolution (`dig`/`getent`), ISC DHCP active leases, and SSH failed login attempts.
- **Windows Server PowerShell Audit (`scripts/windows/server_infra_audit.ps1`)**: Audits CPU/memory/disk, core Windows services (`Dnscache`, `Dhcp`, `W32Time`, `DNS`, `DHCPServer`, `NTDS`, `Netlogon`), DNS latency (`Resolve-DnsName`), DHCPv4 scopes, and Active Directory stale/locked accounts (with local CIM fallback).
- **DNS, DHCP & Active Directory Hygiene Auditor (`src/net_ad_audit.py`)**:
  - **DNS**: Resolves target domains and flags slow or failed lookups.
  - **DHCP**: Parses `dhcpd.leases` to calculate pool utilization and detect abandoned/conflicting leases.
  - **Active Directory**: Audits user exports for stale enabled accounts (>90 days), locked-out users, `PasswordNeverExpires` flags, and privileged group membership (`Domain Admins`, `Server-Admins`).
- **Dockerized Linux Target (`Dockerfile`, `docker-compose.yml`)**: Run and test the Linux audit environment anywhere.

## Quickstart

```powershell
# Run full infrastructure audit (Host + DNS + DHCP + AD)
python -m src.cli

# Export Prometheus metrics
python -m src.cli --prometheus

# Run Windows Server PowerShell audit
powershell -ExecutionPolicy Bypass -File .\scripts\windows\server_infra_audit.ps1

# Run unit tests
python -m pytest -v
```

## Resume Bullet Points (Tailored for Server Infrastructure Roles)

- **InfraSentinel — Cross-Platform Server Infrastructure & Monitoring Suite** *(Python, Bash, PowerShell, Docker, Prometheus)*
  - Built an automated server health and infrastructure auditing suite across **Linux** (Bash) and **Windows Server** (PowerShell), monitoring CPU, memory, disk thresholds, `systemd`/Windows services, and exporting **Prometheus** metrics.
  - Implemented automated **DNS** resolution/latency checks and **DHCP** lease-pool analyzers (`dhcpd.leases` & DHCPv4 scopes) to detect pool exhaustion (>80%) and abandoned/conflicting leases.
  - Developed an **Active Directory** hygiene auditor to flag stale accounts (>90 days inactive), locked-out users, non-expiring passwords, and privileged group memberships (`Server-Admins`, `Domain Admins`), verified with `pytest`.
