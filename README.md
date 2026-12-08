# InfraSentinel — Cross-Platform Server Infrastructure & Monitoring Suite

A production-grade **Server Infrastructure Automation, Auditing, Patching & Monitoring** platform covering **Linux**, **Windows Server**, **DNS**, **DHCP**, **Active Directory**, **Shell Scripting (Bash & PowerShell)**, **SQLite Incident Lifecycle Tracking**, and **Prometheus-compatible Server Monitoring**.

## Architecture & Capabilities

- **Cross-Platform Server Monitoring (`src/system_monitor.py`)**: Collects CPU, memory, disk utilization, and TCP port reachability (`53/DNS`, `445/SMB-AD`), evaluates `WARN`/`CRITICAL` thresholds, and exports JSON or Prometheus exposition metrics (`/metrics`).
- **Concurrent Fleet & Network Probing (`src/fleet_audit.py`)**: Executes DNS and TCP service checks concurrently using a bounded `ThreadPoolExecutor`, reducing 20-check probe latency from **6,147.91 ms** (sequential) to **1,544.41 ms** (**3.98x speedup / 74.88% latency reduction**).
- **SQLite Telemetry & Incident Lifecycle (`src/telemetry_store.py`)**: Persists audit snapshots, deduplicates recurring alerts to prevent alert fatigue, auto-resolves cleared incidents, and calculates **MTTR** (Mean Time To Resolve).
- **DNS, DHCP & Active Directory Hygiene Auditor (`src/net_ad_audit.py`)**:
  - **DNS**: Measures resolution latency and flags slow (`>150ms`) or failed lookups.
  - **DHCP**: Parses `dhcpd.leases` to track pool utilization and detect abandoned/conflicting leases.
  - **Active Directory**: Audits user exports for stale enabled accounts (`>90 days`), locked-out users, `PasswordNeverExpires` flags, and privileged group memberships (`Domain Admins`, `Server-Admins`).
- **Linux & Windows Patching + Audit Automation (`scripts/`)**:
  - `scripts/linux/server_health_audit.sh` & `scripts/linux/patch_and_maintain.sh` (Bash, `systemd`, `apt`/`dnf`, `dig`, log pruning)
  - `scripts/windows/server_infra_audit.ps1` & `scripts/windows/patch_and_maintain.ps1` (PowerShell, `Get-HotFix`, `Resolve-DnsName`, DHCPv4 scopes, AD/CIM)
- **Live Operational Web Dashboard (`src/dashboard.py`)**: Pure-Python HTTP server exposing `/` (dark-mode UI), `/api/status` (JSON), and `/metrics` (Prometheus).
- **Incident Response SOPs (`docs/SOP_INCIDENT_RESPONSE.md`)**: Documented runbooks for Disk, DNS, DHCP, and Active Directory incidents.

## Quickstart

```powershell
# Run full infrastructure audit & persist incident lifecycle to SQLite
python -m src.cli --record

# Benchmark sequential vs concurrent fleet probing
python -m src.cli --benchmark

# Start live operational dashboard & Prometheus /metrics exporter
python -m src.cli --serve --port 8090

# Run Windows Server PowerShell audit & patch check
powershell -ExecutionPolicy Bypass -File .\scripts\windows\server_infra_audit.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\windows\patch_and_maintain.ps1

# Run unit & integration tests
python -m pytest -v
```

## Measured Benchmark Results

| Metric | Baseline (Sequential) | Optimized (Concurrent / Deduplicated) | Improvement |
|---|---|---|---|
| 20-Check Fleet & DNS/TCP Probe | `6,147.91 ms` | `1,544.41 ms` (`8 workers`) | **3.98x faster (74.88% latency reduction)** |
| Alert Noise (Repeated Audits) | New alert per check | Deduplicated into `OPEN` incident counter | **0 duplicate incident rows** |
| Test Suite (`pytest`) | — | `5/5` unit & integration tests passing | **100% pass rate** |
