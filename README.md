<div align="center">

# InfraSentinel

**Cross-Platform Linux & Windows Server Infrastructure Automation, Auditing, Patching & Monitoring Suite**

[![InfraSentinel CI](https://github.com/tanmayjoddar/infra-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/tanmayjoddar/infra-sentinel/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Shell](https://img.shields.io/badge/Shell-Bash%20%7C%20PowerShell-121011?logo=gnu-bash&logoColor=white)
![Prometheus](https://img.shields.io/badge/Metrics-Prometheus-E6522C?logo=prometheus&logoColor=white)
![Docker](https://img.shields.io/badge/Container-Docker-2496ED?logo=docker&logoColor=white)

*Built for high-reliability server operations: host health telemetry, concurrent DNS/TCP fleet probing, DHCP & Active Directory hygiene auditing, OS patch automation, and SQLite incident lifecycle tracking.*

</div>

---

## Key Engineering Highlights & Measured Results

| Capability | Baseline | InfraSentinel | Measured Impact |
|---|---|---|---|
| **20-Check Fleet & DNS/TCP Probe** | `6,147.91 ms` (sequential) | `1,544.41 ms` (`ThreadPoolExecutor`, 8 workers) | **3.98x faster (74.88% latency reduction)** |
| **Alert Noise & Incident Lifecycle** | New alert row per poll | SQLite deduplication + auto-resolve + MTTR | **0 duplicate `OPEN` incident rows** |
| **Cross-Platform OS & Patching** | Manual host checks | Automated Bash & PowerShell scripts (dry-run safe) | **Unified Linux + Windows Server coverage** |
| **Test & CI Verification** | — | `pytest` unit + integration suite on GitHub Actions | **5/5 passing on every push** |

---

## System Architecture

```mermaid
flowchart LR
    subgraph Targets["Infrastructure Targets"]
        L["Linux Hosts (systemd, apt/dnf, dig)"]
        W["Windows Server (Services, HotFix, CIM)"]
        N["Network & Directory (DNS, DHCP Leases, AD)"]
    end

    subgraph Engine["InfraSentinel Core Engine"]
        CLI["CLI Orchestrator (src/cli.py)"]
        MON["Host Monitor (src/system_monitor.py)"]
        FLT["Concurrent Fleet Prober (src/fleet_audit.py)"]
        NAD["DNS / DHCP / AD Auditor (src/net_ad_audit.py)"]
    end

    subgraph Observability["Persistence & Observability"]
        DB[("SQLite Telemetry & Incidents (data/telemetry.db)")]
        DASH["HTTP Dashboard & API (src/dashboard.py)"]
        PROM["Prometheus /metrics Exporter"]
        SOP["Incident Runbooks (docs/SOP_INCIDENT_RESPONSE.md)"]
    end

    L --> CLI
    W --> CLI
    N --> CLI

    CLI --> MON
    CLI --> FLT
    CLI --> NAD

    MON --> DB
    FLT --> DB
    NAD --> DB

    DB --> DASH
    MON --> PROM
    DASH --> SOP
```

---

## Core Modules

### 1. Cross-Platform Host & Port Monitoring (`src/system_monitor.py`)
- Tracks **CPU**, **Memory**, **Disk** utilization, and **TCP port reachability** (`53/DNS`, `445/SMB-AD`).
- Evaluates configurable `WARN` / `CRITICAL` thresholds from `configs/thresholds.json`.
- Exports **Prometheus** text exposition metrics via `--prometheus` or `/metrics`.

### 2. Concurrent Fleet Probing & Benchmarking (`src/fleet_audit.py`)
- Replaces sequential network checks with a bounded `ThreadPoolExecutor` (`max_workers=8`).
- Includes a built-in `--benchmark` mode comparing sequential vs. concurrent execution latency on the same target set.

### 3. SQLite Telemetry & Incident Deduplication (`src/telemetry_store.py`)
- Persists every audit snapshot into `data/telemetry.db`.
- **Deduplicates recurring alerts** by incrementing `occurrences` on active `OPEN` incidents instead of creating duplicate rows.
- **Auto-resolves incidents** when a component returns to healthy state and calculates **Mean Time To Resolve (MTTR)**.

### 4. DNS, DHCP & Active Directory Hygiene (`src/net_ad_audit.py`)
- **DNS:** Resolves target domains and flags slow (`>150 ms`) or failed lookups.
- **DHCP:** Parses `dhcpd.leases` to compute subnet pool utilization and detect `abandoned` (conflicting) leases.
- **Active Directory:** Audits user exports for stale enabled accounts (`>90 days`), locked-out users, `PasswordNeverExpires` flags, and privileged group membership (`Domain Admins`, `Server-Admins`).

### 5. Linux & Windows Patching Automation (`scripts/`)
- **Linux (`scripts/linux/`):** `server_health_audit.sh` & `patch_and_maintain.sh` — audits `systemd` units, `dig` DNS health, ISC DHCP active leases, SSH failed logins, `apt`/`dnf` pending updates, and 14-day log pruning (`--dry-run` by default, `--apply` to execute).
- **Windows Server (`scripts/windows/`):** `server_infra_audit.ps1` & `patch_and_maintain.ps1` — audits `Get-HotFix`, `Resolve-DnsName`, DHCPv4 scopes, Active Directory accounts (with local CIM fallback), and stale temp cleanup.

### 6. Live Operational Dashboard & SOPs (`src/dashboard.py`, `docs/`)
- Serves a dark-mode operational UI at `/`, live JSON telemetry at `/api/status`, and Prometheus metrics at `/metrics`.
- Backed by standardized remediation playbooks in [docs/SOP_INCIDENT_RESPONSE.md](docs/SOP_INCIDENT_RESPONSE.md).

---

## Quickstart

```powershell
# 1. Run full audit & persist incident lifecycle to SQLite
python -m src.cli --record

# 2. Benchmark sequential vs. concurrent fleet probing
python -m src.cli --benchmark

# 3. Start the live operational dashboard & Prometheus /metrics endpoint
python -m src.cli --serve --port 8090

# 4. Run Windows Server PowerShell audit & patch check
powershell -ExecutionPolicy Bypass -File .\scripts\windows\server_infra_audit.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\windows\patch_and_maintain.ps1

# 5. Run unit & integration tests
pytest -v
```

### Docker (Linux Target)

```bash
docker compose up --build
```

---

## Project Structure

```text
infra-sentinel/
├── .github/workflows/ci.yml           # GitHub Actions CI (pytest, CLI smoke, bash -n)
├── configs/
│   ├── thresholds.json                # CPU, Memory, Disk, DNS, DHCP, AD thresholds
│   ├── dhcpd.leases.sample            # Sample ISC DHCPD lease file for lab testing
│   └── ad_users_export.csv            # Sample AD user export for hygiene auditing
├── docs/
│   └── SOP_INCIDENT_RESPONSE.md       # Incident response runbooks (Disk/DNS/DHCP/AD)
├── scripts/
│   ├── linux/
│   │   ├── server_health_audit.sh     # Linux systemd, DNS, DHCP & SSH audit
│   │   └── patch_and_maintain.sh      # Safe dry-run patching & 14-day log pruning
│   └── windows/
│       ├── server_infra_audit.ps1     # Windows services, DNS, DHCPv4 & AD/CIM audit
│       └── patch_and_maintain.ps1     # Hotfix audit & temp cleanup
├── src/
│   ├── cli.py                         # CLI entrypoint (--record, --benchmark, --serve, --prometheus)
│   ├── dashboard.py                   # HTTP operational dashboard & /metrics exporter
│   ├── fleet_audit.py                 # Concurrent ThreadPoolExecutor probing & benchmark
│   ├── net_ad_audit.py                # DNS, DHCP lease & AD hygiene auditors
│   ├── system_monitor.py              # Cross-platform host & port monitor
│   └── telemetry_store.py             # SQLite snapshot & incident MTTR engine
├── tests/
│   └── test_infra_sentinel.py         # Unit & integration test suite
├── Dockerfile
├── docker-compose.yml
└── pyproject.toml
```
