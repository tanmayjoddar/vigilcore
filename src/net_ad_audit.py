"""DNS, DHCP lease pool, and Active Directory hygiene auditing."""

from __future__ import annotations

import csv
import re
import socket
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any


def check_dns_targets(targets: list[str], warn_latency_ms: float = 150.0) -> list[dict[str, Any]]:
    """Resolve DNS A/AAAA records and measure resolution latency."""
    results: list[dict[str, Any]] = []
    for domain in targets:
        start = time.perf_counter()
        try:
            infos = socket.getaddrinfo(domain, None)
            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
            ips = sorted({item[4][0] for item in infos})
            status = "WARN_SLOW" if latency_ms > warn_latency_ms else "OK"
            results.append(
                {
                    "domain": domain,
                    "status": status,
                    "latency_ms": latency_ms,
                    "resolved_ips": ips,
                }
            )
        except socket.gaierror as exc:
            results.append(
                {
                    "domain": domain,
                    "status": "CRITICAL_FAILED",
                    "error": str(exc),
                    "resolved_ips": [],
                }
            )
    return results


def audit_dhcp_leases(
    lease_file: str | Path,
    pool_size: int = 100,
    warn_utilization_percent: float = 80.0,
) -> dict[str, Any]:
    """Parse an ISC dhcpd.leases file and report pool utilization & anomalies."""
    text = Path(lease_file).read_text(encoding="utf-8")
    blocks = re.findall(r"lease\s+([\d.]+)\s*\{([^}]*)\}", text, flags=re.MULTILINE | re.DOTALL)

    active: list[dict[str, str]] = []
    abandoned: list[dict[str, str]] = []
    free_count = 0

    for ip, body in blocks:
        state_match = re.search(r"binding state\s+(\w+);", body)
        mac_match = re.search(r"hardware ethernet\s+([0-9a-fA-F:]+);", body)
        host_match = re.search(r'client-hostname\s+"([^"]+)";', body)

        state = state_match.group(1) if state_match else "unknown"
        entry = {
            "ip": ip,
            "mac": mac_match.group(1) if mac_match else "unknown",
            "hostname": host_match.group(1) if host_match else "unknown",
            "state": state,
        }
        if state == "active":
            active.append(entry)
        elif state == "abandoned":
            abandoned.append(entry)
        elif state == "free":
            free_count += 1

    utilization = round((len(active) / max(pool_size, 1)) * 100.0, 2)
    alerts: list[str] = []
    if utilization >= warn_utilization_percent:
        alerts.append(f"WARN: DHCP pool utilization at {utilization}% (threshold {warn_utilization_percent}%)")
    if abandoned:
        alerts.append(f"WARN: {len(abandoned)} abandoned DHCP lease(s) detected (possible IP conflict)")

    return {
        "pool_size": pool_size,
        "active_leases": len(active),
        "free_leases": free_count,
        "abandoned_leases": len(abandoned),
        "utilization_percent": utilization,
        "abandoned_hosts": abandoned,
        "alerts": alerts,
    }


def audit_ad_users(
    csv_path: str | Path,
    stale_days: int = 90,
    reference_date: datetime | None = None,
) -> dict[str, Any]:
    """Audit an Active Directory user export CSV for security & hygiene risks."""
    now = reference_date or datetime.now()
    cutoff = now - timedelta(days=stale_days)

    stale_accounts: list[dict[str, str]] = []
    locked_accounts: list[str] = []
    non_expiring_passwords: list[str] = []
    privileged_accounts: list[str] = []
    disabled_count = 0
    total_count = 0

    with Path(csv_path).open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            total_count += 1
            sam = row["SamAccountName"].strip()
            enabled = row["Enabled"].strip().lower() == "true"
            locked = row["LockedOut"].strip().lower() == "true"
            pw_never_exp = row["PasswordNeverExpires"].strip().lower() == "true"
            groups = [g.strip() for g in row.get("MemberOf", "").split(";") if g.strip()]

            if not enabled:
                disabled_count += 1
                continue

            if locked:
                locked_accounts.append(sam)
            if pw_never_exp:
                non_expiring_passwords.append(sam)
            if any(g in {"Domain Admins", "Server-Admins", "Enterprise Admins"} for g in groups):
                privileged_accounts.append(sam)

            last_logon_raw = row.get("LastLogonDate", "").strip()
            if last_logon_raw:
                last_logon = datetime.strptime(last_logon_raw, "%Y-%m-%d")
                if last_logon < cutoff:
                    stale_accounts.append({"sam": sam, "last_logon": last_logon_raw})

    return {
        "total_accounts": total_count,
        "disabled_accounts": disabled_count,
        "stale_enabled_accounts": stale_accounts,
        "locked_accounts": locked_accounts,
        "password_never_expires": non_expiring_passwords,
        "privileged_accounts": privileged_accounts,
    }
