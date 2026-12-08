"""CLI entrypoint for InfraSentinel."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.net_ad_audit import audit_ad_users, audit_dhcp_leases, check_dns_targets
from src.system_monitor import collect_host_metrics, format_prometheus_metrics

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    parser = argparse.ArgumentParser(description="InfraSentinel Server Infrastructure Audit CLI")
    parser.add_argument(
        "--config",
        default=str(ROOT / "configs" / "thresholds.json"),
        help="Path to thresholds JSON config",
    )
    parser.add_argument(
        "--dhcp-leases",
        default=str(ROOT / "configs" / "dhcpd.leases.sample"),
        help="Path to ISC dhcpd.leases file",
    )
    parser.add_argument(
        "--ad-csv",
        default=str(ROOT / "configs" / "ad_users_export.csv"),
        help="Path to Active Directory user export CSV",
    )
    parser.add_argument(
        "--prometheus",
        action="store_true",
        help="Output host metrics in Prometheus exposition format instead of JSON",
    )
    parser.add_argument(
        "--skip-dns",
        action="store_true",
        help="Skip live DNS queries (useful in offline environments)",
    )
    args = parser.parse_args()

    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    thresholds = cfg.get("thresholds", {})

    host_metrics = collect_host_metrics(thresholds, cfg.get("critical_ports", []))
    if args.prometheus:
        print(format_prometheus_metrics(host_metrics), end="")
        return 0

    dns_results = (
        []
        if args.skip_dns
        else check_dns_targets(
            cfg.get("dns_targets", ["google.com"]),
            warn_latency_ms=thresholds.get("dns_latency_warn_ms", 150.0),
        )
    )
    dhcp_report = audit_dhcp_leases(
        args.dhcp_leases,
        pool_size=100,
        warn_utilization_percent=thresholds.get("dhcp_utilization_warn_percent", 80.0),
    )
    ad_report = audit_ad_users(
        args.ad_csv,
        stale_days=thresholds.get("ad_stale_account_days", 90),
    )

    report = {
        "host_monitoring": host_metrics.to_dict(),
        "dns_audit": dns_results,
        "dhcp_audit": dhcp_report,
        "active_directory_audit": ad_report,
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
