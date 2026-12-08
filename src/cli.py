"""CLI entrypoint for InfraSentinel."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.dashboard import serve_dashboard
from src.fleet_audit import benchmark_probes, probe_fleet_concurrent
from src.net_ad_audit import audit_ad_users, audit_dhcp_leases
from src.system_monitor import collect_host_metrics, format_prometheus_metrics
from src.telemetry_store import TelemetryStore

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
        "--benchmark",
        action="store_true",
        help="Benchmark sequential vs concurrent fleet probing latency",
    )
    parser.add_argument(
        "--record",
        action="store_true",
        help="Persist audit snapshot and incident lifecycle to SQLite telemetry store",
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Start the operational web dashboard & /metrics exporter",
    )
    parser.add_argument("--port", type=int, default=8090, help="Dashboard HTTP port")
    parser.add_argument(
        "--skip-dns",
        action="store_true",
        help="Skip live DNS queries (useful in offline environments)",
    )
    args = parser.parse_args()

    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    thresholds = cfg.get("thresholds", {})

    if args.serve:
        serve_dashboard(ROOT, cfg, port=args.port)
        return 0

    if args.benchmark:
        dns_targets = cfg.get("dns_targets", []) * 4
        port_targets = cfg.get("critical_ports", []) * 4
        bench = benchmark_probes(dns_targets, port_targets)
        print(json.dumps(bench, indent=2))
        return 0

    host_metrics = collect_host_metrics(thresholds, cfg.get("critical_ports", []))
    if args.prometheus:
        print(format_prometheus_metrics(host_metrics), end="")
        return 0

    dns_results = (
        []
        if args.skip_dns
        else probe_fleet_concurrent(
            cfg.get("dns_targets", ["google.com"]),
            [],
            warn_dns_ms=thresholds.get("dns_latency_warn_ms", 150.0),
        )["dns"]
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

    report: dict[str, object] = {
        "host_monitoring": host_metrics.to_dict(),
        "dns_audit": dns_results,
        "dhcp_audit": dhcp_report,
        "active_directory_audit": ad_report,
    }
    if args.record:
        store = TelemetryStore(ROOT / "data" / "telemetry.db")
        report["incident_reconciliation"] = store.record_audit(report)
        report["telemetry_summary"] = store.get_summary()

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
