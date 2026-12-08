"""Unit & integration tests for InfraSentinel."""

from datetime import datetime
from pathlib import Path

from src.fleet_audit import probe_fleet_concurrent, probe_fleet_sequential
from src.net_ad_audit import audit_ad_users, audit_dhcp_leases
from src.system_monitor import collect_host_metrics, format_prometheus_metrics
from src.telemetry_store import TelemetryStore

ROOT = Path(__file__).resolve().parent.parent


def test_dhcp_lease_audit_detects_active_and_abandoned() -> None:
    res = audit_dhcp_leases(ROOT / "configs" / "dhcpd.leases.sample", pool_size=10, warn_utilization_percent=25.0)
    assert res["active_leases"] == 3
    assert res["free_leases"] == 1
    assert res["abandoned_leases"] == 1
    assert res["utilization_percent"] == 30.0
    assert len(res["alerts"]) == 2


def test_ad_user_audit_flags_hygiene_risks() -> None:
    res = audit_ad_users(
        ROOT / "configs" / "ad_users_export.csv",
        stale_days=90,
        reference_date=datetime(2026, 12, 9),
    )
    assert res["total_accounts"] == 6
    assert res["disabled_accounts"] == 1
    stale_sams = {u["sam"] for u in res["stale_enabled_accounts"]}
    assert stale_sams == {"a.verma", "temp_vendor"}
    assert res["locked_accounts"] == ["m.patel"]
    assert res["password_never_expires"] == ["a.verma", "svc_backup"]
    assert res["privileged_accounts"] == ["j.sharma", "temp_vendor"]


def test_host_metrics_and_prometheus_output() -> None:
    metrics = collect_host_metrics(
        {"cpu_warn_percent": 99.9, "cpu_crit_percent": 100.0, "memory_warn_percent": 99.9, "disk_warn_percent": 99.9}
    )
    assert metrics.hostname
    assert 0.0 <= metrics.disk_percent <= 100.0
    prom = format_prometheus_metrics(metrics)
    assert "infrasentinel_disk_used_percent" in prom
    assert "infrasentinel_alerts_total" in prom


def test_telemetry_store_deduplication_and_auto_resolve(tmp_path: Path) -> None:
    db = tmp_path / "test_telemetry.db"
    store = TelemetryStore(db)

    unhealthy_report = {
        "host_monitoring": {
            "timestamp": "2026-12-09T00:00:00+00:00",
            "hostname": "srv-01",
            "cpu_percent": 50.0,
            "memory_percent": 60.0,
            "disk_percent": 92.0,
            "alerts": [{"severity": "CRITICAL", "component": "Disk", "message": "Disk at 92%"}],
        },
        "dns_audit": [],
        "dhcp_audit": {"utilization_percent": 10.0, "alerts": []},
        "active_directory_audit": {},
    }

    r1 = store.record_audit(unhealthy_report)
    assert r1["incidents_opened"] == 1
    assert r1["incidents_deduplicated"] == 0

    r2 = store.record_audit(unhealthy_report)
    assert r2["incidents_opened"] == 0
    assert r2["incidents_deduplicated"] == 1

    healthy_report = {
        **unhealthy_report,
        "host_monitoring": {**unhealthy_report["host_monitoring"], "disk_percent": 55.0, "alerts": []},
    }
    r3 = store.record_audit(healthy_report)
    assert r3["incidents_resolved"] == 1

    summary = store.get_summary()
    assert summary["total_snapshots"] == 3
    assert summary["open_incidents_count"] == 0
    assert summary["resolved_incidents_count"] == 1
    assert summary["avg_mttr_seconds"] is not None


def test_fleet_probe_sequential_and_concurrent_local() -> None:
    ports = [{"host": "127.0.0.1", "port": 65500, "service": "test-closed"}] * 4
    seq = probe_fleet_sequential([], ports)
    conc = probe_fleet_concurrent([], ports, max_workers=4)
    assert len(seq["ports"]) == 4
    assert len(conc["ports"]) == 4
