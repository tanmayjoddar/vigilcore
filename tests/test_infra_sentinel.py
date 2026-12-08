"""Unit tests for InfraSentinel."""

from datetime import datetime
from pathlib import Path

from src.net_ad_audit import audit_ad_users, audit_dhcp_leases
from src.system_monitor import collect_host_metrics, format_prometheus_metrics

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
