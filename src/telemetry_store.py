"""SQLite telemetry persistence, alert deduplication, and MTTR tracking."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class TelemetryStore:
    """Stores host/network audit snapshots and tracks incident lifecycle in SQLite."""

    def __init__(self, db_path: str | Path = "data/telemetry.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    cpu_percent REAL,
                    memory_percent REAL,
                    disk_percent REAL NOT NULL,
                    dns_failures INTEGER NOT NULL,
                    dhcp_utilization REAL NOT NULL,
                    ad_risk_count INTEGER NOT NULL,
                    raw_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_snapshots_ts ON audit_snapshots(timestamp);

                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    component TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    message TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('OPEN', 'RESOLVED')),
                    opened_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    resolved_at TEXT,
                    occurrences INTEGER NOT NULL DEFAULT 1
                );
                CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, component);
                """
            )

    def record_audit(self, report: dict[str, Any]) -> dict[str, int]:
        """Persist an audit snapshot and reconcile OPEN/RESOLVED incidents."""
        now = datetime.now(timezone.utc).isoformat()
        host = report.get("host_monitoring", {})
        dns_list = report.get("dns_audit", [])
        dhcp = report.get("dhcp_audit", {})
        ad = report.get("active_directory_audit", {})

        dns_failures = sum(1 for d in dns_list if d.get("status") == "CRITICAL_FAILED")
        ad_risk_count = (
            len(ad.get("stale_enabled_accounts", []))
            + len(ad.get("locked_accounts", []))
            + len(ad.get("password_never_expires", []))
        )

        active_alerts: list[dict[str, str]] = list(host.get("alerts", []))
        for msg in dhcp.get("alerts", []):
            active_alerts.append({"severity": "WARN", "component": "DHCP", "message": msg})
        if dns_failures > 0:
            active_alerts.append(
                {
                    "severity": "CRITICAL",
                    "component": "DNS",
                    "message": f"{dns_failures} DNS target(s) failed resolution",
                }
            )
        if ad_risk_count > 0:
            active_alerts.append(
                {
                    "severity": "WARN",
                    "component": "ActiveDirectory",
                    "message": f"{ad_risk_count} AD account hygiene risk(s) detected",
                }
            )

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_snapshots (
                    timestamp, hostname, cpu_percent, memory_percent, disk_percent,
                    dns_failures, dhcp_utilization, ad_risk_count, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    host.get("timestamp", now),
                    host.get("hostname", "unknown"),
                    host.get("cpu_percent"),
                    host.get("memory_percent"),
                    float(host.get("disk_percent", 0.0)),
                    dns_failures,
                    float(dhcp.get("utilization_percent", 0.0)),
                    ad_risk_count,
                    json.dumps(report),
                ),
            )

            opened = 0
            deduplicated = 0
            active_components = set()

            for alert in active_alerts:
                comp = alert["component"]
                active_components.add(comp)
                existing = conn.execute(
                    "SELECT id, occurrences FROM incidents WHERE component = ? AND status = 'OPEN'",
                    (comp,),
                ).fetchone()
                if existing:
                    conn.execute(
                        "UPDATE incidents SET last_seen_at = ?, occurrences = ?, message = ? WHERE id = ?",
                        (now, existing["occurrences"] + 1, alert["message"], existing["id"]),
                    )
                    deduplicated += 1
                else:
                    conn.execute(
                        """
                        INSERT INTO incidents (component, severity, message, status, opened_at, last_seen_at)
                        VALUES (?, ?, ?, 'OPEN', ?, ?)
                        """,
                        (comp, alert["severity"], alert["message"], now, now),
                    )
                    opened += 1

            # Auto-resolve any OPEN incidents whose component is now healthy
            open_rows = conn.execute(
                "SELECT id, component FROM incidents WHERE status = 'OPEN'"
            ).fetchall()
            resolved = 0
            for row in open_rows:
                if row["component"] not in active_components:
                    conn.execute(
                        "UPDATE incidents SET status = 'RESOLVED', resolved_at = ? WHERE id = ?",
                        (now, row["id"]),
                    )
                    resolved += 1

        return {
            "alerts_evaluated": len(active_alerts),
            "incidents_opened": opened,
            "incidents_deduplicated": deduplicated,
            "incidents_resolved": resolved,
        }

    def get_summary(self) -> dict[str, Any]:
        """Return historical snapshot counts, open incidents, and average MTTR."""
        with self._connect() as conn:
            total_snapshots = conn.execute("SELECT COUNT(*) FROM audit_snapshots").fetchone()[0]
            open_incidents = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, component, severity, message, opened_at, occurrences FROM incidents WHERE status = 'OPEN'"
                ).fetchall()
            ]
            resolved_rows = conn.execute(
                "SELECT opened_at, resolved_at FROM incidents WHERE status = 'RESOLVED' AND resolved_at IS NOT NULL"
            ).fetchall()

        mttr_seconds: float | None = None
        if resolved_rows:
            durations = [
                (
                    datetime.fromisoformat(r["resolved_at"])
                    - datetime.fromisoformat(r["opened_at"])
                ).total_seconds()
                for r in resolved_rows
            ]
            mttr_seconds = round(sum(durations) / len(durations), 2)

        return {
            "total_snapshots": total_snapshots,
            "open_incidents_count": len(open_incidents),
            "open_incidents": open_incidents,
            "resolved_incidents_count": len(resolved_rows),
            "avg_mttr_seconds": mttr_seconds,
        }
