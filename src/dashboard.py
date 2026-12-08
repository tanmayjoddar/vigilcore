"""Lightweight operational HTTP dashboard and Prometheus /metrics exporter."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from src.net_ad_audit import audit_ad_users, audit_dhcp_leases
from src.fleet_audit import probe_fleet_concurrent
from src.system_monitor import collect_host_metrics, format_prometheus_metrics
from src.telemetry_store import TelemetryStore

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>InfraSentinel — Server Infrastructure Dashboard</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 2rem; }
    h1 { color: #38bdf8; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 1rem; margin: 1.5rem 0; }
    .card { background: #1e293b; padding: 1rem 1.25rem; border-radius: 10px; border: 1px solid #334155; }
    .label { font-size: 0.85rem; color: #94a3b8; }
    .val { font-size: 1.6rem; font-weight: 700; margin-top: 0.25rem; }
    pre { background: #020617; padding: 1rem; border-radius: 8px; overflow-x: auto; font-size: 0.85rem; }
  </style>
</head>
<body>
  <h1>InfraSentinel Operational Dashboard</h1>
  <p>Endpoints: <code>/api/status</code> | <code>/metrics</code> (Prometheus)</p>
  <div id="cards" class="grid">Loading...</div>
  <h2>Live Telemetry &amp; Incidents</h2>
  <pre id="raw">Fetching...</pre>
  <script>
    async function refresh() {
      const res = await fetch('/api/status');
      const data = await res.json();
      const h = data.host_monitoring;
      document.getElementById('cards').innerHTML = `
        <div class="card"><div class="label">Host</div><div class="val">${h.hostname}</div></div>
        <div class="card"><div class="label">CPU Usage</div><div class="val">${h.cpu_percent ?? 'N/A'}%</div></div>
        <div class="card"><div class="label">Memory Usage</div><div class="val">${h.memory_percent ?? 'N/A'}%</div></div>
        <div class="card"><div class="label">Disk Usage</div><div class="val">${h.disk_percent}%</div></div>
        <div class="card"><div class="label">DHCP Utilization</div><div class="val">${data.dhcp_audit.utilization_percent}%</div></div>
        <div class="card"><div class="label">Open Incidents</div><div class="val">${data.telemetry_summary.open_incidents_count}</div></div>
      `;
      document.getElementById('raw').textContent = JSON.stringify(data, null, 2);
    }
    refresh();
    setInterval(refresh, 10000);
  </script>
</body>
</html>
"""


def build_status_payload(root: Path, cfg: dict[str, Any], db_path: Path) -> dict[str, Any]:
    thresholds = cfg.get("thresholds", {})
    host_metrics = collect_host_metrics(thresholds, cfg.get("critical_ports", []))
    fleet = probe_fleet_concurrent(
        cfg.get("dns_targets", ["google.com"]),
        cfg.get("critical_ports", []),
        warn_dns_ms=thresholds.get("dns_latency_warn_ms", 150.0),
    )
    dhcp_report = audit_dhcp_leases(
        root / "configs" / "dhcpd.leases.sample",
        pool_size=100,
        warn_utilization_percent=thresholds.get("dhcp_utilization_warn_percent", 80.0),
    )
    ad_report = audit_ad_users(
        root / "configs" / "ad_users_export.csv",
        stale_days=thresholds.get("ad_stale_account_days", 90),
    )
    report = {
        "host_monitoring": host_metrics.to_dict(),
        "dns_audit": fleet["dns"],
        "dhcp_audit": dhcp_report,
        "active_directory_audit": ad_report,
    }
    store = TelemetryStore(db_path)
    reconciliation = store.record_audit(report)
    report["incident_reconciliation"] = reconciliation
    report["telemetry_summary"] = store.get_summary()
    return report


def serve_dashboard(root: Path, cfg: dict[str, Any], host: str = "127.0.0.1", port: int = 8090) -> None:
    db_path = root / "data" / "telemetry.db"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/metrics":
                metrics = collect_host_metrics(cfg.get("thresholds", {}), cfg.get("critical_ports", []))
                body = format_prometheus_metrics(metrics).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4")
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/api/status":
                payload = json.dumps(build_status_payload(root, cfg, db_path), indent=2).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
                return

            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer((host, port), Handler)
    print(f"InfraSentinel dashboard listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
