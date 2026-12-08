"""Cross-platform server health, resource, and port monitoring."""

from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass
class Alert:
    severity: str
    component: str
    message: str


@dataclass
class HostMetrics:
    timestamp: str
    hostname: str
    os_name: str
    os_release: str
    cpu_percent: float | None
    memory_percent: float | None
    disk_percent: float
    disk_free_gb: float
    disk_total_gb: float
    port_checks: list[dict[str, Any]]
    alerts: list[dict[str, str]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _get_cpu_percent() -> float | None:
    try:
        import psutil  # type: ignore

        return round(float(psutil.cpu_percent(interval=0.2)), 2)
    except ImportError:
        pass

    if platform.system() == "Windows":
        try:
            out = subprocess.check_output(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average",
                ],
                text=True,
                timeout=5,
            ).strip()
            return round(float(out), 2) if out else None
        except Exception:
            return None
    try:
        load1, _, _ = os.getloadavg()
        cpus = os.cpu_count() or 1
        return round(min(100.0, (load1 / cpus) * 100.0), 2)
    except Exception:
        return None


def _get_memory_percent() -> float | None:
    try:
        import psutil  # type: ignore

        return round(float(psutil.virtual_memory().percent), 2)
    except ImportError:
        pass

    if platform.system() == "Windows":
        try:
            out = subprocess.check_output(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "$o=Get-CimInstance Win32_OperatingSystem; [math]::Round((($o.TotalVisibleMemorySize-$o.FreePhysicalMemory)/$o.TotalVisibleMemorySize)*100,2)",
                ],
                text=True,
                timeout=5,
            ).strip()
            return float(out) if out else None
        except Exception:
            return None

    try:
        meminfo: dict[str, int] = {}
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                parts = line.split(":")
                if len(parts) == 2:
                    meminfo[parts[0].strip()] = int(parts[1].strip().split()[0])
        total = meminfo.get("MemTotal", 0)
        avail = meminfo.get("MemAvailable", 0)
        if total > 0:
            return round(((total - avail) / total) * 100.0, 2)
    except Exception:
        pass
    return None


def check_tcp_port(host: str, port: int, timeout: float = 1.5) -> dict[str, Any]:
    """Check if a TCP port is reachable and measure connect latency."""
    start = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        err = sock.connect_ex((host, port))
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        return {
            "host": host,
            "port": port,
            "open": err == 0,
            "latency_ms": latency_ms,
        }
    except OSError as exc:
        return {"host": host, "port": port, "open": False, "error": str(exc)}
    finally:
        sock.close()


def collect_host_metrics(
    thresholds: dict[str, Any],
    critical_ports: list[dict[str, Any]] | None = None,
    disk_path: str | None = None,
) -> HostMetrics:
    """Collect CPU, memory, disk, and port metrics and evaluate alert thresholds."""
    target_path = disk_path or ("C:\\" if platform.system() == "Windows" else "/")
    usage = shutil.disk_usage(target_path)
    disk_total_gb = round(usage.total / (1024**3), 2)
    disk_free_gb = round(usage.free / (1024**3), 2)
    disk_percent = round(((usage.total - usage.free) / usage.total) * 100.0, 2)

    cpu_pct = _get_cpu_percent()
    mem_pct = _get_memory_percent()

    alerts: list[Alert] = []
    if cpu_pct is not None:
        if cpu_pct >= thresholds.get("cpu_crit_percent", 90.0):
            alerts.append(Alert("CRITICAL", "CPU", f"CPU usage at {cpu_pct}%"))
        elif cpu_pct >= thresholds.get("cpu_warn_percent", 75.0):
            alerts.append(Alert("WARN", "CPU", f"CPU usage at {cpu_pct}%"))

    if mem_pct is not None:
        if mem_pct >= thresholds.get("memory_crit_percent", 92.0):
            alerts.append(Alert("CRITICAL", "Memory", f"Memory usage at {mem_pct}%"))
        elif mem_pct >= thresholds.get("memory_warn_percent", 80.0):
            alerts.append(Alert("WARN", "Memory", f"Memory usage at {mem_pct}%"))

    if disk_percent >= thresholds.get("disk_crit_percent", 90.0):
        alerts.append(Alert("CRITICAL", "Disk", f"Disk usage at {disk_percent}%"))
    elif disk_percent >= thresholds.get("disk_warn_percent", 80.0):
        alerts.append(Alert("WARN", "Disk", f"Disk usage at {disk_percent}%"))

    port_results: list[dict[str, Any]] = []
    for item in critical_ports or []:
        res = check_tcp_port(item["host"], int(item["port"]))
        res["service"] = item.get("service", f"port-{item['port']}")
        port_results.append(res)
        if not res["open"] and not item.get("optional", False):
            alerts.append(
                Alert(
                    "CRITICAL",
                    "Port",
                    f"Service {res['service']} unreachable on {item['host']}:{item['port']}",
                )
            )

    return HostMetrics(
        timestamp=datetime.now(timezone.utc).isoformat(),
        hostname=socket.gethostname(),
        os_name=platform.system(),
        os_release=platform.release(),
        cpu_percent=cpu_pct,
        memory_percent=mem_pct,
        disk_percent=disk_percent,
        disk_free_gb=disk_free_gb,
        disk_total_gb=disk_total_gb,
        port_checks=port_results,
        alerts=[asdict(a) for a in alerts],
    )


def format_prometheus_metrics(metrics: HostMetrics) -> str:
    """Render host metrics in Prometheus text exposition format."""
    lines = [
        "# HELP infrasentinel_disk_used_percent Disk utilization percentage",
        "# TYPE infrasentinel_disk_used_percent gauge",
        f'infrasentinel_disk_used_percent{{host="{metrics.hostname}"}} {metrics.disk_percent}',
        "# HELP infrasentinel_alerts_total Active infrastructure alerts",
        "# TYPE infrasentinel_alerts_total gauge",
        f'infrasentinel_alerts_total{{host="{metrics.hostname}"}} {len(metrics.alerts)}',
    ]
    if metrics.cpu_percent is not None:
        lines.extend([
            "# HELP infrasentinel_cpu_used_percent CPU utilization percentage",
            "# TYPE infrasentinel_cpu_used_percent gauge",
            f'infrasentinel_cpu_used_percent{{host="{metrics.hostname}"}} {metrics.cpu_percent}',
        ])
    if metrics.memory_percent is not None:
        lines.extend([
            "# HELP infrasentinel_memory_used_percent Memory utilization percentage",
            "# TYPE infrasentinel_memory_used_percent gauge",
            f'infrasentinel_memory_used_percent{{host="{metrics.hostname}"}} {metrics.memory_percent}',
        ])
    return "\n".join(lines) + "\n"
