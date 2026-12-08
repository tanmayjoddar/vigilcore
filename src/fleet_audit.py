"""Concurrent multi-target DNS and TCP service probing with benchmark support."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from src.net_ad_audit import check_dns_targets
from src.system_monitor import check_tcp_port


def probe_fleet_sequential(
    dns_targets: list[str],
    port_targets: list[dict[str, Any]],
    warn_dns_ms: float = 150.0,
) -> dict[str, Any]:
    """Run DNS and TCP port probes sequentially (baseline)."""
    start = time.perf_counter()
    dns_results = check_dns_targets(dns_targets, warn_latency_ms=warn_dns_ms)
    port_results = [
        {**check_tcp_port(p["host"], int(p["port"])), "service": p.get("service", "")}
        for p in port_targets
    ]
    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
    return {"mode": "sequential", "elapsed_ms": elapsed_ms, "dns": dns_results, "ports": port_results}


def probe_fleet_concurrent(
    dns_targets: list[str],
    port_targets: list[dict[str, Any]],
    warn_dns_ms: float = 150.0,
    max_workers: int = 8,
) -> dict[str, Any]:
    """Run DNS and TCP port probes concurrently using a bounded thread pool."""
    start = time.perf_counter()
    dns_results: list[dict[str, Any]] = []
    port_results: list[dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        dns_futures = {
            pool.submit(check_dns_targets, [domain], warn_dns_ms): domain for domain in dns_targets
        }
        port_futures = {
            pool.submit(check_tcp_port, p["host"], int(p["port"])): p for p in port_targets
        }

        for fut in as_completed(dns_futures):
            dns_results.extend(fut.result())
        for fut in as_completed(port_futures):
            meta = port_futures[fut]
            res = fut.result()
            res["service"] = meta.get("service", "")
            port_results.append(res)

    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
    return {"mode": "concurrent", "elapsed_ms": elapsed_ms, "dns": dns_results, "ports": port_results}


def benchmark_probes(
    dns_targets: list[str],
    port_targets: list[dict[str, Any]],
    max_workers: int = 8,
) -> dict[str, Any]:
    """Compare sequential vs concurrent fleet probing latency."""
    seq = probe_fleet_sequential(dns_targets, port_targets)
    conc = probe_fleet_concurrent(dns_targets, port_targets, max_workers=max_workers)
    seq_ms = seq["elapsed_ms"]
    conc_ms = conc["elapsed_ms"]
    speedup = round(seq_ms / max(conc_ms, 0.01), 2)
    reduction_pct = round(((seq_ms - conc_ms) / max(seq_ms, 0.01)) * 100.0, 2)
    return {
        "total_checks": len(dns_targets) + len(port_targets),
        "sequential_ms": seq_ms,
        "concurrent_ms": conc_ms,
        "speedup_x": speedup,
        "latency_reduction_percent": reduction_pct,
    }
