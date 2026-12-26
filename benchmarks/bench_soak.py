"""Short/long mixed loopback soak. Large runs require an explicit request."""
from __future__ import annotations

import asyncio
import time
from typing import Any

import psutil

from src.mcp_server import tools_fs
from src.security.audit import DEFAULT_BACKUP_COUNT, DEFAULT_MAX_LOG_BYTES, AuditLog

from ._perf import MIB, Workload
from .bench_gateway import Gateway, gateway, rpc_sample


def _resources(g: Gateway) -> tuple[int, int | None, float]:
    rss, handles, cpu = 0, 0, 0.0
    processes = (psutil.Process(), g.worker())
    for process in processes:
        with process.oneshot():
            rss += process.memory_info().rss
            if hasattr(process, "num_handles"):
                handles += process.num_handles()
            times = process.cpu_times()
            cpu += times.user + times.system
    return rss, handles if hasattr(processes[0], "num_handles") else None, cpu


def _slope(points: list[tuple[int, float]]) -> float:
    """Least-squares slope per 1000 successful requests, not a leak verdict."""
    mx = sum(x for x, _ in points) / len(points)
    my = sum(y for _, y in points) / len(points)
    denominator = sum((x - mx) ** 2 for x, _ in points)
    if not denominator:
        raise ValueError("two distinct observation points required")
    return 1000 * sum((x - mx) * (y - my) for x, y in points) / denominator


def _rotation(g: Gateway) -> dict[str, int]:
    directory = g.deps.settings.data_dir
    audit = AuditLog(directory / "rotation.jsonl", max_bytes=4096, backup_count=2)
    try:
        for i in range(64):
            audit.record("synthetic", ok=True, detail={"sequence": i, "pad": "x" * 512})
    finally:
        audit.close()
    files = list(directory.glob("rotation.jsonl*"))
    if len(files) < 2:
        raise RuntimeError("synthetic rotation never occurred")
    size = sum(p.stat().st_size for p in files)
    g.deps.audit.flush()
    actual = sum(p.stat().st_size for p in directory.glob("audit.jsonl*"))
    if not actual:
        raise RuntimeError("expected a real audit log in the isolated fixture")
    return {"rotation_files": len(files), "rotation_bytes": size, "rotation_excess_bytes": max(0, size - 4096 * 3),
            "audit_bytes": actual, "audit_excess_bytes": max(0, actual - (DEFAULT_BACKUP_COUNT + 1) * DEFAULT_MAX_LOG_BYTES)}


async def run_soak_async(config: Workload) -> dict[str, Any]:
    if config.operations < max(4, config.reloads + 1):
        raise ValueError("soak operations must be >= 4 and exceed reloads")
    async with gateway() as g:
        actions = [
            ("read_file", {"path": str(g.ws / "example.txt")}),
            ("list_directory", {"path": str(g.ws), "max_depth": 1}),
            ("read_binary_file", {"path": str(g.ws / "example.bin"), "chunk_size": 1024}),
            ("search_files", {"path": str(g.ws), "query": "synthetic", "max_results": 1}),
        ]
        for name, kwargs in actions:
            await rpc_sample(g.rpc, name, kwargs)
        rss, handles, cpu0 = _resources(g)
        started = time.perf_counter()
        await asyncio.sleep(0.25)
        cpu_delta = _resources(g)[2] - cpu0
        idle_cpu = 100 * cpu_delta / (time.perf_counter() - started)
        mem = [(0, rss / MIB)]
        counts = [(0, float(handles))] if handles is not None else []
        reload_at = {config.operations * i // (config.reloads + 1) for i in range(1, config.reloads + 1)}
        split = max(1, config.operations // 20)
        writes = 0
        start = time.perf_counter()
        for i in range(1, config.operations + 1):
            name, kwargs = actions[(i - 1) % len(actions)]
            await rpc_sample(g.rpc, name, kwargs)
            if i in reload_at:
                await g.reload()
            if i % split == 0 or i == config.operations:
                # A separate component probe in the temporary fixture. Do not count an
                # authorization proposal as a successful write or weaken the live gate.
                scratch = g.ws / "scratch.txt"
                tools_fs.write_file(g.deps, str(scratch), str(i), overwrite=True)
                if scratch.read_text(encoding="utf-8") != str(i):
                    raise RuntimeError("synthetic atomic write was not persisted")
                writes += 1
                cur_rss, cur_handles, _ = _resources(g)
                mem.append((i, cur_rss / MIB))
                if cur_handles is not None:
                    counts.append((i, float(cur_handles)))
        elapsed = time.perf_counter() - start
        files = _rotation(g)
        residual = sum(1 for p in g.ws.rglob("*") if p.name.startswith((".write-", ".binwrite-", ".download-")))
    report = {"operations": config.operations, "reloads": len(reload_at), "component_writes": writes,
              "calls_s_including_reload": config.operations / elapsed,
              "idle_cpu_pct": idle_cpu, "idle_rss_mib": rss / MIB, "idle_handles": handles,
              "rss_slope": _slope(mem), "handles_slope": _slope(counts) if counts else None,
              "rss_samples": mem, "handle_samples": counts, "residual_temp_files": residual,
              **g.leftovers(), **files}
    return report


def run_soak_suite(config: Workload) -> dict[str, Any]:
    return asyncio.run(run_soak_async(config))
