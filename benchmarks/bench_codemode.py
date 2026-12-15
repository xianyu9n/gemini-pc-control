"""Code Mode: bounded, non-adversarial scripts in a synthetic workspace."""
from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any

import psutil

from src.codemode.runner import IsolatedRunner
from src.codemode.validator import validate_script
from src.mcp_server import tools_codemode, tools_fs

from ._perf import Workload, fixture, timings
from .harness import json_bytes_and_tokens


def _validation() -> dict[str, float]:
    allowed = ["ws.emit('ok', 1)", "x = [1, 2, 3]\nws.emit('total', sum(x))"]
    # Negative controls are parser errors / empty inputs, not escape attempts.
    invalid = ["", "def missing(:\n    pass"]
    return {
        "benign_false_positive_pct": 100 * sum(not validate_script(s).ok for s in allowed) / len(allowed),
        "invalid_rejected_pct": 100 * sum(not validate_script(s).ok for s in invalid) / len(invalid),
    }


async def _cleanup_probe(ws: Path) -> dict[str, Any]:
    # A slow mock RPC bounded by the existing runner timeout; no unbounded CPU load.
    async def slow_read(method: str, params: dict[str, Any]) -> Any:
        await asyncio.sleep(2)
        return "fixture"

    started = time.perf_counter()
    result = await IsolatedRunner().run("ws.read_text('one.txt')", workspace_root=ws,
                                        rpc_handler=slow_read, timeout_sec=0.4)
    elapsed = (time.perf_counter() - started) * 1000
    if not result.timed_out or result.pid is None:
        raise RuntimeError("controlled timeout was not observed")
    return {
        "timeout_wall_ms": elapsed, "residual_processes": int(psutil.pid_exists(result.pid)),
        "residual_temp_dirs": int(bool(result.temp_dir and Path(result.temp_dir).exists())),
    }


async def run_codemode_async(config: Workload) -> dict[str, Any]:
    with fixture() as (ws, deps):
        filenames = [f"doc_{i}.txt" for i in range(8)]
        traditional = 0
        for name in filenames:
            path = ws / name
            path.write_bytes(b"sample\n" * 64)
            args = {"path": str(path)}
            payload = tools_fs.read_file(deps, **args)
            traditional += json_bytes_and_tokens(args)[1] + json_bytes_and_tokens(payload)[1]
        script = f"names = {filenames!r}\nn = 0\nfor f in names:\n    n += len(ws.read_text(f).splitlines())\nws.emit('rows', n)"
        args = {"workspace_root": str(ws), "intent_summary": "Count synthetic text rows", "script": script}
        times: dict[str, list[float]] = {"readonly": [], "generic": []}
        for _ in range(config.samples):
            for mode in ("readonly", "generic"):
                start = time.perf_counter()
                if mode == "readonly":
                    result = await tools_codemode.run_readonly_workspace_script(deps, **args)
                else:
                    result = await tools_codemode.run_workspace_script(deps, access_mode="read_only", **args)
                times[mode].append((time.perf_counter() - start) * 1000)
                if not result.get("ok") or result.get("emitted", {}).get("rows") != 64 * len(filenames):
                    raise RuntimeError(f"bad Code Mode result for {mode}: {result.get('error', {}).get('code')}")
                if mode == "readonly":
                    scripted = json_bytes_and_tokens(args)[1] + json_bytes_and_tokens(result)[1]
        return {
            "validation": _validation(), "cleanup": await _cleanup_probe(ws),
            **{key: timings(vals) for key, vals in times.items()},
            "workflow": {
                "regular_turns": len(filenames), "script_turns": 1,
                "turn_reduction_pct": 100 * (1 - 1 / len(filenames)),
                "regular_tokens_est": traditional, "script_tokens_est": scripted,
                "tokens_saved_pct": 100 * (1 - scripted / traditional),
            },
        }


def run_codemode_suite(config: Workload) -> dict[str, Any]:
    return asyncio.run(run_codemode_async(config))
