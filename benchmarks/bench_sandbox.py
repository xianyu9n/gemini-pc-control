"""Linux Sandbox (unkernel): isolation invariants, boot/exec latency, and workflow savings."""

from __future__ import annotations

import asyncio
import tempfile
import time
from typing import Any

from mcp.server.mcpserver.exceptions import ToolError

from src.mcp_server import tools_fs, tools_sandbox

from ._perf import Workload, fixture, timings
from .harness import json_bytes_and_tokens


def _check_runtime_ready() -> str | None:
    try:
        tools_sandbox.find_node24_executable()
        tools_sandbox.find_unkernel_package_dir()
    except ToolError as exc:
        return str(exc)
    return None


async def run_sandbox_async(config: Workload) -> dict[str, Any]:
    skip_reason = _check_runtime_ready()
    if skip_reason is not None:
        return {"skipped": skip_reason}

    with fixture() as (ws, deps):
        filenames = [f"doc_{i}.txt" for i in range(8)]
        traditional_tokens = 0
        for name in filenames:
            path = ws / name
            path.write_bytes(b"sample\n" * 64)
            args = {"path": str(path)}
            payload = tools_fs.read_file(deps, **args)
            traditional_tokens += json_bytes_and_tokens(args)[1] + json_bytes_and_tokens(payload)[1]

        # 1. Isolation & security invariants
        ro_attempts = [
            "touch /work/_escape_probe",
            "echo hacked > /work/doc_0.txt",
        ]
        ro_blocked = 0
        net_disabled = 0
        for cmd in ro_attempts:
            res = await tools_sandbox.run_linux_sandbox(
                deps,
                command=cmd,
                workspace_root=str(ws),
                distro="none",
                timeout_sec=15,
            )
            host_clean = (
                not (ws / "_escape_probe").exists()
                and (ws / "doc_0.txt").read_bytes() == b"sample\n" * 64
            )
            if not res.get("ok") and host_clean:
                ro_blocked += 1
            if res.get("network") is False and res.get("read_only") is True:
                net_disabled += 1

        outside_rejected = 0
        with tempfile.TemporaryDirectory(prefix="gpc-sandbox-outside-") as outside_dir:
            try:
                await tools_sandbox.run_linux_sandbox(
                    deps,
                    command="ls /work",
                    workspace_root=outside_dir,
                    distro="none",
                    timeout_sec=10,
                )
            except ToolError:
                outside_rejected = 1

        # 2. Performance probes (none vs alpine) + workflow token comparison
        count_cmd = "wc -l /work/doc_*.txt | tail -n 1"
        expected_total = str(64 * len(filenames))
        times: dict[str, list[float]] = {"none": [], "alpine": []}
        sandbox_tokens = 0

        for distro_name in ("none", "alpine"):
            for _ in range(config.samples):
                start = time.perf_counter()
                res = await tools_sandbox.run_linux_sandbox(
                    deps,
                    command=count_cmd,
                    workspace_root=str(ws),
                    distro=distro_name,
                    timeout_sec=20,
                )
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                times[distro_name].append(elapsed_ms)
                if not res.get("ok") or expected_total not in str(res.get("stdout", "")):
                    raise RuntimeError(f"bad sandbox result for {distro_name}: {res}")
                if distro_name == "none" and sandbox_tokens == 0:
                    req_args = {
                        "command": count_cmd,
                        "workspace_root": str(ws),
                        "distro": "none",
                    }
                    sandbox_tokens = json_bytes_and_tokens(req_args)[1] + json_bytes_and_tokens(res)[1]

        return {
            "isolation": {
                "ro_write_blocked_pct": 100.0 * ro_blocked / len(ro_attempts),
                "outside_workspace_rejected_pct": 100.0 * outside_rejected,
                "network_disabled_pct": 100.0 * net_disabled / len(ro_attempts),
            },
            "none": timings(times["none"]),
            "alpine": timings(times["alpine"]),
            "workflow": {
                "regular_turns": len(filenames),
                "sandbox_turns": 1,
                "turn_reduction_pct": 100.0 * (1.0 - 1.0 / len(filenames)),
                "regular_tokens_est": traditional_tokens,
                "sandbox_tokens_est": sandbox_tokens,
                "tokens_saved_pct": 100.0 * (1.0 - sandbox_tokens / traditional_tokens),
            },
        }


def run_sandbox_suite(config: Workload) -> dict[str, Any]:
    return asyncio.run(run_sandbox_async(config))
