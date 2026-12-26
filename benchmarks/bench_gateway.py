"""Measure a private loopback supervisor and its own workers; never a deployed gateway."""
from __future__ import annotations

import asyncio
import contextlib
import json
import sys
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import psutil

from src import hot_reload
from src.config import Settings
from src.hot_reload import SupervisorRuntime
from src.mcp_server.common import ToolDeps
from src.mcp_server.server import build_service
from src.oauth.middleware import BearerAuthGate
from src.security.action_summarizer import summarize_action
from src.tunnel.base import build_tunnel

from ._perf import Workload, fixture, measured, timings
from .bench_agent_protocol import _McpRpcClient, _mint_access_token

_REPO = Path(__file__).resolve().parents[1]
_WORKER_ENV = hot_reload.build_worker_env


def _private_env(settings: Settings, *, tunnel_status: str) -> dict[str, str]:
    # Copy no operator credentials, dotenv overrides, or external client configuration.
    env = _WORKER_ENV(settings, tunnel_status=tunnel_status)
    keep = {
        "PUBLIC_BASE_URL", "TUNNEL_PROVIDER", "PUBLIC_PORT", "ADMIN_PORT",
        "OWNER_APPROVAL_PASSWORD", "OAUTH_SIGNING_SECRET", "APPROVAL_PIN", "ADMIN_TOKEN",
        "DEFAULT_WORKSPACES", "APPROVAL_TIMEOUT_SECONDS", "PROPOSAL_TTL_SECONDS",
        "REPLAY_GRACE_SECONDS", "ALLOW_SELF_EDIT", "DATA_DIR", "LOG_DIR", "TUNNEL_STATUS",
        "PYTHONUTF8", "SYSTEMROOT", "WINDIR", "PATH", "COMSPEC",
    }
    allowed = {k: v for k, v in env.items() if k.upper() in keep}
    temp = str(settings.data_dir.parent)
    allowed.update(MCP_BENCH_FIXTURE="1", TEMP=temp, TMP=temp, TMPDIR=temp, PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1")
    return allowed


@dataclass
class Gateway:
    ws: Path
    deps: ToolDeps
    runtime: SupervisorRuntime
    rpc: _McpRpcClient
    admin: httpx.AsyncClient
    token: str = field(repr=False)
    cold_ms: float = 0.0
    ready: list[Path] = field(default_factory=list)
    workers: list[psutil.Process] = field(default_factory=list)

    def worker(self) -> psutil.Process:
        active = self.runtime.active_worker
        if active is None:
            raise RuntimeError("isolated worker was not started")
        proc = psutil.Process(active.pid)
        if proc not in self.workers:
            self.workers.append(proc)
        return proc

    async def reload(self) -> tuple[float, float]:
        old = self.worker()
        started = time.perf_counter()
        result = await self.runtime.reload()
        cutover = time.perf_counter()
        if not result["ok"] or old.pid == self.worker().pid:
            raise RuntimeError("bench worker not replaced")
        draining = list(self.runtime._draining)
        if draining:
            await asyncio.wait_for(asyncio.gather(*draining), timeout=25)
        return (cutover - started) * 1000, (time.perf_counter() - cutover) * 1000

    def leftovers(self) -> dict[str, int]:
        return {"residual_workers": sum(proc.is_running() for proc in self.workers),
                "ready_files": sum(p.exists() for p in self.ready)}


@contextlib.asynccontextmanager
async def gateway() -> AsyncIterator[Gateway]:
    """A new loopback-only service with a synthetic account and temporary state."""
    with fixture() as (ws, deps):
        settings, store = deps.settings, deps.state
        if settings.host != "127.0.0.1" or settings.tunnel_provider != "none":
            raise ValueError("this benchmark only supports a private loopback fixture")
        (ws / "example.txt").write_bytes(b"synthetic\n" * 20)
        (ws / "example.bin").write_bytes(b"0123456789ABCDEF" * 4096)
        service = build_service(settings, store)
        try:
            token = _mint_access_token(service, settings)
        finally:
            service.deps.audit.close()
        paths: list[Path] = []

        def command(path: Path) -> list[str]:
            paths.extend((path, path.with_suffix(path.suffix + ".tmp")))
            return [sys.executable, "-m", "benchmarks._worker", str(path)]

        runtime = SupervisorRuntime(settings, store, build_tunnel(settings, store),
                                    worker_cwd=_REPO, worker_cmd_builder=command, watch_sources=False)
        with patch.object(hot_reload, "build_worker_env", _private_env):
            try:
                start = time.perf_counter()
                await runtime.start()
                cold = (time.perf_counter() - start) * 1000
                async with (
                    httpx.AsyncClient(base_url=settings.public_base_url, trust_env=False, timeout=15) as public,
                    httpx.AsyncClient(base_url=f"http://127.0.0.1:{runtime.actual_admin_port}", trust_env=False,
                                      headers={"X-Admin-Token": settings.admin_token_value}, timeout=15) as admin,
                ):
                    g = Gateway(ws, deps, runtime, _McpRpcClient(public, token), admin, token, cold, paths)
                    g.worker()
                    yield g
            finally:
                await runtime.shutdown()


async def rpc_sample(rpc: _McpRpcClient, name: str, args: dict[str, Any]) -> float:
    started = time.perf_counter()
    result, _, _ = await rpc.tool_call(name, args)
    data = result.get("result") or {}
    if "error" in result or data.get("isError") or not data.get("content"):
        raise RuntimeError(f"synthetic {name} failed")
    return (time.perf_counter() - started) * 1000


async def _component_costs(g: Gateway, samples: int) -> dict[str, Any]:
    args = {"path": str(g.ws / "example.txt")}

    async def noop() -> dict[str, bool]:
        return {"ok": True}

    async def accepted(scope: dict[str, Any], receive: Any, send: Any) -> None:
        return None

    # Header gate alone; validation by the SDK/store is a different measurement.
    bearer = BearerAuthGate(accepted, metadata_url=g.deps.settings.public_base_url)
    scope = {"type": "http", "path": "/mcp", "headers": [(b"authorization", b"Bearer " + g.token.encode())]}
    summary, audit, gate, header_us = [], [], [], []
    for _ in range(samples):
        started = time.perf_counter()
        for _ in range(100):
            await bearer(scope, None, None)
        header_us.append((time.perf_counter() - started) * 1_000_000 / 100)
        summary.append(measured(lambda: summarize_action(
            "read_file", args, workspaces=[str(g.ws)]))[1])
        audit.append(measured(lambda: g.deps.audit.record("benchmark", tool="read_file", ok=True))[1])
        started = time.perf_counter()
        await g.deps.guard.run("read_file", args, "read_only", noop)
        gate.append((time.perf_counter() - started) * 1000)
    return {"summary": timings(summary), "audit": timings(audit), "guard_inclusive": timings(gate),
            "header_gate_mean_us": sum(header_us) / samples}


async def _switch(g: Gateway) -> dict[str, Any]:
    stop = asyncio.Event()
    seen = {"rpc": 0, "admin": 0, "errors": 0, "audit": 0}
    ticks: list[float] = []
    ready = asyncio.Event()
    marker = asyncio.Event()
    marker_file = g.ws / "post-switch.txt"
    marker_file.write_bytes(b"post-switch\n")

    async def lag() -> None:
        while not stop.is_set():
            start = time.perf_counter()
            await asyncio.sleep(0.01)
            ticks.append(max(0, (time.perf_counter() - start - 0.01) * 1000))

    async def traffic() -> None:
        while not stop.is_set():
            for kind in ("rpc", "admin"):
                try:
                    if kind == "rpc":
                        await rpc_sample(g.rpc, "read_binary_file", {"path": str(g.ws / "example.bin")})
                    else:
                        response = await g.admin.get("/api/ping")
                        response.raise_for_status()
                    seen[kind] += 1
                except (httpx.HTTPError, RuntimeError, ValueError):
                    seen["errors"] += 1
            await asyncio.sleep(0.04)

    async def events() -> str:
        try:
            async with g.admin.stream("GET", "/api/events") as response:
                response.raise_for_status()
                audit = False
                async for line in response.aiter_lines():
                    if line.startswith("event:"):
                        audit = line == "event: audit"
                    if audit and line.startswith("data:"):
                        data = json.loads(line[5:])
                        seen["audit"] += 1
                        ready.set()
                        if (data.get("tool") == "read_file" and data.get("ok")
                                and (data.get("arguments") or {}).get("path") == str(marker_file)):
                            marker.set()
                        audit = False
            # /api/events is an unbounded feed. EOF before the client closes
            # means an interruption even if the proxy sent a normal HTTP EOF.
            return "server_eof"
        except httpx.TimeoutException:
            return "timeout"
        except httpx.HTTPError:
            return "http_error"

    watcher = asyncio.create_task(events())
    load = asyncio.create_task(traffic())
    ticker = asyncio.create_task(lag())
    try:
        await asyncio.wait_for(ready.wait(), timeout=10)
        if watcher.done():
            raise RuntimeError(f"control stream ended before reload: {watcher.result()}")
        cutover, drain = await g.reload()
        # The long-lived admin stream belongs to a worker. Record a disconnect
        # separately from lost finite /mcp SSE responses; never hide a reconnect.
        await rpc_sample(g.rpc, "read_file", {"path": str(marker_file)})
        for _ in range(50):
            if watcher.done() or marker.is_set():
                break
            await asyncio.sleep(0.02)
        stream_end = watcher.result() if watcher.done() else (
            "client_closed" if marker.is_set() else "missing_post_switch_event"
        )
        disconnected = int(stream_end != "client_closed")
    finally:
        stop.set()
        watcher.cancel()
        await asyncio.gather(watcher, return_exceptions=True)
        await asyncio.gather(load, ticker)
    if not (seen["rpc"] and seen["admin"] and seen["audit"]):
        raise RuntimeError("insufficient mixed traffic to assess reload")
    return {"ready_ms": cutover, "drain_ms": drain, "admin_sse_disconnects": disconnected, "admin_sse_end": stream_end,
            "requests": seen["rpc"] + seen["admin"] + seen["errors"], "failed_requests": seen["errors"],
            "max_tick_lag_ms": max(ticks, default=0), "audit_events": seen["audit"]}


async def run_gateway_async(config: Workload) -> dict[str, Any]:
    async with gateway() as g:
        active = g.runtime.active_worker
        if active is None:
            raise RuntimeError("missing worker")
        args = {"path": str(g.ws / "example.txt")}
        direct, proxy = [], []
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{active.public_port}",
                                     trust_env=False, timeout=15) as client:
            rpc = _McpRpcClient(client, g.token)
            for i in range(config.samples + 1):
                one = await rpc_sample(rpc, "read_file", args)
                if i:  # drop connection setup for direct path
                    direct.append(one)
        for i in range(config.samples + 1):
            two = await rpc_sample(g.rpc, "read_file", args)
            if i:  # drop connection setup for proxy path
                proxy.append(two)
        components = await _component_costs(g, config.samples)
        switches = [await _switch(g) for _ in range(config.reloads)]
    failures = sum(s["failed_requests"] for s in switches)
    requests = sum(s["requests"] for s in switches)
    return {"direct": timings(direct), "proxy": timings(proxy), "cold_ms": g.cold_ms,
            "overhead_ms": timings(proxy)["p50_ms"] - timings(direct)["p50_ms"],
            "components": components, "switches": switches,
            "reload": {**g.leftovers(), "requests": requests, "failure_pct": 100 * failures / requests,
                       "ready_p95_ms": timings([s["ready_ms"] for s in switches])["p95_ms"],
                       "drain_p95_ms": timings([s["drain_ms"] for s in switches])["p95_ms"],
                       "max_tick_lag_ms": max(s["max_tick_lag_ms"] for s in switches),
                       "admin_sse_disconnects": sum(s["admin_sse_disconnects"] for s in switches),
                       "admin_sse_disconnect_pct": 100 * sum(s["admin_sse_disconnects"] for s in switches) / len(switches)}}


def run_gateway_suite(config: Workload) -> dict[str, Any]:
    return asyncio.run(run_gateway_async(config))
