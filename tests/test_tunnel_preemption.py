"""Regression tests for TunnelController preemption, watchdog guards, and clean subprocess cancellation."""

from __future__ import annotations

import asyncio
import os
import stat
import sys
import time
from pathlib import Path

import httpx
import psutil
import pytest
from starlette.applications import Starlette

from src import main_desktop
from src.config import Settings, StateStore
from src.desktop.ui_routes import build_admin_routes
from src.mcp_server.server import build_service
from src.tunnel.base import TunnelController, TunnelProvider, TunnelState, run_cli
from src.tunnel.ngrok import NgrokTunnel


class _SlowControllableTunnel(TunnelProvider):
    name = "fake"

    def __init__(
        self,
        settings: Settings,
        *,
        start_delay: float = 1.0,
        refresh_delay: float = 1.0,
        stop_delay: float = 0.0,
        refresh_status: str = "offline",
        swallow_refresh_cancel: bool = False,
    ) -> None:
        super().__init__(settings)
        self.start_delay = start_delay
        self.refresh_delay = refresh_delay
        self.stop_delay = stop_delay
        self.refresh_status = refresh_status
        self.swallow_refresh_cancel = swallow_refresh_cancel
        self.start_calls = 0
        self.stop_calls = 0
        self.refresh_calls = 0
        self.start_entered = asyncio.Event()
        self.start_cancelled = asyncio.Event()
        self.refresh_entered = asyncio.Event()
        self.refresh_cancelled = asyncio.Event()
        self.refresh_release = asyncio.Event()

    async def start(self) -> TunnelState:
        self.start_calls += 1
        self._set("starting", "starting fake tunnel")
        self.start_entered.set()
        try:
            await asyncio.sleep(self.start_delay)
        except asyncio.CancelledError:
            self.start_cancelled.set()
            raise
        return self._set("online", "fake online")

    async def stop(self) -> TunnelState:
        self.stop_calls += 1
        if self.stop_delay > 0:
            await asyncio.sleep(self.stop_delay)
        return self._set("offline", "fake offline")

    async def refresh(self) -> TunnelState:
        self.refresh_calls += 1
        self.refresh_entered.set()
        if self.swallow_refresh_cancel:
            # Simulates a probe finishing just as generation changed without raising CancelledError
            await self.refresh_release.wait()
            return self._set(self.refresh_status, "stale probe result")  # type: ignore[arg-type]
        try:
            await asyncio.sleep(self.refresh_delay)
        except asyncio.CancelledError:
            self.refresh_cancelled.set()
            raise
        return self._set(self.refresh_status, "refreshed")  # type: ignore[arg-type]


def _make_admin_app(
    settings: Settings,
    store: StateStore,
    controller: TunnelController,
) -> Starlette:
    service = build_service(settings, store)
    routes = build_admin_routes(settings, store, service.deps, controller, service)
    return Starlette(routes=routes)


async def _wait_for_pid_exit(pid: int, timeout: float = 3.0) -> bool:
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        if not psutil.pid_exists(pid):
            return True
        try:
            proc = psutil.Process(pid)
            if proc.status() == psutil.STATUS_ZOMBIE:
                return True
        except psutil.NoSuchProcess:
            return True
        await asyncio.sleep(0.02)
    return not psutil.pid_exists(pid)


# ---------------------------------------------------------------------------
# ASGI contention & deduplication
# ---------------------------------------------------------------------------
async def test_stop_preempts_slow_refresh_without_waiting(settings: Settings, store: StateStore) -> None:
    provider = _SlowControllableTunnel(settings, refresh_delay=1.0)
    controller = TunnelController(provider, store)
    app = _make_admin_app(settings, store, controller)

    refresh_task = asyncio.create_task(controller.refresh())
    await asyncio.wait_for(provider.refresh_entered.wait(), timeout=2.0)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        started = time.perf_counter()
        response = await client.post("/api/tunnel/stop")
        elapsed = time.perf_counter() - started

    assert response.status_code == 200
    assert response.json()["tunnel"]["status"] == "offline"
    assert elapsed < 0.35, f"POST /api/tunnel/stop stalled for {elapsed:.3f}s behind refresh()"
    assert provider.refresh_cancelled.is_set()
    assert controller.auto_recover is False
    assert store.tunnel_status == "offline"
    await asyncio.wait_for(refresh_task, timeout=2.0)


async def test_stop_preempts_slow_start_without_waiting(settings: Settings, store: StateStore) -> None:
    provider = _SlowControllableTunnel(settings, start_delay=1.0)
    controller = TunnelController(provider, store)
    app = _make_admin_app(settings, store, controller)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        start_req = asyncio.create_task(client.post("/api/tunnel/start"))
        await asyncio.wait_for(provider.start_entered.wait(), timeout=2.0)

        started = time.perf_counter()
        stop_resp = await client.post("/api/tunnel/stop")
        elapsed = time.perf_counter() - started

        start_resp = await asyncio.wait_for(start_req, timeout=2.0)

    assert stop_resp.status_code == 200
    assert stop_resp.json()["tunnel"]["status"] == "offline"
    assert start_resp.status_code == 200
    assert elapsed < 0.35, f"POST /api/tunnel/stop stalled for {elapsed:.3f}s behind start()"
    assert provider.start_cancelled.is_set()
    assert controller.auto_recover is False
    assert store.tunnel_status == "offline"


async def test_concurrent_starts_deduplicate_onto_single_provider_start(
    settings: Settings, store: StateStore
) -> None:
    provider = _SlowControllableTunnel(settings, start_delay=1.0)
    controller = TunnelController(provider, store)
    app = _make_admin_app(settings, store, controller)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        started = time.perf_counter()
        req1 = asyncio.create_task(client.post("/api/tunnel/start"))
        await asyncio.wait_for(provider.start_entered.wait(), timeout=2.0)
        req2 = asyncio.create_task(client.post("/api/tunnel/start"))
        resp1, resp2 = await asyncio.gather(req1, req2)
        elapsed = time.perf_counter() - started

    assert resp1.status_code == 200
    assert resp2.status_code == 200
    assert resp1.json()["tunnel"]["status"] == "online"
    assert resp2.json()["tunnel"]["status"] == "online"
    assert provider.start_calls == 1
    assert elapsed < 1.5, f"Concurrent starts serialized ({elapsed:.3f}s) instead of deduplicating"
    assert store.tunnel_status == "online"


# ---------------------------------------------------------------------------
# Watchdog & stale refresh guards
# ---------------------------------------------------------------------------
async def test_stop_during_watchdog_refresh_prevents_restart(settings: Settings, store: StateStore) -> None:
    provider = _SlowControllableTunnel(settings, refresh_delay=1.0, refresh_status="offline")
    controller = TunnelController(provider, store)

    runtime = main_desktop.DesktopRuntime.__new__(main_desktop.DesktopRuntime)
    runtime.settings = settings
    runtime.store = store
    runtime.tunnel = controller
    runtime.supervisor = None
    runtime.stop_event = asyncio.Event()

    watcher = asyncio.create_task(runtime._watch_tunnel(interval=0.03))
    try:
        await asyncio.wait_for(provider.refresh_entered.wait(), timeout=2.0)
        started = time.perf_counter()
        stopped = await controller.stop()
        elapsed = time.perf_counter() - started

        assert stopped["status"] == "offline"
        assert elapsed < 0.35
        assert controller.auto_recover is False
        assert store.tunnel_status == "offline"

        # Let several watchdog ticks pass: watchdog must never call provider.start()
        await asyncio.sleep(0.15)
        assert provider.start_calls == 0
        assert controller.auto_recover is False
        assert store.tunnel_status == "offline"
    finally:
        runtime.stop_event.set()
        await asyncio.wait_for(watcher, timeout=2.0)


async def test_recover_aborts_when_disabled_or_generation_changed(settings: Settings, store: StateStore) -> None:
    provider = _SlowControllableTunnel(settings, start_delay=0.01)
    controller = TunnelController(provider, store)

    gen0 = controller.generation
    await controller.stop()
    assert controller.auto_recover is False
    assert controller.generation > gen0

    # auto_recover is False -> recover() must be a no-op and keep auto_recover False
    res1 = await controller.recover()
    assert res1["status"] == "offline"
    assert controller.auto_recover is False
    assert provider.start_calls == 0

    # Even after re-enabling auto_recover via start(), a stale expected_generation must abort
    await controller.start()
    assert provider.start_calls == 1
    res2 = await controller.recover(expected_generation=gen0)
    assert res2["status"] == "online"
    assert provider.start_calls == 1


async def test_stale_refresh_result_does_not_overwrite_state_store(settings: Settings, store: StateStore) -> None:
    provider = _SlowControllableTunnel(
        settings,
        refresh_status="online",
        swallow_refresh_cancel=True,
    )
    controller = TunnelController(provider, store)

    # Start refresh, then manually bump generation via stop() while releasing the stale probe
    refresh_task = asyncio.create_task(controller.refresh())
    await asyncio.wait_for(provider.refresh_entered.wait(), timeout=2.0)

    stop_task = asyncio.create_task(controller.stop())
    await asyncio.sleep(0.02)
    # Release the stale refresh so it returns "online" with the outdated generation
    provider.refresh_release.set()

    await asyncio.wait_for(stop_task, timeout=2.0)
    await asyncio.wait_for(refresh_task, timeout=2.0)

    assert controller.auto_recover is False
    assert store.tunnel_status == "offline"


# ---------------------------------------------------------------------------
# Subprocess clean cancellation (run_cli & NgrokTunnel.start)
# ---------------------------------------------------------------------------
async def test_run_cli_cancellation_terminates_child_process_tree(tmp_path: Path) -> None:
    pid_file = tmp_path / "child.pid"
    script = (
        "import os, pathlib, time\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
        "time.sleep(60)\n"
    )
    task = asyncio.create_task(run_cli([sys.executable, "-c", script], timeout=60.0))

    deadline = time.perf_counter() + 5.0
    while not pid_file.exists() or not pid_file.read_text(encoding="utf-8").strip():
        assert time.perf_counter() < deadline, "child process did not write its PID in time"
        await asyncio.sleep(0.02)
    child_pid = int(pid_file.read_text(encoding="utf-8").strip())
    assert psutil.pid_exists(child_pid)

    # Cancel twice to verify shielded cleanup still completes
    task.cancel()
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=5.0)

    assert await _wait_for_pid_exit(child_pid), f"child PID {child_pid} leaked after run_cli() cancellation"


async def test_ngrok_start_cancellation_terminates_child_process(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pid_file = tmp_path / "ngrok_child.pid"
    fake_script = tmp_path / "fake_ngrok.py"
    fake_script.write_text(
        "import os, pathlib, time\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )

    if os.name == "nt":
        wrapper = tmp_path / "fake_ngrok.cmd"
        wrapper.write_text(f'@echo off\r\n"{sys.executable}" "{fake_script}" %*\r\n', encoding="utf-8")
    else:
        wrapper = tmp_path / "fake_ngrok.sh"
        wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fake_script}" "$@"\n', encoding="utf-8")
        wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)

    tunnel = NgrokTunnel(settings)
    monkeypatch.setattr(tunnel, "_binary", lambda: str(wrapper))

    task = asyncio.create_task(tunnel.start())
    deadline = time.perf_counter() + 5.0
    while not pid_file.exists() or not pid_file.read_text(encoding="utf-8").strip():
        assert time.perf_counter() < deadline, "fake ngrok child did not write its PID in time"
        await asyncio.sleep(0.02)
    child_pid = int(pid_file.read_text(encoding="utf-8").strip())
    assert psutil.pid_exists(child_pid)

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=5.0)

    assert tunnel._process is None
    assert tunnel._drain_task is None
    assert await _wait_for_pid_exit(child_pid), f"ngrok child PID {child_pid} leaked after start() cancellation"
