"""Public tunnel abstraction (Tailscale Funnel / ngrok / none)."""

from __future__ import annotations

import asyncio
import logging
import os
import time
from abc import ABC, abstractmethod
from collections.abc import Coroutine
from datetime import datetime, timezone
from typing import Any, Literal, Sequence

from pydantic import BaseModel

from ..config import Settings, StateStore
from ..mcp_server.proc import (
    decode_console,
    hidden_subprocess_kwargs,
    sanitized_subprocess_env,
    terminate_process_tree,
)

logger = logging.getLogger("src.tunnel")

TunnelStatus = Literal["offline", "starting", "online", "error"]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class TunnelState(BaseModel):
    provider: str = "none"
    status: TunnelStatus = "offline"
    public_url: str = ""
    local_port: int = 0
    message: str = ""
    updated_at: str = ""


class CliResult(BaseModel):
    code: int | None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False


async def shield_cleanup(coro: Coroutine[Any, Any, Any]) -> None:
    """Ensure a cleanup coroutine runs to completion even under repeated cancellation."""
    cleanup = asyncio.ensure_future(coro)
    while not cleanup.done():
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            pass


async def _drain_cancelled(task: asyncio.Task[Any]) -> None:
    try:
        await task
    except (asyncio.CancelledError, Exception):  # noqa: S110
        pass


async def _cancel_tasks(tasks: Sequence[asyncio.Task[Any] | None]) -> None:
    active = [task for task in tasks if task is not None and not task.done()]
    for task in active:
        task.cancel()
    for task in active:
        await _drain_cancelled(task)


async def run_cli(args: Sequence[str], *, timeout: float = 30.0) -> CliResult:
    """Run an external CLI hidden and capture its output (never flashes a console)."""
    started = time.perf_counter()
    spawn_kwargs: dict[str, Any] = dict(hidden_subprocess_kwargs())
    if os.name != "nt":
        spawn_kwargs["start_new_session"] = True
    process = await asyncio.create_subprocess_exec(
        *args,
        env=sanitized_subprocess_env(),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        **spawn_kwargs,
    )
    timed_out = False
    try:
        out, err = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except asyncio.TimeoutError as exc:
        timed_out = True
        await shield_cleanup(terminate_process_tree(process))
        raise TimeoutError("CLI 超时: " + " ".join(args)) from exc
    except asyncio.CancelledError:
        await shield_cleanup(terminate_process_tree(process))
        raise
    logger.debug("CLI %s -> %s (%.0fms)", " ".join(args), process.returncode, (time.perf_counter() - started) * 1000)
    return CliResult(
        code=process.returncode,
        stdout=decode_console(out),
        stderr=decode_console(err),
        timed_out=timed_out,
    )


class TunnelProvider(ABC):
    name: str = "none"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._state = TunnelState(
            provider=self.name,
            status="offline",
            public_url=settings.public_base_url,
            local_port=settings.public_port,
            message="",
            updated_at=_now(),
        )

    @property
    def state(self) -> TunnelState:
        return self._state.model_copy()

    def _set(self, status: TunnelStatus, message: str = "") -> TunnelState:
        self._state = TunnelState(
            provider=self.name,
            status=status,
            public_url=self.settings.public_base_url,
            local_port=self.settings.public_port,
            message=message,
            updated_at=_now(),
        )
        log = logger.info if status == "online" else logger.warning if status == "error" else logger.info
        log("隧道 %s -> %s %s", self.name, status, message)
        return self._state.model_copy()

    @abstractmethod
    async def start(self) -> TunnelState:
        raise NotImplementedError

    @abstractmethod
    async def stop(self) -> TunnelState:
        raise NotImplementedError

    async def refresh(self) -> TunnelState:
        return self.state


class NoneTunnel(TunnelProvider):
    """No public tunnel: local-only mode (tests and offline use)."""

    name = "none"

    async def start(self) -> TunnelState:
        return self._set("offline", "TUNNEL_PROVIDER=none，仅本机可访问")

    async def stop(self) -> TunnelState:
        return self._set("offline", "TUNNEL_PROVIDER=none")


class TunnelController:
    """Owns provider lifecycle and mirrors status into the runtime StateStore."""

    def __init__(self, provider: TunnelProvider, store: StateStore) -> None:
        self.provider = provider
        self.store = store
        self._lock = asyncio.Lock()
        self._auto_recover = True
        self._generation = 0
        self._start_task: asyncio.Task[TunnelState] | None = None
        self._start_generation: int | None = None
        self._start_waiters = 0
        self._stop_task: asyncio.Task[TunnelState] | None = None
        self._stop_generation: int | None = None
        self._stop_waiters = 0
        self._refresh_task: asyncio.Task[TunnelState] | None = None
        self._refresh_generation: int | None = None
        self._refresh_waiters = 0
        store.set_tunnel_status("online" if provider.state.status == "online" else "offline")

    @property
    def name(self) -> str:
        return self.provider.name

    @property
    def auto_recover(self) -> bool:
        """Whether the periodic watchdog may re-open the tunnel after it dropped.

        A manual stop (``stop()``) turns this off; ``start()`` turns it back on.
        """
        return self._auto_recover

    @property
    def generation(self) -> int:
        """Monotonic counter incremented on every intent-changing start/stop."""
        return self._generation

    def snapshot(self) -> dict[str, Any]:
        return self.provider.state.model_dump()

    def _decrement_waiters(self, kind: Literal["start", "stop", "refresh"], task: asyncio.Task[TunnelState]) -> int:
        if kind == "start" and self._start_task is task:
            self._start_waiters = max(0, self._start_waiters - 1)
            return self._start_waiters
        if kind == "stop" and self._stop_task is task:
            self._stop_waiters = max(0, self._stop_waiters - 1)
            return self._stop_waiters
        if kind == "refresh" and self._refresh_task is task:
            self._refresh_waiters = max(0, self._refresh_waiters - 1)
            return self._refresh_waiters
        return -1

    async def _await_operation(
        self,
        task: asyncio.Task[TunnelState],
        *,
        kind: Literal["start", "stop", "refresh"],
    ) -> dict[str, Any]:
        try:
            state = await asyncio.shield(task)
        except asyncio.CancelledError:
            current = asyncio.current_task()
            remaining = self._decrement_waiters(kind, task)
            if current is not None and current.cancelling() > 0:
                if remaining == 0 and not task.done():
                    task.cancel()
                    await shield_cleanup(_drain_cancelled(task))
                raise
            # Shared task was cancelled by a preempting stop()/start(), not by this caller.
            return self.snapshot()
        except BaseException:
            self._decrement_waiters(kind, task)
            raise
        self._decrement_waiters(kind, task)
        return state.model_dump()

    async def _run_start(self, gen: int, tasks_to_cancel: list[asyncio.Task[Any] | None]) -> TunnelState:
        try:
            await _cancel_tasks(tasks_to_cancel)
            async with self._lock:
                if self._generation != gen:
                    return self.provider.state
            state = await self.provider.start()
            async with self._lock:
                if self._generation == gen:
                    self.store.set_tunnel_status("online" if state.status == "online" else "offline")
                    return state
                return self.provider.state
        finally:
            current = asyncio.current_task()
            if self._start_task is current:
                self._start_task = None
                self._start_generation = None
                self._start_waiters = 0

    async def _run_stop(self, gen: int, tasks_to_cancel: list[asyncio.Task[Any] | None]) -> TunnelState:
        try:
            await _cancel_tasks(tasks_to_cancel)
            async with self._lock:
                if self._generation != gen:
                    return self.provider.state
            state = await self.provider.stop()
            async with self._lock:
                if self._generation == gen:
                    self.store.set_tunnel_status("offline")
                    return state
                return self.provider.state
        finally:
            current = asyncio.current_task()
            if self._stop_task is current:
                self._stop_task = None
                self._stop_generation = None
                self._stop_waiters = 0

    async def _run_refresh(self, gen: int) -> TunnelState:
        try:
            state = await self.provider.refresh()
            async with self._lock:
                if self._generation == gen:
                    self.store.set_tunnel_status("online" if state.status == "online" else "offline")
                    return state
                return self.provider.state
        finally:
            current = asyncio.current_task()
            if self._refresh_task is current:
                self._refresh_task = None
                self._refresh_generation = None
                self._refresh_waiters = 0

    async def start(self) -> dict[str, Any]:
        async with self._lock:
            self._auto_recover = True
            if (
                self._start_task is not None
                and not self._start_task.done()
                and self._start_generation == self._generation
            ):
                task = self._start_task
                self._start_waiters += 1
            else:
                self._generation += 1
                gen = self._generation
                tasks_to_cancel: list[asyncio.Task[Any] | None] = [self._refresh_task, self._stop_task]
                self._refresh_task = None
                self._refresh_generation = None
                self._refresh_waiters = 0
                self._stop_task = None
                self._stop_generation = None
                self._stop_waiters = 0
                task = asyncio.create_task(self._run_start(gen, tasks_to_cancel), name=f"tunnel-start-{gen}")
                self._start_task = task
                self._start_generation = gen
                self._start_waiters = 1
        return await self._await_operation(task, kind="start")

    async def recover(self, *, expected_generation: int | None = None) -> dict[str, Any]:
        """Watchdog-guarded start: aborts without changing ``auto_recover`` if stopped or preempted."""
        async with self._lock:
            if not self._auto_recover:
                return self.snapshot()
            if expected_generation is not None and self._generation != expected_generation:
                return self.snapshot()
            if (
                self._start_task is not None
                and not self._start_task.done()
                and self._start_generation == self._generation
            ):
                task = self._start_task
                self._start_waiters += 1
            else:
                self._generation += 1
                gen = self._generation
                tasks_to_cancel: list[asyncio.Task[Any] | None] = [self._refresh_task, self._stop_task]
                self._refresh_task = None
                self._refresh_generation = None
                self._refresh_waiters = 0
                self._stop_task = None
                self._stop_generation = None
                self._stop_waiters = 0
                task = asyncio.create_task(self._run_start(gen, tasks_to_cancel), name=f"tunnel-recover-{gen}")
                self._start_task = task
                self._start_generation = gen
                self._start_waiters = 1
        return await self._await_operation(task, kind="start")

    async def stop(self) -> dict[str, Any]:
        async with self._lock:
            self._auto_recover = False
            if (
                self._stop_task is not None
                and not self._stop_task.done()
                and self._stop_generation == self._generation
            ):
                task = self._stop_task
                self._stop_waiters += 1
            else:
                self._generation += 1
                gen = self._generation
                tasks_to_cancel: list[asyncio.Task[Any] | None] = [self._refresh_task, self._start_task]
                self._refresh_task = None
                self._refresh_generation = None
                self._refresh_waiters = 0
                self._start_task = None
                self._start_generation = None
                self._start_waiters = 0
                task = asyncio.create_task(self._run_stop(gen, tasks_to_cancel), name=f"tunnel-stop-{gen}")
                self._stop_task = task
                self._stop_generation = gen
                self._stop_waiters = 1
        return await self._await_operation(task, kind="stop")

    async def refresh(self) -> dict[str, Any]:
        async with self._lock:
            if (self._start_task is not None and not self._start_task.done()) or (
                self._stop_task is not None and not self._stop_task.done()
            ):
                return self.snapshot()
            if (
                self._refresh_task is not None
                and not self._refresh_task.done()
                and self._refresh_generation == self._generation
            ):
                task = self._refresh_task
                self._refresh_waiters += 1
            else:
                gen = self._generation
                task = asyncio.create_task(self._run_refresh(gen), name=f"tunnel-refresh-{gen}")
                self._refresh_task = task
                self._refresh_generation = gen
                self._refresh_waiters = 1
        return await self._await_operation(task, kind="refresh")


def build_tunnel(settings: Settings, store: StateStore) -> TunnelController:
    from .ngrok import NgrokTunnel
    from .tailscale import TailscaleTunnel

    if settings.tunnel_provider == "tailscale":
        return TunnelController(TailscaleTunnel(settings), store)
    if settings.tunnel_provider == "ngrok":
        return TunnelController(NgrokTunnel(settings), store)
    return TunnelController(NoneTunnel(settings), store)
