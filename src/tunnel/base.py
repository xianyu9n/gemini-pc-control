"""Public tunnel abstraction (Tailscale Funnel / ngrok / none)."""

from __future__ import annotations

import asyncio
import logging
import time
from abc import ABC, abstractmethod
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


async def run_cli(args: Sequence[str], *, timeout: float = 30.0) -> CliResult:
    """Run an external CLI hidden and capture its output (never flashes a console)."""
    started = time.perf_counter()
    process = await asyncio.create_subprocess_exec(
        *args,
        env=sanitized_subprocess_env(),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        **hidden_subprocess_kwargs(),
    )
    timed_out = False
    try:
        out, err = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except asyncio.TimeoutError as exc:
        timed_out = True
        await terminate_process_tree(process)
        raise TimeoutError("CLI 超时: " + " ".join(args)) from exc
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

    def snapshot(self) -> dict[str, Any]:
        return self.provider.state.model_dump()

    async def start(self) -> dict[str, Any]:
        async with self._lock:
            self._auto_recover = True
            state = await self.provider.start()
            self.store.set_tunnel_status("online" if state.status == "online" else "offline")
            return state.model_dump()

    async def stop(self) -> dict[str, Any]:
        async with self._lock:
            self._auto_recover = False
            state = await self.provider.stop()
            self.store.set_tunnel_status("offline")
            return state.model_dump()

    async def refresh(self) -> dict[str, Any]:
        async with self._lock:
            state = await self.provider.refresh()
            self.store.set_tunnel_status("online" if state.status == "online" else "offline")
            return state.model_dump()


def build_tunnel(settings: Settings, store: StateStore) -> TunnelController:
    from .ngrok import NgrokTunnel
    from .tailscale import TailscaleTunnel

    if settings.tunnel_provider == "tailscale":
        return TunnelController(TailscaleTunnel(settings), store)
    if settings.tunnel_provider == "ngrok":
        return TunnelController(NgrokTunnel(settings), store)
    return TunnelController(NoneTunnel(settings), store)
