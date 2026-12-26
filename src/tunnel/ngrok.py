"""ngrok provider (backup; requires an authenticated ngrok CLI)."""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
from collections import deque
from typing import Any

import httpx

from ..config import Settings
from ..mcp_server.proc import (
    decode_console,
    hidden_subprocess_kwargs,
    sanitized_subprocess_env,
    terminate_process_tree,
)
from .base import TunnelProvider, TunnelState, shield_cleanup

logger = logging.getLogger("src.tunnel.ngrok")

NGROK_API = "http://127.0.0.1:4040/api/tunnels"


class NgrokTunnel(TunnelProvider):
    name = "ngrok"

    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)
        self._process: asyncio.subprocess.Process | None = None
        self._drain_task: asyncio.Task | None = None
        self._log: deque[str] = deque(maxlen=200)

    def _binary(self) -> str:
        found = shutil.which("ngrok") or shutil.which("ngrok.exe")
        if not found:
            raise FileNotFoundError("未找到 ngrok.exe（备选方案需要先安装 ngrok 并执行 ngrok config add-authtoken）")
        return found

    async def _cleanup_process(self) -> None:
        if self._process is not None and self._process.returncode is None:
            await terminate_process_tree(self._process)
        if self._drain_task is not None:
            self._drain_task.cancel()
            try:
                await self._drain_task
            except (asyncio.CancelledError, Exception):  # noqa: S110
                pass
            self._drain_task = None
        self._process = None

    async def start(self) -> TunnelState:
        await self._cleanup_process()
        self._set("starting", "正在启动 ngrok…")
        try:
            exe = self._binary()
        except FileNotFoundError as exc:
            return self._set("error", str(exc))
        args = [
            exe, "http", str(self.settings.public_port),
            "--url", self.settings.public_base_url,
            "--log", "stdout",
        ]
        spawn_kwargs: dict[str, Any] = dict(hidden_subprocess_kwargs())
        if os.name != "nt":
            spawn_kwargs["start_new_session"] = True
        try:
            self._process = await asyncio.create_subprocess_exec(
                *args,
                env=sanitized_subprocess_env(),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                **spawn_kwargs,
            )
        except OSError as exc:
            return self._set("error", "启动 ngrok 失败: " + str(exc))
        self._drain_task = asyncio.create_task(self._drain(), name="ngrok-log")
        deadline = asyncio.get_running_loop().time() + 30.0
        try:
            async with httpx.AsyncClient(timeout=3.0, trust_env=False) as client:
                while asyncio.get_running_loop().time() < deadline:
                    if self._process.returncode is not None:
                        detail = "".join(self._log)[-500:]
                        await self._cleanup_process()
                        return self._set("error", "ngrok 进程已退出: " + (detail or "未知原因"))
                    try:
                        response = await client.get(NGROK_API)
                        tunnels: list[dict[str, Any]] = response.json().get("tunnels", [])
                        for tunnel in tunnels:
                            public_url = str(tunnel.get("public_url") or "")
                            if public_url == self.settings.public_base_url:
                                return self._set("online", "ngrok tunnel 已就绪: " + public_url)
                    except (httpx.HTTPError, ValueError, KeyError):
                        pass
                    await asyncio.sleep(0.5)
        except asyncio.CancelledError:
            await shield_cleanup(self._cleanup_process())
            raise
        # Never leave a timed-out ngrok process running in the background!
        await self._cleanup_process()
        return self._set("error", "ngrok 30 秒内未建立隧道（已清理进程，请检查 authtoken 与静态域名）")

    async def _drain(self) -> None:
        process = self._process
        if process is None or process.stdout is None:  # pragma: no cover
            return
        while True:
            try:
                raw = await process.stdout.readline()
            except (ValueError, OSError):  # pragma: no cover
                break
            if not raw:
                break
            self._log.append(decode_console(raw).rstrip())

    async def stop(self) -> TunnelState:
        await self._cleanup_process()
        return self._set("offline", "ngrok 已停止")

    async def refresh(self) -> TunnelState:
        if self._process is None or self._process.returncode is not None:
            if self._state.status == "online":
                return self._set("offline", "ngrok 进程已退出")
            return self._state.model_copy()
        return self._state.model_copy()
