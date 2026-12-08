"""Tailscale Funnel provider (default; free fixed https domain)."""

from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path

from ..config import Settings
from .base import CliResult, TunnelProvider, TunnelState, run_cli

logger = logging.getLogger("src.tunnel.tailscale")

DEFAULT_TAILSCALE_PATHS = (
    r"C:\Program Files\Tailscale\tailscale.exe",
    r"C:\Program Files (x86)\Tailscale\tailscale.exe",
)


def find_tailscale() -> str:
    for candidate in DEFAULT_TAILSCALE_PATHS:
        if Path(candidate).exists():
            return candidate
    found = shutil.which("tailscale") or shutil.which("tailscale.exe")
    if found:
        return found
    raise FileNotFoundError("未找到 tailscale.exe（请安装 Tailscale 并登录）")


class TailscaleTunnel(TunnelProvider):
    name = "tailscale"

    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)
        self._exe: str | None = None

    def _binary(self) -> str:
        if self._exe is None:
            self._exe = find_tailscale()
        return self._exe

    def _base_cmd(self) -> list[str]:
        return [self._binary(), "funnel"]

    async def _status_text(self) -> str:
        try:
            result: CliResult = await run_cli([self._binary(), "funnel", "status"], timeout=20)
        except (TimeoutError, FileNotFoundError, OSError) as exc:
            return "ERR " + str(exc)
        return result.stdout + "\n" + result.stderr

    def _is_serving(self, status_text: str) -> bool:
        port_str = str(self.settings.public_port)
        lowered = status_text.lower()
        has_port = (
            ("http://127.0.0.1:" + port_str) in lowered
            or ("http://localhost:" + port_str) in lowered
            or (":" + port_str) in lowered
        )
        return has_port and ("proxy" in lowered or "funnel on" in lowered)

    async def start(self) -> TunnelState:
        self._set("starting", "正在启动 Tailscale Funnel（首次会等待证书，最长约 2 分钟）")
        try:
            result = await run_cli(
                self._base_cmd() + ["--bg", str(self.settings.public_port)],
                timeout=150,
            )
        except TimeoutError:
            return self._set("error", "tailscale funnel 启动超时（首次可能仍在签发证书，请稍后重试或查看 tailscale funnel status）")
        except (FileNotFoundError, OSError) as exc:
            return self._set("error", str(exc))
        if result.code != 0:
            return self._set("error", (result.stderr or result.stdout or "tailscale funnel 启动失败").strip()[:500])
        status_text = await self._status_text()
        if self._is_serving(status_text):
            return self._set("online", "Funnel 已开启: " + self.settings.public_base_url)
        if status_text.startswith("ERR "):
            return self._set("error", "无法确认 Funnel 状态: " + status_text[4:][:300])
        return self._set("error", "Funnel 命令成功但状态未生效，请检查 tailscale funnel status")

    async def stop(self) -> TunnelState:
        try:
            result = await run_cli([self._binary(), "funnel", "--https=443", "off"], timeout=30)
        except (TimeoutError, FileNotFoundError, OSError) as exc:
            return self._set("error", "关闭 Funnel 失败: " + str(exc))
        if result.code != 0:
            logger.warning("tailscale funnel off 返回码 %s: %s", result.code, result.stderr[:300])
        return self._set("offline", "Funnel 已关闭（关窗即断网）")

    async def refresh(self) -> TunnelState:
        status_text = await self._status_text()
        if self._is_serving(status_text):
            return self._set("online", "Funnel 已开启: " + self.settings.public_base_url)
        if self._state.status == "online":
            return self._set("offline", "Funnel 已停止")
        return self._state.model_copy()
