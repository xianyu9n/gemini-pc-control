"""Module 4: system monitoring and screenshot.

get_system_status, take_screenshot.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import platform
import socket
import time
from typing import Any

import psutil
from mcp.server.mcpserver import Image, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import TextContent, ToolAnnotations

from ..security.gate import Risk, _current_client
from .common import ToolDeps, compact_json_text, compact_tool_result

_cpu_primed = False
MAX_SCREENSHOT_INLINE_BASE64_BYTES = 2 * 1024 * 1024


def _process_table() -> tuple[list[dict[str, Any]], int]:
    rows: list[tuple[int, int, str]] = []
    total_count = 0
    for process in psutil.process_iter(["pid", "name", "memory_info"]):
        total_count += 1
        try:
            info = process.info
            memory = info.get("memory_info")
            if memory is None:
                continue
            rows.append((int(memory.rss), int(info["pid"]), str(info.get("name") or "?")))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    rows.sort(reverse=True)
    top = [
        {"pid": pid, "name": name, "memory_mb": round(rss / (1024 * 1024), 1)}
        for rss, pid, name in rows[:10]
    ]
    return top, total_count


def get_system_status(deps: ToolDeps) -> dict[str, Any]:
    global _cpu_primed
    if not _cpu_primed:
        cpu_percent = psutil.cpu_percent(interval=0.05)
        _cpu_primed = True
    else:
        cpu_percent = psutil.cpu_percent(interval=None)
    memory = psutil.virtual_memory()
    disks: list[dict[str, Any]] = []
    for partition in psutil.disk_partitions(all=False):
        try:
            usage = psutil.disk_usage(partition.mountpoint)
        except (OSError, PermissionError):
            continue
        if usage.total <= 0:
            continue
        disks.append({
            "device": partition.device,
            "mountpoint": partition.mountpoint,
            "fstype": partition.fstype,
            "total_gb": round(usage.total / (1024 ** 3), 2),
            "used_gb": round(usage.used / (1024 ** 3), 2),
            "free_gb": round(usage.free / (1024 ** 3), 2),
            "percent": usage.percent,
        })
    boot_time = psutil.boot_time()
    return {
        "os": {
            "system": platform.system(),
            "hostname": socket.gethostname(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "boot_time": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(boot_time)),
            "uptime_hours": round((time.time() - boot_time) / 3600.0, 2),
        },
        "cpu": {
            "percent": cpu_percent,
            "cores_logical": psutil.cpu_count(logical=True),
            "cores_physical": psutil.cpu_count(logical=False),
        },
        "memory": {
            "total_gb": round(memory.total / (1024 ** 3), 2),
            "used_gb": round(memory.used / (1024 ** 3), 2),
            "available_gb": round(memory.available / (1024 ** 3), 2),
            "percent": memory.percent,
        },
        "disks": disks,
        **(lambda pair: {"top_processes": pair[0], "process_count": pair[1]})(_process_table()),
        "policy": deps.guard.policy_summary(),
    }


def take_screenshot(
    deps: ToolDeps,
    monitor: int = 0,
    max_width: int = 1600,
    quality: int = 75,
    include_base64: bool = False,
) -> list[Any]:
    try:
        import mss
        from PIL import Image as PILImage
    except ImportError as exc:  # pragma: no cover - dependencies are locked
        raise ToolError("缺少 mss / Pillow 依赖: " + str(exc)) from exc
    monitor = int(monitor)
    max_width = max(320, min(int(max_width), 3840))
    quality = max(30, min(int(quality), 95))
    with mss.MSS() as capture:
        monitors = capture.monitors
        if monitor < 0 or monitor >= len(monitors):
            raise ToolError("显示器编号越界: " + str(monitor) + "（可用 0.." + str(len(monitors) - 1) + "）")
        shot = capture.grab(monitors[monitor])
    image = PILImage.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")
    if image.width > max_width:
        ratio = max_width / float(image.width)
        image = image.resize((max_width, max(1, int(image.height * ratio))), PILImage.Resampling.LANCZOS)
    buffer = io.BytesIO()
    image.save(buffer, format="JPEG", quality=quality, optimize=True)
    jpeg_bytes = buffer.getvalue()
    meta: dict[str, Any] = {
        "mime_type": "image/jpeg",
        "format": "jpeg",
        "monitor": monitor,
        "width": image.width,
        "height": image.height,
        "bytes": len(jpeg_bytes),
        "sha256": hashlib.sha256(jpeg_bytes).hexdigest(),
    }
    if include_base64:
        if len(jpeg_bytes) <= MAX_SCREENSHOT_INLINE_BASE64_BYTES:
            meta["base64"] = base64.b64encode(jpeg_bytes).decode("ascii")
            meta["truncated"] = False
        else:
            meta["base64"] = None
            meta["truncated"] = True
            meta["note"] = "截图超过 2MB 文本内联上限，请调小 max_width 或 quality 后重试"
    else:
        meta["truncated"] = False
    return [
        Image(data=jpeg_bytes, format="jpeg"),
        compact_json_text(meta),
    ]


# ---------------------------------------------------------------------------
# MCP registration
# ---------------------------------------------------------------------------
def register(server: MCPServer, deps: ToolDeps) -> None:
    @server.tool(
        name="get_system_status",
        annotations=ToolAnnotations(
            title="系统状态",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def tool_get_system_status() -> TextContent:
        """返回 OS、CPU、内存、各磁盘余量、Top 10 内存进程，以及只读工作区白名单与放行策略摘要。"""
        return compact_json_text(await deps.guard.run(
            "get_system_status", {}, "read_only",
            lambda: asyncio.to_thread(get_system_status, deps),
        ))

    @server.tool(
        name="take_screenshot",
        annotations=ToolAnnotations(
            title="截屏",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def tool_take_screenshot(
        monitor: int = 0,
        max_width: int = 1600,
        quality: int = 75,
        include_base64: bool = False,
    ) -> Any:
        """截屏压缩为 JPEG（默认原生 Image+元信息，include_base64=True 附 Base64 兜底；无 screen_capture 租约需 PIN，可关闭）。"""
        arguments = {
            "monitor": monitor,
            "max_width": max_width,
            "quality": quality,
            "include_base64": include_base64,
        }

        async def _risk_fn() -> tuple[Risk, str]:
            client_id, _ = _current_client()
            lease = await deps.approvals.async_match_lease(
                "take_screenshot", arguments, client_id=client_id, touch=False
            )
            if lease is not None:
                return ("high_risk", f"已匹配有效截屏租约 {lease.lease_id}")
            return (
                "critical",
                "截屏属于隐私敏感操作，无有效截屏租约需验证审批 PIN（确认或签发租约前请先关闭带有敏感信息的页面）",
            )

        async def _capture() -> list[Any]:
            client_id, _ = _current_client()
            await deps.approvals.async_match_lease(
                "take_screenshot", arguments, client_id=client_id, touch=True
            )
            return await asyncio.to_thread(take_screenshot, deps, monitor, max_width, quality, include_base64)

        return compact_tool_result(await deps.guard.run(
            "take_screenshot",
            arguments,
            "critical",
            _capture,
            dynamic_risk_fn=_risk_fn,
        ))

