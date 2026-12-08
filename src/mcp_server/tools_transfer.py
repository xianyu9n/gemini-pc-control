"""Module 2: the three binary transfer tools.

read_binary_file, write_binary_file, download_url_to_workspace.

Images are returned as native MCP Image content; other binaries are returned as
Base64 chunks with a whole-file sha256. Downloads validate every redirect hop
against the SSRF guard.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import math
import os
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
from mcp.server.mcpserver import Image, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from ..security.command_guard import validate_public_url
from ..security.sandbox import is_within
from .common import ToolDeps

_BINARY_CRITICAL_SUFFIXES = frozenset({".exe", ".dll", ".msi", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".scr"})

IMAGE_FORMATS = {
    ".png": "png",
    ".jpg": "jpeg",
    ".jpeg": "jpeg",
    ".webp": "webp",
    ".gif": "gif",
    ".bmp": "bmp",
}
MAX_IMAGE_BYTES = 20 * 1024 * 1024
MAX_BINARY_WRITE_BYTES = 64 * 1024 * 1024
REDIRECT_LIMIT = 5
USER_AGENT = "gemini-pc-control/0.1"


def read_binary_file(
    deps: ToolDeps,
    path: str,
    chunk_index: int = 0,
    chunk_size: int = 524288,
) -> Image | dict[str, Any]:
    target = deps.sandbox.check_read(path)
    if not target.exists() or not target.is_file():
        raise ToolError("文件不存在: " + str(target))
    chunk_size = max(1024, min(int(chunk_size), 5 * 1024 * 1024))
    total_bytes = target.stat().st_size
    suffix = target.suffix.lower()
    if suffix in IMAGE_FORMATS:
        if total_bytes > MAX_IMAGE_BYTES:
            raise ToolError("图片超过 20MB，请改用分片 Base64 读取")
        return Image(data=target.read_bytes(), format=IMAGE_FORMATS[suffix])

    data = target.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    total_chunks = max(1, math.ceil(total_bytes / chunk_size))
    chunk_index = int(chunk_index)
    if chunk_index < 0 or chunk_index >= total_chunks:
        raise ToolError(
            "chunk_index 越界: " + str(chunk_index) + "（总片数 " + str(total_chunks) + "）"
        )
    start = chunk_index * chunk_size
    end = min(start + chunk_size, total_bytes)
    payload = base64.b64encode(data[start:end]).decode("ascii")
    return {
        "path": str(target),
        "chunk_index": chunk_index,
        "chunk_size": chunk_size,
        "total_chunks": total_chunks,
        "total_bytes": total_bytes,
        "is_last": chunk_index >= total_chunks - 1,
        "next_chunk_index": None if chunk_index >= total_chunks - 1 else chunk_index + 1,
        "sha256": sha256,
        "base64": payload,
    }


def write_binary_file(
    deps: ToolDeps,
    path: str,
    base64_data: str,
    append: bool = False,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    try:
        payload = base64.b64decode(base64_data or "", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ToolError("base64_data 不是合法的 Base64: " + str(exc)) from exc
    if len(payload) > MAX_BINARY_WRITE_BYTES:
        raise ToolError("单次写入超过 64MB，请分片 append=True 写入")
    target = deps.sandbox.check_write(path)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        mode = "ab" if append else "wb"
        with open(target, mode) as handle:
            handle.write(payload)
    except OSError as exc:
        raise ToolError("写入失败: " + str(exc)) from exc
    data = target.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    if expected_sha256:
        expected = expected_sha256.strip().lower()
        if sha256 != expected:
            raise ToolError(
                "sha256 校验失败: 期望 " + expected + "，实际 " + sha256
            )
    return {
        "path": str(target),
        "bytes_written": len(payload),
        "total_bytes": len(data),
        "sha256": sha256,
        "append": bool(append),
        "verified": bool(expected_sha256),
    }


async def download_url_to_workspace(
    deps: ToolDeps,
    url: str,
    dest_path: str,
    max_mb: int = 200,
) -> dict[str, Any]:
    try:
        max_bytes = max(1, min(int(max_mb), 1024)) * 1024 * 1024
    except (TypeError, ValueError) as exc:
        raise ToolError("max_mb 必须是整数") from exc
    target = deps.sandbox.check_write(dest_path)
    if target.exists() and target.is_dir():
        raise ToolError("目标路径是目录: " + str(target))
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / (".download-" + uuid.uuid4().hex + ".part")
    started = time.perf_counter()
    current = url.strip()
    redirects = 0
    sha256 = hashlib.sha256()
    total = 0

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(30.0, connect=10.0),
        follow_redirects=False,
        trust_env=False,
    ) as client:
        try:
            while True:
                check = await asyncio.to_thread(validate_public_url, current)
                parsed = httpx.URL(current)
                pinned_ip = next(iter(sorted(check.addresses)))
                pinned_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
                pinned_url = str(parsed.copy_with(host=pinned_host))
                host_header = parsed.host if parsed.port is None else f"{parsed.host}:{parsed.port}"
                async with client.stream(
                    "GET",
                    pinned_url,
                    headers={"Host": host_header, "User-Agent": USER_AGENT, "Accept": "*/*"},
                    extensions={"sni_hostname": check.host},
                ) as response:
                    if response.status_code in {301, 302, 303, 307, 308}:
                        location = response.headers.get("location")
                        if not location:
                            raise ToolError("重定向缺少 Location 头")
                        redirects += 1
                        if redirects > REDIRECT_LIMIT:
                            raise ToolError("重定向次数超过 " + str(REDIRECT_LIMIT) + " 次，已中止")
                        current = str(httpx.URL(current).join(location))
                        continue
                    if response.status_code >= 400:
                        raise ToolError("下载失败: HTTP " + str(response.status_code))
                    declared = response.headers.get("content-length")
                    if declared and declared.isdigit() and int(declared) > max_bytes:
                        raise ToolError("文件超过 max_mb 限制（Content-Length " + declared + " 字节）")
                    with open(tmp, "wb") as handle:
                        async for chunk in response.aiter_bytes(65536):
                            total += len(chunk)
                            if total > max_bytes:
                                raise ToolError("下载超过 max_mb 限制（已中止于 " + str(total) + " 字节）")
                            sha256.update(chunk)
                            handle.write(chunk)
                    content_type = response.headers.get("content-type", "")
                    break
        except ToolError:
            _safe_unlink(tmp)
            raise
        except (httpx.HTTPError, OSError) as exc:
            _safe_unlink(tmp)
            raise ToolError("下载失败: " + type(exc).__name__ + ": " + str(exc)) from exc

    try:
        os.replace(tmp, target)
    except OSError as exc:
        _safe_unlink(tmp)
        raise ToolError("写入目标文件失败: " + str(exc)) from exc
    return {
        "url": url,
        "final_url": current,
        "path": str(target),
        "bytes": total,
        "sha256": sha256.hexdigest(),
        "content_type": content_type,
        "status": 200,
        "redirects": redirects,
        "duration_ms": round((time.perf_counter() - started) * 1000.0, 1),
    }


def _safe_unlink(path: Path) -> None:
    try:
        if path.exists():
            path.unlink()
    except OSError:  # pragma: no cover - best effort
        pass


# ---------------------------------------------------------------------------
# MCP registration
# ---------------------------------------------------------------------------
def register(server: MCPServer, deps: ToolDeps) -> None:
    @server.tool(name="read_binary_file")
    async def tool_read_binary_file(path: str, chunk_index: int = 0, chunk_size: int = 524288) -> Image | dict:
        """读取图片返回原生 Image；其他二进制返回 Base64 分片与整文件 sha256。"""
        arguments = {"path": path, "chunk_index": chunk_index, "chunk_size": chunk_size}
        return await deps.guard.run(
            "read_binary_file", arguments, "read_only",
            lambda: asyncio.to_thread(read_binary_file, deps, path, chunk_index, chunk_size),
        )

    def _binary_write_risk(path: str):
        target = deps.sandbox.check_write(path)
        if target.suffix.lower() in _BINARY_CRITICAL_SUFFIXES:
            return "critical", "写入可执行二进制文件 (" + target.suffix + ")，需要 PIN 确认"
        workspaces = [Path(w) for w in deps.state.get("workspaces")]
        if not any(is_within(target, w) for w in workspaces):
            return "critical", "写入工作区白名单外路径，需要 PIN 确认"
        return "high_risk", "工作区内二进制写入"

    @server.tool(name="write_binary_file")
    async def tool_write_binary_file(
        path: str,
        base64_data: str,
        append: bool = False,
        expected_sha256: str | None = None,
    ) -> dict:
        """把云端生成的图表/PDF/压缩包落盘；append=True 可分片续传并校验 sha256。"""
        arguments = {
            "path": path,
            "base64_data": base64_data,
            "append": append,
            "expected_sha256": expected_sha256,
        }
        return await deps.guard.run(
            "write_binary_file", arguments, "high_risk",
            lambda: asyncio.to_thread(write_binary_file, deps, path, base64_data, append, expected_sha256),
            dynamic_risk_fn=lambda: _binary_write_risk(path),
        )

    @server.tool(name="download_url_to_workspace")
    async def tool_download_url_to_workspace(url: str, dest_path: str, max_mb: int = 200) -> dict:
        """流式下载公网直链到工作区；每次重定向都做 SSRF 校验。"""
        arguments = {"url": url, "dest_path": dest_path, "max_mb": max_mb}
        return await deps.guard.run(
            "download_url_to_workspace", arguments, "critical",
            lambda: download_url_to_workspace(deps, url, dest_path, max_mb),
        )

