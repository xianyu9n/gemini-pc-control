"""Module 2: the three binary transfer tools.

read_binary_file, write_binary_file, download_url_to_workspace.

Images are returned as native MCP Image content; other binaries are returned as
O(chunk_size) seeked Base64 chunks with streaming SHA-256 (never loading whole
multi-GB files into RAM). Writes verify expected_sha256 BEFORE mutating the
target file. Downloads validate every redirect hop against the SSRF guard, pin
the resolved IP, and offload file writes off the event loop.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import math
import os
import secrets
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
from mcp.server.mcpserver import Image, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import TextContent, ToolAnnotations

from ..security.command_guard import validate_public_url
from ..security.sandbox import is_critical_write_target, is_within
from .common import ToolDeps, compact_json_text, compact_tool_result, stat_signature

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
MAX_BASE64_INPUT_CHARS = (MAX_BINARY_WRITE_BYTES * 4 // 3) + 64
HASH_STREAM_CHUNK_BYTES = 1024 * 1024
DOWNLOAD_WRITE_BATCH_BYTES = 256 * 1024
REDIRECT_LIMIT = 5
USER_AGENT = "gemini-pc-control/0.1"


def _stream_sha256(
    path: Path,
    extra_tail: bytes = b"",
    *,
    out_hasher: list[Any] | None = None,
) -> tuple[str, int]:
    """Compute whole-file SHA-256 in O(1) RAM via 1 MB streaming chunks."""
    digest = hashlib.sha256()
    total = 0
    if path.exists():
        with open(path, "rb") as handle:
            while True:
                buf = handle.read(HASH_STREAM_CHUNK_BYTES)
                if not buf:
                    break
                total += len(buf)
                digest.update(buf)
    if extra_tail:
        total += len(extra_tail)
        digest.update(extra_tail)
    if out_hasher is not None:
        out_hasher.append(digest)
    return digest.hexdigest(), total


def read_binary_file(
    deps: ToolDeps,
    path: str,
    chunk_index: int = 0,
    chunk_size: int = 524288,
    include_base64: bool = False,
) -> list[Any] | dict[str, Any]:
    target = deps.sandbox.check_read(path)
    if not target.exists() or not target.is_file():
        raise ToolError("文件不存在: " + str(target))
    chunk_size = max(1024, min(int(chunk_size), 5 * 1024 * 1024))
    st = target.stat()
    total_bytes = st.st_size
    sig = stat_signature(st)
    total_chunks = max(1, math.ceil(total_bytes / chunk_size))
    chunk_index = int(chunk_index)
    if chunk_index < 0 or chunk_index >= total_chunks:
        raise ToolError(
            "chunk_index 越界: " + str(chunk_index) + "（总片数 " + str(total_chunks) + "）"
        )
    suffix = target.suffix.lower()
    if suffix in IMAGE_FORMATS and chunk_index == 0:
        if total_bytes > MAX_IMAGE_BYTES:
            raise ToolError("图片超过 20MB，请改用分片 Base64 读取")
        raw_bytes = target.read_bytes()
        sha256 = hashlib.sha256(raw_bytes).hexdigest()
        try:
            if stat_signature(target.stat()) == sig:
                deps.hash_cache.put_read_digest(target, sig, sha256)
        except OSError:
            pass
        meta: dict[str, Any] = {
            "path": str(target),
            "mime_type": f"image/{IMAGE_FORMATS[suffix]}",
            "chunk_index": 0,
            "chunk_size": chunk_size,
            "total_chunks": total_chunks,
            "total_bytes": total_bytes,
            "is_last": total_chunks <= 1,
            "next_chunk_index": None if total_chunks <= 1 else 1,
            "sha256": sha256,
        }
        if include_base64:
            meta["base64"] = base64.b64encode(raw_bytes[:chunk_size]).decode("ascii")
        return [
            Image(data=raw_bytes, format=IMAGE_FORMATS[suffix]),
            compact_json_text(meta),
        ]

    start = chunk_index * chunk_size
    with open(target, "rb") as handle:
        handle.seek(start)
        chunk_bytes = handle.read(chunk_size)

    cached_sha256 = deps.hash_cache.get_read_digest(target, sig)
    if cached_sha256 is not None:
        sha256 = cached_sha256
    else:
        sha256, _ = _stream_sha256(target)
        try:
            if stat_signature(target.stat()) == sig:
                deps.hash_cache.put_read_digest(target, sig, sha256)
        except OSError:
            pass
    payload = base64.b64encode(chunk_bytes).decode("ascii")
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
    raw_b64 = base64_data or ""
    if len(raw_b64) > MAX_BASE64_INPUT_CHARS:
        raise ToolError("base64_data 超过单次 64MB 写入上限，请分片 append=True 写入")
    try:
        payload = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ToolError("base64_data 不是合法的 Base64: " + str(exc)) from exc
    if len(payload) > MAX_BINARY_WRITE_BYTES:
        raise ToolError("单次写入超过 64MB，请分片 append=True 写入")
    target = deps.sandbox.check_write(path)
    if target.exists() and target.is_dir():
        raise ToolError("目标是目录，不能写入: " + str(target))

    expected = expected_sha256.strip().lower() if expected_sha256 else None
    candidate_hasher: Any | None = None
    if append:
        # Verify final hash BEFORE appending so a mismatch never corrupts existing data
        try:
            pre_stat: os.stat_result | None = target.stat()
        except FileNotFoundError:
            pre_stat = None

        if pre_stat is None:
            candidate_hasher = hashlib.sha256(payload)
            sha256 = candidate_hasher.hexdigest()
            total_bytes = len(payload)
        else:
            pre_sig = stat_signature(pre_stat)
            cached_hasher = deps.hash_cache.get_write_hasher(target, pre_sig)
            if cached_hasher is not None:
                candidate_hasher = cached_hasher
                candidate_hasher.update(payload)
                sha256 = candidate_hasher.hexdigest()
                total_bytes = pre_stat.st_size + len(payload)
            else:
                hasher_holder: list[Any] = []
                _, existing_bytes = _stream_sha256(target, out_hasher=hasher_holder)
                if hasher_holder:
                    candidate_hasher = hasher_holder[0].copy()
                    candidate_hasher.update(payload)
                    sha256 = candidate_hasher.hexdigest()
                    total_bytes = existing_bytes + len(payload)
                else:
                    sha256, total_bytes = _stream_sha256(target, extra_tail=payload)

        if expected and sha256 != expected:
            raise ToolError("sha256 校验失败: 期望 " + expected + "，实际 " + sha256)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(target, "ab") as handle:
                handle.write(payload)
        except OSError as exc:
            deps.hash_cache.invalidate(target)
            raise ToolError("写入失败: " + str(exc)) from exc
    else:
        candidate_hasher = hashlib.sha256(payload)
        sha256 = candidate_hasher.hexdigest()
        total_bytes = len(payload)
        if expected and sha256 != expected:
            raise ToolError("sha256 校验失败: 期望 " + expected + "，实际 " + sha256)
        tmp = target.parent / (".binwrite-" + secrets.token_hex(6) + ".tmp")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(tmp, "wb") as handle:
                handle.write(payload)
            os.replace(tmp, target)
        except OSError as exc:
            _safe_unlink(tmp)
            raise ToolError("写入失败: " + str(exc)) from exc

    try:
        post_sig = stat_signature(target.stat())
    except OSError:
        deps.hash_cache.invalidate(target)
    else:
        deps.hash_cache.put_read_digest(target, post_sig, sha256)
        if candidate_hasher is not None:
            deps.hash_cache.put_write_hasher(target, post_sig, candidate_hasher)

    return {
        "path": str(target),
        "bytes_written": len(payload),
        "total_bytes": total_bytes,
        "sha256": sha256,
        "append": bool(append),
        "verified": bool(expected),
    }


def _write_batch(handle: Any, data: bytes) -> None:
    handle.write(data)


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
                    headers={
                        "Host": host_header,
                        "User-Agent": USER_AGENT,
                        "Accept": "*/*",
                        "Connection": "close",
                    },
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
                    batch = bytearray()
                    with open(tmp, "wb") as handle:
                        async for chunk in response.aiter_bytes(65536):
                            total += len(chunk)
                            if total > max_bytes:
                                raise ToolError("下载超过 max_mb 限制（已中止于 " + str(total) + " 字节）")
                            sha256.update(chunk)
                            batch.extend(chunk)
                            if len(batch) >= DOWNLOAD_WRITE_BATCH_BYTES:
                                data_to_write = bytes(batch)
                                batch.clear()
                                await asyncio.to_thread(_write_batch, handle, data_to_write)
                        if batch:
                            await asyncio.to_thread(_write_batch, handle, bytes(batch))
                    content_type = response.headers.get("content-type", "")
                    break
        except ToolError:
            _safe_unlink(tmp)
            raise
        except (httpx.HTTPError, OSError) as exc:
            _safe_unlink(tmp)
            raise ToolError("下载失败: " + type(exc).__name__ + ": " + str(exc)) from exc

    # Re-verify sandbox target right before atomic replacement
    try:
        final_target = deps.sandbox.check_write(dest_path)
        os.replace(tmp, final_target)
    except Exception as exc:
        _safe_unlink(tmp)
        raise ToolError("写入目标文件失败: " + str(exc)) from exc
    digest = sha256.hexdigest()
    try:
        post_sig = stat_signature(final_target.stat())
    except OSError:
        deps.hash_cache.invalidate(final_target)
    else:
        deps.hash_cache.put_read_digest(final_target, post_sig, digest)
        deps.hash_cache.put_write_hasher(final_target, post_sig, sha256)
    return {
        "url": url,
        "final_url": current,
        "path": str(final_target),
        "bytes": total,
        "sha256": digest,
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
    @server.tool(
        name="read_binary_file",
        annotations=ToolAnnotations(
            title="读取二进制",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def tool_read_binary_file(
        path: str,
        chunk_index: int = 0,
        chunk_size: int = 524288,
        include_base64: bool = False,
    ) -> Any:
        """读图片默认原生 Image+元信息（include_base64=True 附 Base64，支持 chunk_index 续传）；其他二进制返回 Base64 分片与 sha256。"""
        arguments = {
            "path": path,
            "chunk_index": chunk_index,
            "chunk_size": chunk_size,
            "include_base64": include_base64,
        }
        return compact_tool_result(await deps.guard.run(
            "read_binary_file", arguments, "read_only",
            lambda: asyncio.to_thread(read_binary_file, deps, path, chunk_index, chunk_size, include_base64),
        ))

    def _binary_write_risk(path: str):
        target = deps.sandbox.check_write(path)
        critical_reason = is_critical_write_target(target)
        if critical_reason is not None:
            return "critical", critical_reason
        workspaces = [Path(w) for w in deps.state.get("workspaces")]
        if not any(is_within(target, w) for w in workspaces):
            return "critical", "写入工作区白名单外路径，需要 PIN 确认"
        return "high_risk", "工作区内二进制写入"

    @server.tool(
        name="write_binary_file",
        annotations=ToolAnnotations(
            title="写入二进制",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=False,
        ),
    )
    async def tool_write_binary_file(
        path: str,
        base64_data: str,
        append: bool = False,
        expected_sha256: str | None = None,
    ) -> TextContent:
        """把云端生成的图表/PDF/压缩包落盘；append=True 可分片续传并校验 sha256。"""
        arguments = {
            "path": path,
            "base64_data": base64_data,
            "append": append,
            "expected_sha256": expected_sha256,
        }
        return compact_json_text(await deps.guard.run(
            "write_binary_file", arguments, "high_risk",
            lambda: asyncio.to_thread(write_binary_file, deps, path, base64_data, append, expected_sha256),
            dynamic_risk_fn=lambda: _binary_write_risk(path),
        ))

    @server.tool(
        name="download_url_to_workspace",
        annotations=ToolAnnotations(
            title="下载到工作区",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=True,
        ),
    )
    async def tool_download_url_to_workspace(url: str, dest_path: str, max_mb: int = 200) -> TextContent:
        """流式下载公网直链到工作区；每次重定向都做 SSRF 校验。"""
        arguments = {"url": url, "dest_path": dest_path, "max_mb": max_mb}
        return compact_json_text(await deps.guard.run(
            "download_url_to_workspace", arguments, "critical",
            lambda: download_url_to_workspace(deps, url, dest_path, max_mb),
        ))
