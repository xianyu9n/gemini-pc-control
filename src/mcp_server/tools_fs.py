"""Module 1: the five file / code tools.

list_directory, read_file, write_file, edit_file, search_files.

Path safety is enforced by Sandbox; every call runs through ToolGuard.
Hardening & efficiency:
* Skips Windows NTFS Junctions and all reparse points via FILE_ATTRIBUTE_REPARSE_POINT.
* Uses deque + context-managed os.scandir() to avoid O(N) pops and handle leaks.
* Atomic sibling temp-file + os.replace() writes with pre-write UndoStore snapshots.
* Hard time/file/byte/regex-length budgets in search_files to prevent ReDoS & disk scan DoS.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import secrets
import stat as stat_mod
import time
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

import re2
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import TextContent, ToolAnnotations

from ..security.sandbox import is_critical_write_target, is_reparse_or_symlink, is_within
from ..security.undo import UndoEntry
from .common import StatSignature, TextLineIndex, TextLineIndexCache, ToolDeps, compact_json_text, stat_signature

SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__"}
MAX_READ_BYTES = 8 * 1024 * 1024
MAX_WRITE_BYTES = 8 * 1024 * 1024
MAX_READ_LINES = 2000
MAX_READ_OUTPUT_CHARS = 512 * 1024
MAX_SEARCH_FILE_BYTES = 2 * 1024 * 1024
MAX_SEARCH_QUERY_CHARS = 256
MAX_SEARCH_FILES = 5000
MAX_SEARCH_TOTAL_BYTES = 64 * 1024 * 1024
MAX_SEARCH_SECONDS = 10.0
DEFAULT_TAIL_CHARS = 200
_READ_CHUNK_BYTES = 64 * 1024
_NUL_CHECK_BYTES = 1024 * 1024
_LINE_INDEX_STRIDE = 200

_is_reparse_or_symlink = is_reparse_or_symlink


_CRLF_EXTENSIONS = frozenset({".bat", ".cmd", ".ps1"})


def _default_newline(target: Path) -> str:
    return "\r\n" if target.suffix.lower() in _CRLF_EXTENSIONS else "\n"


def _detect_newline(raw: bytes, target: Path) -> str:
    if b"\r\n" in raw:
        return "\r\n"
    if b"\n" in raw:
        return "\n"
    return _default_newline(target)


def _normalized_text(content: str, newline: str) -> str:
    if "\r" in content:
        content = content.replace("\r\n", "\n").replace("\r", "\n")
    if newline != "\n":
        content = content.replace("\n", newline)
    return content


def _encode_normalized_text(content: str, newline: str) -> bytes:
    return _normalized_text(content, newline).encode("utf-8")


def _written_sha256(content: str | bytes, newline: str = "\n") -> str:
    data = content if isinstance(content, bytes) else _encode_normalized_text(content, newline)
    return hashlib.sha256(data).hexdigest()


def _read_bytes_with_stat(target: Path) -> tuple[bytes, os.stat_result | None]:
    st_before = os.lstat(target)
    with target.open("rb") as handle:
        raw = handle.read()
        st_after = os.fstat(handle.fileno())
    if (
        not stat_mod.S_ISLNK(st_before.st_mode)
        and stat_mod.S_ISREG(st_after.st_mode)
        and len(raw) == st_after.st_size
        and (st_before.st_dev, st_before.st_ino, st_before.st_size, st_before.st_mtime_ns)
        == (st_after.st_dev, st_after.st_ino, st_after.st_size, st_after.st_mtime_ns)
    ):
        return raw, st_after
    return raw, None


def _validate_staged_write(deps: ToolDeps, target: Path, entry: UndoEntry | None) -> None:
    if deps.sandbox.check_write(str(target)) != target:
        raise ToolError("写入路径发生变化，已拒绝覆盖: " + str(target))
    if entry is not None and not entry.matches_preimage(target):
        raise ToolError("文件在读取后发生变化，已拒绝覆盖: " + str(target))


def _atomic_write_text(
    target: Path, content: str | bytes, *, newline: str = "\n", before_replace: Callable[[], None] | None = None,
) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / (".write-" + secrets.token_hex(6) + ".tmp")
    payload = content if isinstance(content, bytes) else _encode_normalized_text(content, newline)
    try:
        with tmp.open("wb") as handle:
            handle.write(payload)
        if before_replace is not None:
            before_replace()
        os.replace(tmp, target)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Implementations (synchronous; run in a worker thread by the wrappers)
# ---------------------------------------------------------------------------
def list_directory(deps: ToolDeps, path: str, max_depth: int = 3, max_entries: int = 200) -> dict[str, Any]:
    root = deps.sandbox.check_read(path)
    if not root.exists():
        raise ToolError("目录不存在: " + str(root))
    if not root.is_dir():
        raise ToolError("不是目录: " + str(root))
    max_depth = max(0, min(int(max_depth), 10))
    max_entries = max(1, min(int(max_entries), 1000))
    entries: list[dict[str, Any]] = []
    warnings: list[str] = []
    truncated = False

    queue: deque[tuple[Path, int]] = deque([(root, 0)])
    while queue and not truncated:
        current, depth = queue.popleft()
        try:
            with os.scandir(current) as it:
                items = sorted(it, key=lambda item: item.name.lower())
        except OSError as exc:
            warnings.append(str(exc))
            continue
        for item in items:
            if len(entries) >= max_entries:
                truncated = True
                break
            try:
                st = item.stat(follow_symlinks=False)
                if _is_reparse_or_symlink(item.path, st=st) or deps.sandbox.is_protected_resolved(item.path):
                    continue
                relative = os.path.relpath(item.path, root).replace(os.sep, "/")
                is_dir = stat_mod.S_ISDIR(st.st_mode)
                entry: dict[str, Any] = {
                    "path": relative,
                    "type": "dir" if is_dir else "file",
                    "size": None if is_dir else st.st_size,
                    "modified": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(st.st_mtime)),
                }
                entries.append(entry)
                if is_dir and item.name not in SKIP_DIRS and depth < max_depth:
                    queue.append((Path(item.path), depth + 1))
            except OSError as exc:
                warnings.append(item.path + ": " + str(exc))
    return {
        "root": str(root),
        "entries": entries,
        "count": len(entries),
        "truncated": truncated,
        "max_depth": max_depth,
        "warnings": warnings[:10],
    }


def _decode_text(raw: bytes, encodings: tuple[str, ...] = ("utf-8-sig", "utf-8", "gbk")) -> str:
    for encoding in encodings:
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise ToolError("文件不是可识别的文本编码（UTF-8/GBK），请改用 read_binary_file")


def _count_chunk_line_breaks(chunk: bytes, prev_ended_cr: bool) -> tuple[int, bool]:
    if not chunk:
        return 0, prev_ended_cr
    breaks = chunk.count(b"\n")
    if b"\r" in chunk:
        breaks += chunk.count(b"\r") - chunk.count(b"\r\n")
    if prev_ended_cr and chunk[0] == 0x0A:
        breaks -= 1
    return breaks, chunk[-1] == 0x0D


def _next_line_break_end(chunk: bytes, pos: int, has_cr: bool) -> int:
    """Return index immediately after the next line break at/after pos, or -1 if none."""
    if not has_cr:
        idx = chunk.find(b"\n", pos)
        return -1 if idx == -1 else idx + 1
    idx_n = chunk.find(b"\n", pos)
    idx_r = chunk.find(b"\r", pos)
    if idx_r != -1 and (idx_n == -1 or idx_r < idx_n):
        if idx_r + 1 < len(chunk) and chunk[idx_r + 1] == 0x0A:
            return idx_r + 2
        return idx_r + 1
    return -1 if idx_n == -1 else idx_n + 1


def _finalize_slice_lines(slice_bytes: bytes, start_line: int) -> list[str]:
    if slice_bytes.endswith(b"\r\n"):
        slice_bytes = slice_bytes[:-2]
    elif slice_bytes.endswith((b"\n", b"\r")):
        slice_bytes = slice_bytes[:-1]

    encodings = ("utf-8-sig", "utf-8", "gbk") if start_line == 1 else ("utf-8", "gbk")
    slice_text = _decode_text(slice_bytes, encodings)
    if "\r" in slice_text:
        return slice_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return slice_text.split("\n")


def _scan_chunk_checkpoints(
    chunk: bytes,
    pos: int,
    chunk_base: int,
    line_breaks_seen: int,
    next_cp_break: int,
    checkpoints: list[tuple[int, int]],
) -> tuple[int, int, int | None, bool]:
    """Count line breaks from *pos* to end of *chunk* and record sparse checkpoints."""
    chunk_len = len(chunk)
    pending_cp_line: int | None = None
    has_cr = b"\r" in chunk
    if not has_cr:
        view = chunk if pos == 0 else chunk[pos:]
        parts = view.split(b"\n")
        chunk_breaks = len(parts) - 1
        new_breaks = line_breaks_seen + chunk_breaks
        if new_breaks < next_cp_break:
            return new_breaks, next_cp_break, None, False
        offset = pos
        prev_k = 0
        while next_cp_break <= new_breaks:
            k = next_cp_break - line_breaks_seen
            offset += sum(map(len, parts[prev_k:k])) + (k - prev_k)
            prev_k = k
            if offset < chunk_len:
                checkpoints.append((next_cp_break + 1, chunk_base + offset))
            else:
                pending_cp_line = next_cp_break + 1
            next_cp_break += _LINE_INDEX_STRIDE
        return new_breaks, next_cp_break, pending_cp_line, False

    view = chunk if pos == 0 else chunk[pos:]
    chunk_breaks, next_ended_cr = _count_chunk_line_breaks(view, False)
    if line_breaks_seen + chunk_breaks < next_cp_break:
        return line_breaks_seen + chunk_breaks, next_cp_break, None, next_ended_cr
    while pos < chunk_len:
        next_pos = _next_line_break_end(chunk, pos, True)
        if next_pos == -1:
            break
        line_breaks_seen += 1
        pos = next_pos
        if line_breaks_seen == next_cp_break:
            if pos < chunk_len:
                checkpoints.append((next_cp_break + 1, chunk_base + pos))
            else:
                pending_cp_line = next_cp_break + 1
            next_cp_break += _LINE_INDEX_STRIDE
    return line_breaks_seen, next_cp_break, pending_cp_line, chunk[-1] == 0x0D


def _read_slice_from_index(
    target: Path,
    start_line: int,
    end_line: int,
    index: TextLineIndex,
) -> tuple[list[str], int]:
    """Seek to the nearest cached checkpoint and stream only until *end_line*."""
    total = index.total_lines
    if start_line > total:
        raise ToolError("起始行 " + str(start_line) + " 超出文件总行数 " + str(total))

    cp_line, cp_offset = index.nearest_checkpoint(start_line)
    line_breaks_seen = cp_line - 1
    prev_ended_cr = False
    collecting = cp_line == start_line
    slice_chunks: list[bytes] = []

    with target.open("rb") as handle:
        if cp_offset > 0:
            handle.seek(cp_offset)
        while True:
            chunk = handle.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            chunk_len = len(chunk)
            pos = 1 if (prev_ended_cr and chunk[0] == 0x0A) else 0
            if pos >= chunk_len:
                prev_ended_cr = False
                continue

            has_cr = b"\r" in chunk
            if not collecting:
                view = chunk if pos == 0 else chunk[pos:]
                if not has_cr:
                    chunk_breaks = view.count(b"\n")
                    next_ended_cr = False
                else:
                    chunk_breaks, next_ended_cr = _count_chunk_line_breaks(view, False)
                if line_breaks_seen + chunk_breaks < start_line - 1:
                    line_breaks_seen += chunk_breaks
                    prev_ended_cr = next_ended_cr
                    continue

            if not has_cr:
                find = chunk.find
                target_start_breaks = start_line - 1
                while not collecting and pos < chunk_len:
                    idx = find(b"\n", pos)
                    if idx == -1:
                        pos = chunk_len
                        break
                    line_breaks_seen += 1
                    pos = idx + 1
                    if line_breaks_seen == target_start_breaks:
                        collecting = True

                if not collecting:
                    prev_ended_cr = False
                    continue

                slice_start = pos
                while pos < chunk_len and line_breaks_seen < end_line:
                    idx = find(b"\n", pos)
                    if idx == -1:
                        pos = chunk_len
                        break
                    line_breaks_seen += 1
                    pos = idx + 1
            else:
                while not collecting and pos < chunk_len:
                    next_pos = _next_line_break_end(chunk, pos, True)
                    if next_pos == -1:
                        pos = chunk_len
                        break
                    line_breaks_seen += 1
                    pos = next_pos
                    if line_breaks_seen == start_line - 1:
                        collecting = True

                if not collecting:
                    prev_ended_cr = chunk[-1] == 0x0D
                    continue

                slice_start = pos
                while pos < chunk_len and line_breaks_seen < end_line:
                    next_pos = _next_line_break_end(chunk, pos, True)
                    if next_pos == -1:
                        pos = chunk_len
                        break
                    line_breaks_seen += 1
                    pos = next_pos

            if pos > slice_start:
                slice_chunks.append(chunk[slice_start:pos])

            if line_breaks_seen == end_line:
                break
            prev_ended_cr = chunk[-1] == 0x0D

    slice_bytes = b"".join(slice_chunks)
    return _finalize_slice_lines(slice_bytes, start_line), total


def _read_sliced_lines(
    target: Path,
    start_line: int,
    end_line: int,
    *,
    line_index_cache: TextLineIndexCache | None = None,
    sig: StatSignature | None = None,
) -> tuple[list[str], int]:
    """Stream raw bytes to check NULs in the first 1 MiB, decode only start_line..end_line, and count total lines."""
    if line_index_cache is not None and sig is not None:
        cached = line_index_cache.get(target, sig)
        if cached is not None:
            return _read_slice_from_index(target, start_line, end_line, cached)

    bytes_seen = 0
    line_breaks_seen = 0
    prev_ended_cr = False
    last_byte: int | None = None
    head_bytes = b""
    slice_chunks: list[bytes] = []
    collecting = start_line == 1
    done_collecting = False
    checkpoints: list[tuple[int, int]] = [(1, 0)]
    next_cp_break = _LINE_INDEX_STRIDE
    pending_cp_line: int | None = None

    with target.open("rb") as handle:
        while True:
            chunk = handle.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            chunk_base = bytes_seen
            chunk_len = len(chunk)
            if chunk_base == 0:
                head_bytes = chunk[:3]
            if chunk_base < _NUL_CHECK_BYTES:
                if b"\x00" in chunk[: _NUL_CHECK_BYTES - chunk_base]:
                    raise ToolError("检测到 NUL 字节，文件是二进制格式，请改用 read_binary_file")
            bytes_seen += chunk_len
            last_byte = chunk[-1]

            pos = 1 if (prev_ended_cr and chunk[0] == 0x0A) else 0
            if pos >= chunk_len:
                prev_ended_cr = False
                continue

            if pending_cp_line is not None:
                checkpoints.append((pending_cp_line, chunk_base + pos))
                pending_cp_line = None

            if done_collecting:
                line_breaks_seen, next_cp_break, pending_cp_line, prev_ended_cr = _scan_chunk_checkpoints(
                    chunk, pos, chunk_base, line_breaks_seen, next_cp_break, checkpoints,
                )
                continue

            if not collecting:
                view = chunk if pos == 0 else chunk[pos:]
                chunk_breaks, next_ended_cr = _count_chunk_line_breaks(view, False)
                if line_breaks_seen + chunk_breaks < start_line - 1:
                    if line_breaks_seen + chunk_breaks < next_cp_break:
                        line_breaks_seen += chunk_breaks
                        prev_ended_cr = next_ended_cr
                    else:
                        line_breaks_seen, next_cp_break, pending_cp_line, prev_ended_cr = _scan_chunk_checkpoints(
                            chunk, pos, chunk_base, line_breaks_seen, next_cp_break, checkpoints,
                        )
                    continue

            has_cr = b"\r" in chunk
            while not collecting and pos < chunk_len:
                next_pos = _next_line_break_end(chunk, pos, has_cr)
                if next_pos == -1:
                    pos = chunk_len
                    break
                line_breaks_seen += 1
                pos = next_pos
                if line_breaks_seen == next_cp_break:
                    if pos < chunk_len:
                        checkpoints.append((next_cp_break + 1, chunk_base + pos))
                    else:
                        pending_cp_line = next_cp_break + 1
                    next_cp_break += _LINE_INDEX_STRIDE
                if line_breaks_seen == start_line - 1:
                    collecting = True

            if not collecting:
                prev_ended_cr = chunk[-1] == 0x0D
                continue

            slice_start = pos
            while pos < chunk_len and line_breaks_seen < end_line:
                next_pos = _next_line_break_end(chunk, pos, has_cr)
                if next_pos == -1:
                    pos = chunk_len
                    break
                line_breaks_seen += 1
                pos = next_pos
                if line_breaks_seen == next_cp_break:
                    if pos < chunk_len:
                        checkpoints.append((next_cp_break + 1, chunk_base + pos))
                    else:
                        pending_cp_line = next_cp_break + 1
                    next_cp_break += _LINE_INDEX_STRIDE

            if pos > slice_start:
                slice_chunks.append(chunk[slice_start:pos])

            if line_breaks_seen == end_line:
                done_collecting = True
                collecting = False
                if pos < chunk_len:
                    line_breaks_seen, next_cp_break, pending_cp_line, prev_ended_cr = _scan_chunk_checkpoints(
                        chunk, pos, chunk_base, line_breaks_seen, next_cp_break, checkpoints,
                    )
                else:
                    prev_ended_cr = chunk[-1] == 0x0D
            else:
                prev_ended_cr = chunk[-1] == 0x0D

    if last_byte is None:
        total = 0
    elif last_byte in (0x0A, 0x0D):
        total = line_breaks_seen
    else:
        total = line_breaks_seen + 1

    slice_bytes = b"".join(slice_chunks)
    if total == 1 and bytes_seen == 3 and head_bytes == b"\xef\xbb\xbf":
        total = 0
        slice_bytes = b""

    if line_index_cache is not None and sig is not None:
        cached_checkpoints = tuple(checkpoints) if total > 0 else ()
        try:
            if stat_signature(target.stat()) == sig:
                line_index_cache.put(
                    target,
                    TextLineIndex(sig=sig, total_lines=total, checkpoints=cached_checkpoints),
                )
        except OSError:
            pass

    if start_line > total:
        raise ToolError("起始行 " + str(start_line) + " 超出文件总行数 " + str(total))

    return _finalize_slice_lines(slice_bytes, start_line), total


def read_file(deps: ToolDeps, path: str, start_line: int = 1, end_line: int = 200) -> dict[str, Any]:
    target = deps.sandbox.check_read(path)
    if not target.exists():
        raise ToolError("文件不存在: " + str(target))
    if not target.is_file():
        raise ToolError("不是文件: " + str(target))
    st = target.stat()
    size = st.st_size
    if size > MAX_READ_BYTES:
        raise ToolError("文件过大（" + str(size) + " 字节），请改用 read_binary_file 分片读取")
    start_line = max(1, int(start_line))
    end_line = int(end_line)
    if end_line < start_line:
        raise ToolError("end_line 必须大于等于 start_line")
    if end_line - start_line + 1 > MAX_READ_LINES:
        raise ToolError("单次最多读取 " + str(MAX_READ_LINES) + " 行，请缩小范围")
    sig = stat_signature(st)
    slice_lines, total = _read_sliced_lines(
        target,
        start_line,
        end_line,
        line_index_cache=deps.line_index_cache,
        sig=sig,
    )
    end_line = min(end_line, total)
    out_lines: list[str] = []
    char_budget = MAX_READ_OUTPUT_CHARS
    truncated = False
    actual_end = start_line - 1
    for number in range(start_line, end_line + 1):
        formatted = f"{number}|{slice_lines[number - start_line]}"
        if len(formatted) > char_budget and out_lines:
            truncated = True
            break
        if len(formatted) > char_budget:
            formatted = formatted[:char_budget] + "…[单行过长已截断]"
            truncated = True
        out_lines.append(formatted)
        char_budget -= len(formatted) + 1
        actual_end = number
        if truncated:
            break
    numbered = "\n".join(out_lines)
    return {
        "path": str(target),
        "start_line": start_line,
        "end_line": actual_end,
        "total_lines": total,
        "bytes": size,
        "truncated": truncated,
        "content": numbered,
    }


def write_file(deps: ToolDeps, path: str, content: str, overwrite: bool = False) -> dict[str, Any]:
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_WRITE_BYTES:
        raise ToolError("写入文本超过 8MB 上限，请拆分或改用 write_binary_file")
    target = deps.sandbox.check_write(path)
    existed = target.exists()
    if existed and target.is_dir():
        raise ToolError("目标是目录，不能写入: " + str(target))
    if existed and not overwrite:
        raise ToolError("目标已存在且 overwrite=False，已拒绝覆盖: " + str(target))
    newline = _default_newline(target)
    payload = encoded if (newline == "\n" and "\r" not in content) else _encode_normalized_text(content, newline)
    after_hash = _written_sha256(payload, newline)
    try:
        with deps.undo.staged_write(
            target, tool="write_file", sha256_after=after_hash,
        ) as undo_entry:
            if not overwrite and os.path.lexists(target):
                raise ToolError("目标已存在且 overwrite=False，已拒绝覆盖: " + str(target))
            _atomic_write_text(
                target, payload, newline=newline,
                before_replace=lambda: _validate_staged_write(deps, target, undo_entry),
            )
    except OSError as exc:
        raise ToolError("写入失败: " + str(exc)) from exc
    deps.line_index_cache.invalidate(target)
    result: dict[str, Any] = {
        "path": str(target),
        "bytes": len(payload),
        "created": not existed,
    }
    if undo_entry is not None:
        result["undo_id"] = undo_entry.id
    return result


def edit_file(deps: ToolDeps, path: str, old_text: str, new_text: str) -> dict[str, Any]:
    if not old_text:
        raise ToolError("old_text 不能为空")
    target = deps.sandbox.check_write(path)
    if not target.exists():
        raise ToolError("文件不存在: " + str(target))
    if not target.is_file():
        raise ToolError("不是文件: " + str(target))
    size = target.stat().st_size
    if size > MAX_READ_BYTES:
        raise ToolError("文件过大（" + str(size) + " 字节），超过 edit_file 8MB 上限")
    raw, preimage_stat = _read_bytes_with_stat(target)
    if b"\x00" in raw[:1_000_000]:
        raise ToolError("检测到二进制文件，请改用 write_binary_file")
    newline = _detect_newline(raw, target)
    decoded = _decode_text(raw)
    text = decoded.replace("\r\n", "\n").replace("\r", "\n") if "\r" in decoded else decoded
    norm_old = old_text.replace("\r\n", "\n").replace("\r", "\n")
    norm_new = new_text.replace("\r\n", "\n").replace("\r", "\n")
    occurrences = text.count(norm_old)
    if occurrences == 0:
        raise ToolError("old_text 在文件中不存在，无法替换")
    if occurrences > 1:
        raise ToolError("old_text 在文件中出现 " + str(occurrences) + " 次，必须唯一才能替换")
    updated = text.replace(norm_old, norm_new, 1)
    updated_bytes = updated.encode("utf-8")
    if len(updated_bytes) > MAX_WRITE_BYTES:
        raise ToolError("编辑后文件超过 8MB 上限")
    payload = updated_bytes if newline == "\n" else _encode_normalized_text(updated, newline)
    before_sha = hashlib.sha256(raw).hexdigest()
    after_hash = _written_sha256(payload, newline)
    try:
        with deps.undo.staged_write(
            target,
            tool="edit_file",
            sha256_after=after_hash,
            preimage_bytes=raw,
            preimage_sha256=before_sha,
            preimage_stat=preimage_stat,
        ) as undo_entry:
            if undo_entry is not None and undo_entry.sha256_before != before_sha:
                raise ToolError("文件在读取后发生变化，已拒绝覆盖: " + str(target))
            _atomic_write_text(
                target, payload, newline=newline,
                before_replace=lambda: _validate_staged_write(deps, target, undo_entry),
            )
    except OSError as exc:
        raise ToolError("写入失败: " + str(exc)) from exc
    deps.line_index_cache.invalidate(target)
    result: dict[str, Any] = {
        "path": str(target),
        "occurrences_before": occurrences,
        "bytes_before": len(raw),
        "bytes_after": len(payload),
    }
    if undo_entry is not None:
        result["undo_id"] = undo_entry.id
    return result


_REGEX_PREFILTER_BYPASS_RE = re.compile(r"\\A|\\[Zz]|\(\?[aiLmsux]*-[imsx]*m")
_RE2_MAX_MEM_BYTES = 8 * 1024 * 1024
_SEARCH_DEADLINE_LINE_STRIDE = 256
_RE2_UNSUPPORTED_FEATURE_RE = re.compile(
    r"invalid perl operator|invalid escape sequence: \\[1-9]|invalid repetition size",
    re.IGNORECASE,
)


class SafeRegexPattern(Protocol):
    def search(self, text: str) -> Any: ...
    def finditer(self, text: str) -> Any: ...


def _has_bare_cr(text: str) -> bool:
    return "\r" in text and text.count("\r") != text.count("\r\n")


def _normalize_re2_pattern(pattern: str) -> str:
    """Translate Python ``\\Z`` end-of-string anchors outside ``[...]`` to RE2 ``\\z``."""
    out: list[str] = []
    in_char_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            nxt = pattern[i + 1]
            if not in_char_class and nxt == "Z":
                out.append(r"\z")
            else:
                out.append(pattern[i : i + 2])
            i += 2
            continue
        if not in_char_class and ch == "[":
            in_char_class = True
            out.append(ch)
            i += 1
            if i < n and pattern[i] == "^":
                out.append("^")
                i += 1
            if i < n and pattern[i] == "]":
                out.append("]")
                i += 1
            continue
        if in_char_class and ch == "]":
            in_char_class = False
        out.append(ch)
        i += 1
    return "".join(out)


def _format_re2_error(exc: Exception) -> str:
    raw_msg = exc.args[0] if exc.args else str(exc)
    detail = raw_msg.decode("utf-8", errors="replace") if isinstance(raw_msg, bytes) else str(raw_msg)
    if _RE2_UNSUPPORTED_FEATURE_RE.search(detail):
        return f"正则表达式包含线性引擎不支持的回溯或超大重复特性 ({detail})；请简化表达式或设 is_regex=False"
    return f"正则表达式无效: {detail}"


def compile_safe_regex(pattern: str, *, multiline: bool = False) -> SafeRegexPattern:
    """Compile an untrusted regex with Google RE2's linear-time finite automaton."""
    if len(pattern) > MAX_SEARCH_QUERY_CHARS:
        raise ValueError(f"query 长度超过上限 ({MAX_SEARCH_QUERY_CHARS} 字符)")
    opts = re2.Options()
    opts.log_errors = False
    opts.never_capture = True
    opts.max_mem = _RE2_MAX_MEM_BYTES
    normalized = _normalize_re2_pattern(pattern)
    effective = f"(?m:{normalized})" if multiline else normalized
    try:
        compiled: SafeRegexPattern = re2.compile(effective, options=opts)
    except re2.error as exc:
        raise ValueError(_format_re2_error(exc)) from exc
    return compiled


def search_files(
    deps: ToolDeps,
    query: str,
    path: str,
    is_regex: bool = False,
    max_results: int = 50,
) -> dict[str, Any]:
    if not query:
        raise ToolError("query 不能为空")
    if len(query) > MAX_SEARCH_QUERY_CHARS:
        raise ToolError(f"query 长度超过上限 ({MAX_SEARCH_QUERY_CHARS} 字符)")
    root = deps.sandbox.check_read(path)
    if not root.exists() or not root.is_dir():
        raise ToolError("搜索目录不存在: " + str(root))
    max_results = max(1, min(int(max_results), 200))
    needle_lower = ""
    line_pattern: SafeRegexPattern | None = None
    prefilter_pattern: SafeRegexPattern | None = None
    has_dollar_anchor = False
    if is_regex:
        try:
            line_pattern = compile_safe_regex(query)
            if not _REGEX_PREFILTER_BYPASS_RE.search(query):
                prefilter_pattern = compile_safe_regex(query, multiline=True)
        except ValueError as exc:
            raise ToolError(str(exc)) from exc
        has_dollar_anchor = "$" in query
    else:
        needle_lower = query.lower()

    has_line_break_query = not is_regex and ("\n" in needle_lower or "\r" in needle_lower)

    matches: list[dict[str, Any]] = []
    scanned = 0
    total_read_bytes = 0
    truncated = False
    truncate_reason: str | None = None
    deadline = time.monotonic() + MAX_SEARCH_SECONDS

    queue: deque[Path] = deque([root])
    while queue and not truncated:
        if time.monotonic() >= deadline:
            truncated = True
            truncate_reason = "time_budget"
            break
        current = queue.popleft()
        try:
            with os.scandir(current) as it:
                items = sorted(it, key=lambda item: item.name.lower())
        except OSError:
            continue
        for item in items:
            if time.monotonic() >= deadline:
                truncated = True
                truncate_reason = "time_budget"
                break
            try:
                if item.is_symlink():
                    continue
                if item.is_dir(follow_symlinks=False):
                    if item.name in SKIP_DIRS:
                        continue
                    st = item.stat(follow_symlinks=False)
                    if _is_reparse_or_symlink(item.path, st=st) or deps.sandbox.is_protected_resolved(item.path):
                        continue
                    queue.append(Path(item.path))
                    continue
                if scanned >= MAX_SEARCH_FILES:
                    truncated = True
                    truncate_reason = "max_files"
                    break
                if total_read_bytes >= MAX_SEARCH_TOTAL_BYTES:
                    truncated = True
                    truncate_reason = "max_bytes"
                    break
                st = item.stat(follow_symlinks=False)
                if _is_reparse_or_symlink(item.path, st=st) or deps.sandbox.is_protected_resolved(item.path):
                    continue
                if not stat_mod.S_ISREG(st.st_mode) or st.st_size > MAX_SEARCH_FILE_BYTES:
                    continue
                file_path = Path(item.path)
                with file_path.open("rb") as handle:
                    head = handle.read(_READ_CHUNK_BYTES)
                    total_read_bytes += len(head)
                    if b"\x00" in head:
                        continue
                    if len(head) == _READ_CHUNK_BYTES:
                        tail = handle.read(MAX_SEARCH_FILE_BYTES - len(head))
                        total_read_bytes += len(tail)
                        raw = head + tail
                        del tail
                    else:
                        raw = head
                    del head
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    try:
                        text = raw.decode("gbk")
                    except UnicodeDecodeError:
                        continue
                finally:
                    del raw
                scanned += 1
                if not text:
                    continue

                relative: str | None = None
                use_fallback = False

                if line_pattern is None:
                    if has_line_break_query:
                        continue
                    lower_text = text.lower()
                    pos = lower_text.find(needle_lower)
                    if pos == -1:
                        continue
                    if len(lower_text) != len(text) or _has_bare_cr(text):
                        use_fallback = True
                    else:
                        text_len = len(text)
                        line_no = 1
                        scan_pos = 0
                        next_deadline_line = _SEARCH_DEADLINE_LINE_STRIDE
                        while pos != -1:
                            line_no += text.count("\n", scan_pos, pos)
                            if line_no >= next_deadline_line:
                                if time.monotonic() >= deadline:
                                    truncated = True
                                    truncate_reason = "time_budget"
                                    break
                                next_deadline_line = (
                                    (line_no // _SEARCH_DEADLINE_LINE_STRIDE) + 1
                                ) * _SEARCH_DEADLINE_LINE_STRIDE
                            nl_before = text.rfind("\n", scan_pos, pos)
                            line_start = scan_pos if nl_before == -1 else nl_before + 1
                            line_end = text.find("\n", pos)
                            raw_end = (
                                line_end - 1
                                if line_end != -1 and line_end > line_start and text[line_end - 1] == "\r"
                                else (text_len if line_end == -1 else line_end)
                            )
                            snippet = text[line_start:raw_end].strip()
                            if len(snippet) > DEFAULT_TAIL_CHARS:
                                snippet = snippet[:DEFAULT_TAIL_CHARS] + "…"
                            if relative is None:
                                relative = os.path.relpath(item.path, root).replace(os.sep, "/")
                            matches.append({
                                "relative": relative,
                                "line": line_no,
                                "snippet": snippet,
                            })
                            if len(matches) >= max_results:
                                truncated = True
                                truncate_reason = "max_results"
                                break
                            if line_end == -1:
                                break
                            scan_pos = line_end + 1
                            line_no += 1
                            pos = lower_text.find(needle_lower, scan_pos)
                elif (
                    prefilter_pattern is None
                    or (has_dollar_anchor and "\r" in text)
                    or _has_bare_cr(text)
                ):
                    use_fallback = True
                else:
                    text_len = len(text)
                    line_no = 1
                    scan_pos = 0
                    skip_until = 0
                    next_deadline_line = _SEARCH_DEADLINE_LINE_STRIDE
                    for m in prefilter_pattern.finditer(text):
                        start = m.start()
                        end = m.end()
                        if start < skip_until:
                            continue
                        if start == text_len and end == text_len and text[-1] == "\n":
                            break
                        line_no += text.count("\n", scan_pos, start)
                        if line_no >= next_deadline_line:
                            if time.monotonic() >= deadline:
                                truncated = True
                                truncate_reason = "time_budget"
                                break
                            next_deadline_line = (
                                (line_no // _SEARCH_DEADLINE_LINE_STRIDE) + 1
                            ) * _SEARCH_DEADLINE_LINE_STRIDE
                        nl_before = text.rfind("\n", scan_pos, start)
                        line_start = scan_pos if nl_before == -1 else nl_before + 1
                        line_end = text.find("\n", start)
                        raw_end = (
                            line_end - 1
                            if line_end != -1 and line_end > line_start and text[line_end - 1] == "\r"
                            else (text_len if line_end == -1 else line_end)
                        )
                        if end <= raw_end:
                            snippet = text[line_start:raw_end].strip()
                            if len(snippet) > DEFAULT_TAIL_CHARS:
                                snippet = snippet[:DEFAULT_TAIL_CHARS] + "…"
                            if relative is None:
                                relative = os.path.relpath(item.path, root).replace(os.sep, "/")
                            matches.append({
                                "relative": relative,
                                "line": line_no,
                                "snippet": snippet,
                            })
                            if len(matches) >= max_results:
                                truncated = True
                                truncate_reason = "max_results"
                                break
                            if line_end == -1:
                                break
                            scan_pos = line_end + 1
                            skip_until = scan_pos
                            line_no += 1
                        else:
                            cur_start = line_start
                            cur_end = line_end
                            cur_line_no = line_no
                            while True:
                                if cur_line_no >= next_deadline_line:
                                    if time.monotonic() >= deadline:
                                        truncated = True
                                        truncate_reason = "time_budget"
                                        break
                                    next_deadline_line = (
                                        (cur_line_no // _SEARCH_DEADLINE_LINE_STRIDE) + 1
                                    ) * _SEARCH_DEADLINE_LINE_STRIDE
                                cur_raw_end = (
                                    cur_end - 1
                                    if cur_end != -1 and cur_end > cur_start and text[cur_end - 1] == "\r"
                                    else (text_len if cur_end == -1 else cur_end)
                                )
                                raw_line = text[cur_start:cur_raw_end]
                                if line_pattern.search(raw_line) is not None:
                                    snippet = raw_line.strip()
                                    if len(snippet) > DEFAULT_TAIL_CHARS:
                                        snippet = snippet[:DEFAULT_TAIL_CHARS] + "…"
                                    if relative is None:
                                        relative = os.path.relpath(item.path, root).replace(os.sep, "/")
                                    matches.append({
                                        "relative": relative,
                                        "line": cur_line_no,
                                        "snippet": snippet,
                                    })
                                    if len(matches) >= max_results:
                                        truncated = True
                                        truncate_reason = "max_results"
                                        break
                                    skip_until = text_len + 1 if cur_end == -1 else cur_end + 1
                                if cur_end == -1 or cur_end + 1 > end:
                                    scan_pos = cur_start
                                    line_no = cur_line_no
                                    break
                                next_start = cur_end + 1
                                scan_pos = next_start
                                line_no = cur_line_no + 1
                                if next_start == end:
                                    break
                                cur_start = next_start
                                cur_line_no += 1
                                cur_end = text.find("\n", cur_start)
                            if truncated:
                                break

                if use_fallback:
                    for number, line in enumerate(text.splitlines(), 1):
                        if (number & (_SEARCH_DEADLINE_LINE_STRIDE - 1)) == 0 and time.monotonic() >= deadline:
                            truncated = True
                            truncate_reason = "time_budget"
                            break
                        matched = (
                            needle_lower in line.lower()
                            if line_pattern is None
                            else line_pattern.search(line) is not None
                        )
                        if matched:
                            snippet = line.strip()
                            if len(snippet) > DEFAULT_TAIL_CHARS:
                                snippet = snippet[:DEFAULT_TAIL_CHARS] + "…"
                            if relative is None:
                                relative = os.path.relpath(item.path, root).replace(os.sep, "/")
                            matches.append({
                                "relative": relative,
                                "line": number,
                                "snippet": snippet,
                            })
                            if len(matches) >= max_results:
                                truncated = True
                                truncate_reason = "max_results"
                                break
                if truncated:
                    break
            except OSError:
                continue
    payload: dict[str, Any] = {
        "query": query,
        "root": str(root),
        "is_regex": bool(is_regex),
        "matches": matches,
        "count": len(matches),
        "truncated": truncated,
        "scanned_files": scanned,
    }
    if truncate_reason:
        payload["truncate_reason"] = truncate_reason
    return payload


# ---------------------------------------------------------------------------
# MCP registration
# ---------------------------------------------------------------------------
def register(server: MCPServer, deps: ToolDeps) -> None:
    @server.tool(
        name="list_directory",
        annotations=ToolAnnotations(
            title="目录列表",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def tool_list_directory(path: str, max_depth: int = 3, max_entries: int = 200) -> TextContent:
        """列出目录树（自动跳过 .git / node_modules / .venv / __pycache__ 与符号链接/联接点）。"""
        arguments = {"path": path, "max_depth": max_depth, "max_entries": max_entries}
        return compact_json_text(await deps.guard.run(
            "list_directory", arguments, "read_only",
            lambda: asyncio.to_thread(list_directory, deps, path, max_depth, max_entries),
        ))

    @server.tool(
        name="read_file",
        annotations=ToolAnnotations(
            title="读取文本",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def tool_read_file(path: str, start_line: int = 1, end_line: int = 200) -> TextContent:
        """按行分页读取 UTF-8 文本并附带行号；二进制文件会被拦截。"""
        arguments = {"path": path, "start_line": start_line, "end_line": end_line}
        return compact_json_text(await deps.guard.run(
            "read_file", arguments, "read_only",
            lambda: asyncio.to_thread(read_file, deps, path, start_line, end_line),
        ))

    def _write_risk(path: str):
        target = deps.sandbox.check_write(path)
        critical_reason = is_critical_write_target(target)
        if critical_reason is not None:
            return "critical", critical_reason
        workspaces = [Path(w) for w in deps.state.get("workspaces")]
        if not any(is_within(target, w) for w in workspaces):
            return "critical", "写入工作区白名单外路径，需要 PIN 确认"
        return "reversible_write", "工作区内可逆文件写入（写前自动快照可一键撤销）"

    @server.tool(
        name="write_file",
        annotations=ToolAnnotations(
            title="写入文本",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def tool_write_file(path: str, content: str, overwrite: bool = False) -> TextContent:
        """新建或覆写 UTF-8 文本；overwrite=False 时目标已存在会报错。"""
        arguments = {"path": path, "content": content, "overwrite": overwrite}
        return compact_json_text(await deps.guard.run(
            "write_file", arguments, "high_risk",
            lambda: asyncio.to_thread(write_file, deps, path, content, overwrite),
            dynamic_risk_fn=lambda: _write_risk(path),
        ))

    @server.tool(
        name="edit_file",
        annotations=ToolAnnotations(
            title="局部编辑",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=False,
        ),
    )
    async def tool_edit_file(path: str, old_text: str, new_text: str) -> TextContent:
        """精准局部替换；old_text 必须唯一出现一次。"""
        arguments = {"path": path, "old_text": old_text, "new_text": new_text}
        return compact_json_text(await deps.guard.run(
            "edit_file", arguments, "high_risk",
            lambda: asyncio.to_thread(edit_file, deps, path, old_text, new_text),
            dynamic_risk_fn=lambda: _write_risk(path),
        ))

    @server.tool(
        name="search_files",
        annotations=ToolAnnotations(
            title="全文搜索",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def tool_search_files(query: str, path: str, is_regex: bool = False, max_results: int = 50) -> TextContent:
        """在目录内全文搜索，返回 file:line: snippet（跳过二进制、符号链接/联接点与大目录）。"""
        arguments = {"query": query, "path": path, "is_regex": is_regex, "max_results": max_results}
        return compact_json_text(await deps.guard.run(
            "search_files", arguments, "read_only",
            lambda: asyncio.to_thread(search_files, deps, query, path, is_regex, max_results),
        ))
