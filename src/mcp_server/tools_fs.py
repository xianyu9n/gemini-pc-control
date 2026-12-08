"""Module 1: the five file / code tools.

list_directory, read_file, write_file, edit_file, search_files.

Path safety is enforced by Sandbox; every call runs through ToolGuard.
"""

from __future__ import annotations

import asyncio
import os
import re
import time
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from ..security.sandbox import SecurityError, is_critical_write_target, is_within
from .common import ToolDeps

SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__"}
MAX_READ_BYTES = 8 * 1024 * 1024
MAX_READ_LINES = 2000
MAX_SEARCH_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_TAIL_CHARS = 200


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

    queue: list[tuple[Path, int]] = [(root, 0)]
    while queue and not truncated:
        current, depth = queue.pop(0)
        try:
            items = sorted(os.scandir(current), key=lambda item: item.name.lower())
        except OSError as exc:
            warnings.append(str(exc))
            continue
        for item in items:
            if len(entries) >= max_entries:
                truncated = True
                break
            try:
                if item.is_symlink() or deps.sandbox.is_protected(item.path):
                    continue
                relative = os.path.relpath(item.path, root).replace(os.sep, "/")
                is_dir = item.is_dir(follow_symlinks=False)
                stat = item.stat(follow_symlinks=False)
                entry: dict[str, Any] = {
                    "path": relative,
                    "type": "dir" if is_dir else "file",
                    "size": None if is_dir else stat.st_size,
                    "modified": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(stat.st_mtime)),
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


def _decode_text(raw: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-8", "gbk"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise ToolError("文件不是可识别的文本编码（UTF-8/GBK），请改用 read_binary_file")


def read_file(deps: ToolDeps, path: str, start_line: int = 1, end_line: int = 200) -> dict[str, Any]:
    target = deps.sandbox.check_read(path)
    if not target.exists():
        raise ToolError("文件不存在: " + str(target))
    if not target.is_file():
        raise ToolError("不是文件: " + str(target))
    size = target.stat().st_size
    if size > MAX_READ_BYTES:
        raise ToolError("文件过大（" + str(size) + " 字节），请改用 read_binary_file 分片读取")
    raw = target.read_bytes()
    if b"\x00" in raw[:1_000_000]:
        raise ToolError("检测到 NUL 字节，文件是二进制格式，请改用 read_binary_file")
    text = _decode_text(raw)
    lines = text.splitlines()
    total = len(lines)
    start_line = max(1, int(start_line))
    end_line = int(end_line)
    if start_line > total:
        raise ToolError("起始行 " + str(start_line) + " 超出文件总行数 " + str(total))
    if end_line < start_line:
        raise ToolError("end_line 必须大于等于 start_line")
    if end_line - start_line + 1 > MAX_READ_LINES:
        raise ToolError("单次最多读取 " + str(MAX_READ_LINES) + " 行，请缩小范围")
    end_line = min(end_line, total)
    numbered = "\n".join(f"{number:>6} | {lines[number - 1]}" for number in range(start_line, end_line + 1))
    return {
        "path": str(target),
        "start_line": start_line,
        "end_line": end_line,
        "total_lines": total,
        "bytes": size,
        "content": numbered,
    }


def write_file(deps: ToolDeps, path: str, content: str, overwrite: bool = False) -> dict[str, Any]:
    target = deps.sandbox.check_write(path)
    existed = target.exists()
    if existed and target.is_dir():
        raise ToolError("目标是目录，不能写入: " + str(target))
    if existed and not overwrite:
        raise ToolError("目标已存在且 overwrite=False，已拒绝覆盖: " + str(target))
    undo_entry = deps.undo.snapshot_before_write(target, tool="write_file")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise ToolError("写入失败: " + str(exc)) from exc
    result = {
        "path": str(target),
        "bytes": len(content.encode("utf-8")),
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
    raw = target.read_bytes()
    if b"\x00" in raw[:1_000_000]:
        raise ToolError("检测到二进制文件，请改用 write_binary_file")
    text = _decode_text(raw)
    occurrences = text.count(old_text)
    if occurrences == 0:
        raise ToolError("old_text 在文件中不存在，无法替换")
    if occurrences > 1:
        raise ToolError("old_text 在文件中出现 " + str(occurrences) + " 次，必须唯一才能替换")
    updated = text.replace(old_text, new_text, 1)
    undo_entry = deps.undo.snapshot_before_write(target, tool="edit_file")
    try:
        target.write_text(updated, encoding="utf-8")
    except OSError as exc:
        raise ToolError("写入失败: " + str(exc)) from exc
    result = {
        "path": str(target),
        "occurrences_before": occurrences,
        "bytes_before": len(raw),
        "bytes_after": len(updated.encode("utf-8")),
    }
    if undo_entry is not None:
        result["undo_id"] = undo_entry.id
    return result


def search_files(
    deps: ToolDeps,
    query: str,
    path: str,
    is_regex: bool = False,
    max_results: int = 50,
) -> dict[str, Any]:
    if not query:
        raise ToolError("query 不能为空")
    root = deps.sandbox.check_read(path)
    if not root.exists() or not root.is_dir():
        raise ToolError("搜索目录不存在: " + str(root))
    max_results = max(1, min(int(max_results), 200))
    try:
        pattern = re.compile(query if is_regex else re.escape(query), re.IGNORECASE if not is_regex else 0)
    except re.error as exc:
        raise ToolError("正则表达式无效: " + str(exc)) from exc

    matches: list[dict[str, Any]] = []
    scanned = 0
    truncated = False
    for current, dir_names, file_names in os.walk(root, followlinks=False):
        dir_names[:] = [
            name for name in dir_names
            if name not in SKIP_DIRS
            and not (Path(current) / name).is_symlink()
            and not deps.sandbox.is_protected(Path(current) / name)
        ]
        for name in sorted(file_names):
            file_path = Path(current) / name
            try:
                if file_path.is_symlink() or deps.sandbox.is_protected(file_path):
                    continue
                if not file_path.is_file() or file_path.stat().st_size > MAX_SEARCH_FILE_BYTES:
                    continue
                raw = file_path.read_bytes()
                if b"\x00" in raw[:65536]:
                    continue
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    try:
                        text = raw.decode("gbk")
                    except UnicodeDecodeError:
                        continue
                scanned += 1
                for number, line in enumerate(text.splitlines(), 1):
                    if pattern.search(line):
                        snippet = line.strip()
                        if len(snippet) > DEFAULT_TAIL_CHARS:
                            snippet = snippet[:DEFAULT_TAIL_CHARS] + "…"
                        matches.append({
                            "path": str(file_path),
                            "relative": os.path.relpath(file_path, root).replace(os.sep, "/"),
                            "line": number,
                            "snippet": snippet,
                        })
                        if len(matches) >= max_results:
                            truncated = True
                            break
                if truncated:
                    break
            except OSError:
                continue
        if truncated:
            break
    return {
        "query": query,
        "root": str(root),
        "is_regex": bool(is_regex),
        "matches": matches,
        "count": len(matches),
        "truncated": truncated,
        "scanned_files": scanned,
    }


# ---------------------------------------------------------------------------
# MCP registration
# ---------------------------------------------------------------------------
def register(server: MCPServer, deps: ToolDeps) -> None:
    @server.tool(name="list_directory")
    async def tool_list_directory(path: str, max_depth: int = 3, max_entries: int = 200) -> dict:
        """列出目录树（自动跳过 .git / node_modules / .venv / __pycache__）。"""
        arguments = {"path": path, "max_depth": max_depth, "max_entries": max_entries}
        return await deps.guard.run(
            "list_directory", arguments, "read_only",
            lambda: asyncio.to_thread(list_directory, deps, path, max_depth, max_entries),
        )

    @server.tool(name="read_file")
    async def tool_read_file(path: str, start_line: int = 1, end_line: int = 200) -> dict:
        """按行分页读取 UTF-8 文本并附带行号；二进制文件会被拦截。"""
        arguments = {"path": path, "start_line": start_line, "end_line": end_line}
        return await deps.guard.run(
            "read_file", arguments, "read_only",
            lambda: asyncio.to_thread(read_file, deps, path, start_line, end_line),
        )

    def _write_risk(path: str):
        target = deps.sandbox.check_write(path)
        critical_reason = is_critical_write_target(target)
        if critical_reason is not None:
            return "critical", critical_reason
        workspaces = [Path(w) for w in deps.state.get("workspaces")]
        if not any(is_within(target, w) for w in workspaces):
            return "critical", "写入工作区白名单外路径，需要 PIN 确认"
        return "reversible_write", "工作区内可逆文件写入（写前自动快照可一键撤销）"

    @server.tool(name="write_file")
    async def tool_write_file(path: str, content: str, overwrite: bool = False) -> dict:
        """新建或覆写 UTF-8 文本；overwrite=False 时目标已存在会报错。"""
        arguments = {"path": path, "content": content, "overwrite": overwrite}
        return await deps.guard.run(
            "write_file", arguments, "high_risk",
            lambda: asyncio.to_thread(write_file, deps, path, content, overwrite),
            dynamic_risk_fn=lambda: _write_risk(path),
        )

    @server.tool(name="edit_file")
    async def tool_edit_file(path: str, old_text: str, new_text: str) -> dict:
        """精准局部替换；old_text 必须唯一出现一次。"""
        arguments = {"path": path, "old_text": old_text, "new_text": new_text}
        return await deps.guard.run(
            "edit_file", arguments, "high_risk",
            lambda: asyncio.to_thread(edit_file, deps, path, old_text, new_text),
            dynamic_risk_fn=lambda: _write_risk(path),
        )

    @server.tool(name="search_files")
    async def tool_search_files(query: str, path: str, is_regex: bool = False, max_results: int = 50) -> dict:
        """在目录内全文搜索，返回 file:line: snippet（跳过二进制与大目录）。"""
        arguments = {"query": query, "path": path, "is_regex": is_regex, "max_results": max_results}
        return await deps.guard.run(
            "search_files", arguments, "read_only",
            lambda: asyncio.to_thread(search_files, deps, query, path, is_regex, max_results),
        )

