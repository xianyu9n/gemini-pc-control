"""Semantic action summarizer for approval proposals and audit logs.

Turns raw MCP tool names and arguments (e.g. ``run_bash``, ``write_file``) into
concise, human-readable ``(category, summary)`` pairs while redacting obvious
inline secrets so neither chat proposals nor ``audit.jsonl`` leak credentials.
"""

from __future__ import annotations

import asyncio
import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlparse

from .command_classifier import _strip_exe
from .redaction import redact_inline

MAX_SUMMARY_SNIPPET = 120
_UTF8_CHUNK_CHARS = 16384

ResolvedWorkspace = tuple[str, Path]

_SHELL_TOOLS = frozenset({"run_bash", "run_powershell", "run_command", "start_background_task"})
_CD_CMDS = frozenset({"cd", "set-location", "sl", "chdir", "pushd"})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")

_URL_RE = re.compile(r"https?://[^\s'\"`]+", re.IGNORECASE)

_GIT_SUBCOMMAND_LABELS: dict[str, str] = {
    "commit": "提交变更",
    "push": "推送到远程",
    "pull": "拉取并合并远程变更",
    "fetch": "拉取远程引用",
    "checkout": "切换分支或恢复文件",
    "switch": "切换分支",
    "merge": "合并分支",
    "rebase": "变基分支",
    "cherry-pick": "拣选提交",
    "reset": "重置提交/暂存区",
    "clean": "清理未跟踪文件",
    "branch": "管理分支",
    "tag": "管理标签",
    "stash": "暂存/恢复工作区改动",
    "add": "暂存文件变更",
    "clone": "克隆远程仓库",
    "status": "查看仓库状态",
    "diff": "查看代码差异",
    "log": "查看提交历史",
    "show": "查看提交详情",
}

_DELETE_CMDS = frozenset({"rm", "rmdir", "rd", "del", "erase", "remove-item", "ri", "shred", "sdelete"})
_MOVE_CMDS = frozenset({"mv", "move", "move-item", "mi", "ren", "rename-item"})
_COPY_OR_MKDIR_CMDS = frozenset({"cp", "copy", "copy-item", "mkdir", "md", "new-item"})
_NETWORK_CMDS = frozenset({"curl", "wget", "invoke-webrequest", "iwr", "invoke-restmethod", "irm", "start-bitstransfer"})
_KILL_CMDS = frozenset({"taskkill", "kill", "pkill", "stop-process", "spps"})
_PERM_CMDS = frozenset({"chmod", "chown", "chgrp", "icacls", "takeown", "attrib"})
_SYS_CMDS = frozenset({
    "reg", "regedit", "sc", "net", "netsh", "schtasks",
    "set-executionpolicy", "stop-service", "restart-service", "set-service", "new-service",
    "new-scheduledtask", "register-scheduledtask", "unregister-scheduledtask",
    "start-process", "saps", "msiexec", "certutil", "bitsadmin", "mshta", "rundll32", "wmic", "regsvr32",
})
_PKG_SYS_CMDS = frozenset({"winget", "choco", "scoop"})
_BUILD_CMDS = frozenset({"cargo", "go", "make", "cmake", "mvn", "gradle", "dotnet", "rustc", "gcc", "g++", "clang"})

_CATEGORY_PRIORITY: dict[str, int] = {
    "文件删除/移动": 70,
    "网络请求": 65,
    "系统/进程操作": 60,
    "安装依赖": 50,
    "Git 操作": 40,
    "运行脚本/测试": 30,
    "Shell 命令": 10,
}


@dataclass(frozen=True)
class ActionSummary:
    """Human-readable classification and summary for a tool invocation."""

    category: str
    summary: str


def _sanitize_snippet(text: str, *, max_len: int = MAX_SUMMARY_SNIPPET) -> str:
    cleaned = redact_inline(text)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 1] + "…"
    return cleaned


def _display_host(url: str) -> str:
    """Only show the host and optional port; never the raw network location."""
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        if not host:
            return ""
        if ":" in host:
            host = f"[{host}]"
        return host if parsed.port is None else f"{host}:{parsed.port}"
    except ValueError:
        return ""


def _utf8_byte_len(text: str) -> int:
    """Count UTF-8 byte length with errors='ignore' without copying large strings."""
    if text.isascii():
        return len(text)
    n = len(text)
    if n <= _UTF8_CHUNK_CHARS:
        return len(text.encode("utf-8", errors="ignore"))
    total = 0
    for idx in range(0, n, _UTF8_CHUNK_CHARS):
        total += len(text[idx : idx + _UTF8_CHUNK_CHARS].encode("utf-8", errors="ignore"))
    return total


async def async_measure_write_content(text: str) -> tuple[int, int]:
    """Cooperatively count (lines, utf8_bytes) for large write_file payloads without stalling the event loop."""
    if not text:
        return 0, 0
    n = len(text)
    if text.isascii():
        ascii_chunk = _UTF8_CHUNK_CHARS * 4
        if n <= ascii_chunk:
            return text.count("\n") + 1, n
        newlines = 0
        for idx in range(0, n, ascii_chunk):
            newlines += text.count("\n", idx, idx + ascii_chunk)
            await asyncio.sleep(0)
        return newlines + 1, n
    if n <= _UTF8_CHUNK_CHARS:
        return text.count("\n") + 1, len(text.encode("utf-8", errors="ignore"))
    newlines = 0
    total_bytes = 0
    for step, idx in enumerate(range(0, n, _UTF8_CHUNK_CHARS)):
        chunk = text[idx : idx + _UTF8_CHUNK_CHARS]
        newlines += chunk.count("\n")
        total_bytes += len(chunk.encode("utf-8", errors="ignore"))
        if (step & 3) == 3:
            await asyncio.sleep(0)
    return newlines + 1, total_bytes


def _format_bytes(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.1f} MB"


def resolve_workspaces(workspaces: Sequence[str]) -> tuple[ResolvedWorkspace, ...]:
    """Resolve and normalize configured workspaces in their original order."""
    resolved_list: list[ResolvedWorkspace] = []
    for ws in workspaces:
        ws_clean = str(ws or "").strip()
        if not ws_clean:
            continue
        try:
            ws_resolved = Path(os.path.realpath(os.path.expanduser(ws_clean)))
        except OSError:
            continue
        norm_ws = os.path.normcase(str(ws_resolved)).rstrip("\\/")
        resolved_list.append((norm_ws, ws_resolved))
    return tuple(resolved_list)


def _display_path(
    raw_path: Any,
    workspaces: Sequence[str] = (),
    *,
    resolved_workspaces: Sequence[ResolvedWorkspace] | None = None,
    resolved_paths: dict[str, Path | None] | None = None,
) -> str:
    text = str(raw_path or "").strip()
    if not text:
        return "<未指定路径>"
    if resolved_paths is not None and text in resolved_paths:
        resolved = resolved_paths[text]
        if resolved is None:
            return text
    else:
        try:
            resolved = Path(os.path.realpath(os.path.expanduser(text)))
        except OSError:
            if resolved_paths is not None:
                resolved_paths[text] = None
            return text
        if resolved_paths is not None:
            resolved_paths[text] = resolved
    norm_target = os.path.normcase(str(resolved))
    ws_entries = resolved_workspaces if resolved_workspaces is not None else resolve_workspaces(workspaces)
    for norm_ws, ws_resolved in ws_entries:
        if norm_target == norm_ws:
            return ws_resolved.name or str(ws_resolved)
        if norm_target.startswith(norm_ws + os.sep):
            rel = resolved.relative_to(ws_resolved).as_posix()
            return rel or ws_resolved.name
    return resolved.as_posix()


def _summary_target_path(tool: str, arguments: Mapping[str, Any]) -> str | None:
    """Return the stripped candidate path inspected by summarize_action, if any."""
    raw: Any = None
    if tool in {
        "write_file",
        "edit_file",
        "write_binary_file",
        "read_file",
        "read_binary_file",
        "list_directory",
        "search_files",
    }:
        raw = arguments.get("path")
    elif tool == "download_url_to_workspace":
        raw = arguments.get("dest_path")
    elif tool == "run_linux_sandbox":
        raw = arguments.get("workspace_root")
    elif tool in {"run_readonly_workspace_script", "run_workspace_script"}:
        if not str(arguments.get("intent_summary") or "").strip():
            raw = arguments.get("workspace_root")
    text = str(raw or "").strip()
    return text or None


def _split_compound_commands(command: str, *, is_pwsh: bool = False) -> list[str]:
    """Split a shell command by unquoted &&, ||, ;, and newlines."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif ch == "\\" and not is_pwsh and not in_single and i + 1 < n:
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue
        elif not in_single and not in_double:
            if ch in (";", "\n", "\r"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
            elif ch in ("&", "|") and i + 1 < n and command[i + 1] == ch:
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 2
                continue
            else:
                buf.append(ch)
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _tokenize(segment: str, *, is_pwsh: bool = False) -> list[str]:
    try:
        return shlex.split(segment, posix=(not is_pwsh))
    except ValueError:
        return segment.split()


def _summarize_git(args: list[str]) -> ActionSummary:
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "-C" and idx + 1 < len(args):
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        break
    if idx >= len(args):
        return ActionSummary("Git 操作", "[Git 操作] 执行 git 命令")
    sub = args[idx].lower()
    rest = args[idx + 1 :]
    if sub == "push" and any(a in {"-f", "--force", "--force-with-lease"} for a in rest):
        desc = "强制推送到远程"
    elif sub == "reset" and "--hard" in rest:
        desc = "硬重置提交 (--hard)"
    elif sub == "clean" and any(a.startswith("-") and "f" in a for a in rest):
        desc = "强制清理未跟踪文件"
    else:
        desc = _GIT_SUBCOMMAND_LABELS.get(sub, f"执行 git {sub}")
    tail = _sanitize_snippet(" ".join([sub] + rest), max_len=80)
    return ActionSummary("Git 操作", f"[Git 操作] {desc} (git {tail})")


def _format_pkg_list(args: list[str]) -> str:
    pkgs = [a for a in args if a and not a.startswith("-")]
    if not pkgs:
        return ""
    shown = ", ".join(pkgs[:3])
    if len(pkgs) > 3:
        shown += f" 等 {len(pkgs)} 个"
    return shown


def _summarize_segment(segment: str, *, is_pwsh: bool = False) -> tuple[str, str] | None:
    # Redact before tokenization drops quotes or extracts individual arguments.
    segment = redact_inline(segment)
    tokens = _tokenize(segment, is_pwsh=is_pwsh)
    if not tokens:
        return None
    # Strip leading env assignments (FOO=bar) and simple wrappers (&, ., env, nohup)
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in {"&", ".", "call", "env", "nohup", "sudo"} or _ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        break
    if idx >= len(tokens):
        return None

    cmd = _strip_exe(tokens[idx])
    args = tokens[idx + 1 :]
    if cmd in _CD_CMDS:
        return None

    snippet = _sanitize_snippet(segment, max_len=80)

    if cmd == "git":
        res = _summarize_git(args)
        return res.category, res.summary

    if cmd in {"pip", "pip3"} and args and args[0].lower() in {"install", "uninstall"}:
        verb = "安装" if args[0].lower() == "install" else "卸载"
        pkgs = _format_pkg_list(args[1:])
        detail = f" {pkgs}" if pkgs else ""
        return "安装依赖", f"[安装依赖] pip {verb}{detail}"

    if cmd == "uv" and args:
        sub = args[0].lower()
        if sub in {"add", "remove", "sync", "pip"}:
            pkgs = _format_pkg_list(args[1:])
            detail = f" {pkgs}" if pkgs else ""
            return "安装依赖", f"[安装依赖] uv {sub}{detail}"
        if sub == "run":
            return "运行脚本/测试", f"[运行脚本/测试] uv run {_sanitize_snippet(' '.join(args[1:]), max_len=60)}"

    if cmd in {"npm", "pnpm", "yarn"} and args:
        sub = args[0].lower()
        if sub in {"install", "i", "add", "remove", "uninstall", "rm", "update", "up"}:
            pkgs = _format_pkg_list(args[1:])
            detail = f" {pkgs}" if pkgs else ""
            return "安装依赖", f"[安装依赖] {cmd} {sub}{detail}"
        if sub in {"run", "test", "build", "dev", "start", "lint"}:
            return "运行脚本/测试", f"[运行脚本/测试] {cmd} {_sanitize_snippet(' '.join(args), max_len=60)}"

    if cmd in {"conda", "mamba"} and args and args[0].lower() in {"install", "create", "remove", "update"}:
        pkgs = _format_pkg_list(args[1:])
        return "安装依赖", f"[安装依赖] {cmd} {args[0].lower()}" + (f" {pkgs}" if pkgs else "")

    if cmd in _PKG_SYS_CMDS:
        return "安装依赖", f"[安装依赖] 系统包管理 ({snippet})"

    if cmd == "pytest":
        return "运行脚本/测试", f"[运行脚本/测试] 运行 pytest ({snippet})"

    if cmd in {"python", "python3", "py"}:
        if "-c" in args:
            return "运行脚本/测试", f"[运行脚本/测试] 执行内联 Python 代码 ({snippet})"
        if "-m" in args:
            m_idx = args.index("-m")
            mod = args[m_idx + 1] if m_idx + 1 < len(args) else ""
            return "运行脚本/测试", f"[运行脚本/测试] 运行 Python 模块 {mod or snippet}"
        script = next((a for a in args if not a.startswith("-")), "")
        return "运行脚本/测试", f"[运行脚本/测试] 运行 Python 脚本 {script or snippet}"

    if cmd == "node":
        if any(a in {"-e", "--eval", "-p", "--print"} for a in args):
            return "运行脚本/测试", f"[运行脚本/测试] 执行内联 Node 代码 ({snippet})"
        script = next((a for a in args if not a.startswith("-")), "")
        return "运行脚本/测试", f"[运行脚本/测试] 运行 Node 脚本 {script or snippet}"

    if cmd in _BUILD_CMDS:
        return "运行脚本/测试", f"[运行脚本/测试] 执行构建/测试 ({snippet})"

    if cmd in _DELETE_CMDS:
        flags = " ".join(a.lower() for a in args if a.startswith("-"))
        recursive = any(f in flags for f in ("-r", "-rf", "-fr", "-recurse", "-force"))
        targets = [a for a in args if not a.startswith("-")]
        target_text = ", ".join(targets[:3]) + (f" 等 {len(targets)} 项" if len(targets) > 3 else "")
        qualifier = "递归/强制删除" if recursive else "删除"
        return "文件删除/移动", f"[文件删除/移动] {qualifier} {target_text or snippet}"

    if cmd in _MOVE_CMDS:
        return "文件删除/移动", f"[文件删除/移动] 移动/重命名 ({snippet})"

    if cmd in _COPY_OR_MKDIR_CMDS:
        return "文件删除/移动", f"[文件删除/移动] 复制或创建目录 ({snippet})"

    if cmd in _NETWORK_CMDS:
        url_match = _URL_RE.search(segment)
        host = _display_host(url_match.group(0)) if url_match else ""
        if host:
            return "网络请求", f"[网络请求] 访问 {host} ({cmd})"
        return "网络请求", f"[网络请求] 执行 {cmd} ({snippet})"

    if cmd in _KILL_CMDS:
        return "系统/进程操作", f"[系统/进程操作] 终止进程 ({snippet})"

    if cmd in _PERM_CMDS:
        return "系统/进程操作", f"[系统/进程操作] 修改文件权限/属性 ({snippet})"

    if cmd in _SYS_CMDS:
        return "系统/进程操作", f"[系统/进程操作] 执行系统管理命令 ({snippet})"

    return "Shell 命令", f"[Shell 命令] 执行 {snippet}"


def _summarize_shell(tool: str, arguments: Mapping[str, Any]) -> ActionSummary:
    command = str(arguments.get("command") or "").strip()
    if not command:
        cat = "后台任务" if tool == "start_background_task" else "Shell 命令"
        return ActionSummary(cat, f"[{cat}] 空命令")
    is_pwsh = tool == "run_powershell" or str(arguments.get("shell") or "").lower() == "pwsh"
    segments = _split_compound_commands(command, is_pwsh=is_pwsh)
    classified: list[tuple[str, str]] = []
    for seg in segments:
        item = _summarize_segment(seg, is_pwsh=is_pwsh)
        if item is not None:
            classified.append(item)

    if not classified:
        snippet = _sanitize_snippet(command, max_len=90)
        cat = "后台任务" if tool == "start_background_task" else "Shell 命令"
        return ActionSummary(cat, f"[{cat}] 执行 {snippet}")

    # Pick the highest-priority segment (ties broken by last segment, which is usually the main action)
    best_cat, best_summary = classified[0]
    best_score = _CATEGORY_PRIORITY.get(best_cat, 0)
    for cat, summ in classified[1:]:
        score = _CATEGORY_PRIORITY.get(cat, 0)
        if score >= best_score:
            best_score = score
            best_cat = cat
            best_summary = summ

    if len(classified) > 1:
        best_summary = f"{best_summary}（复合命令，共 {len(classified)} 步）"
    if tool == "start_background_task":
        best_summary = best_summary.replace(f"[{best_cat}] ", f"[{best_cat}] 后台启动：", 1)
    return ActionSummary(best_cat, best_summary)


def summarize_action(
    tool: str,
    arguments: Mapping[str, Any],
    *,
    workspaces: Sequence[str] = (),
    resolved_workspaces: Sequence[ResolvedWorkspace] | None = None,
    resolved_paths: dict[str, Path | None] | None = None,
    target_exists: bool | None = None,
    content_stats: tuple[int, int] | None = None,
) -> ActionSummary:
    """Produce a concise ``(category, summary)`` pair for any MCP tool call."""
    if tool in _SHELL_TOOLS:
        return _summarize_shell(tool, arguments)

    if tool == "write_file":
        raw_path = arguments.get("path")
        display = _display_path(
            raw_path,
            workspaces,
            resolved_workspaces=resolved_workspaces,
            resolved_paths=resolved_paths,
        )
        if content_stats is not None:
            lines, byte_len = content_stats
        else:
            content = str(arguments.get("content") or "")
            lines = content.count("\n") + (1 if content else 0)
            byte_len = _utf8_byte_len(content)
        size_str = _format_bytes(byte_len)
        if target_exists is not None:
            existed = bool(target_exists)
        else:
            existed = False
            if raw_path:
                try:
                    existed = os.path.exists(os.path.expanduser(str(raw_path).strip()))
                except OSError:
                    existed = False
        verb = "覆写" if existed else "新建"
        return ActionSummary("文件写入", f"[文件写入] {verb} {display}（{lines} 行 / {size_str}）")

    if tool == "edit_file":
        display = _display_path(
            arguments.get("path"),
            workspaces,
            resolved_workspaces=resolved_workspaces,
            resolved_paths=resolved_paths,
        )
        old_text = str(arguments.get("old_text") or "")
        new_text = str(arguments.get("new_text") or "")
        old_lines = old_text.count("\n") + (1 if old_text else 0)
        new_lines = new_text.count("\n") + (1 if new_text else 0)
        return ActionSummary("局部编辑", f"[局部编辑] 修改 {display}（替换 {old_lines} 行 -> {new_lines} 行）")

    if tool == "write_binary_file":
        raw_path = arguments.get("path")
        display = _display_path(
            raw_path,
            workspaces,
            resolved_workspaces=resolved_workspaces,
            resolved_paths=resolved_paths,
        )
        append = bool(arguments.get("append", False))
        b64 = str(arguments.get("base64_data") or "")
        est_bytes = (len(b64.strip()) * 3) // 4
        verb = "追加分片" if append else "写入二进制"
        return ActionSummary("二进制写入", f"[二进制写入] {verb} {display}（约 {_format_bytes(est_bytes)}）")

    if tool == "download_url_to_workspace":
        url = str(arguments.get("url") or "").strip()
        host = _display_host(url) or "<未知域名>"
        display = _display_path(
            arguments.get("dest_path"),
            workspaces,
            resolved_workspaces=resolved_workspaces,
            resolved_paths=resolved_paths,
        )
        return ActionSummary("下载文件", f"[下载文件] 从 {host} 下载到 {display}")

    if tool == "stop_background_task":
        task_id = str(arguments.get("task_id") or "<未指定>")
        return ActionSummary("后台任务", f"[后台任务] 终止后台任务 {task_id}")

    if tool == "request_work_lease":
        minutes = arguments.get("minutes", 20)
        caps = ", ".join(str(c) for c in (arguments.get("capabilities") or [])) or "默认权限"
        return ActionSummary("申请租约", f"[申请租约] 申请 {minutes} 分钟免确认租约（{caps}）")

    if tool == "run_readonly_workspace_script":
        intent = _sanitize_snippet(str(arguments.get("intent_summary") or "").strip(), max_len=MAX_SUMMARY_SNIPPET)
        if intent:
            return ActionSummary("code_mode_read", intent)
        display = _display_path(
            arguments.get("workspace_root"),
            workspaces,
            resolved_workspaces=resolved_workspaces,
            resolved_paths=resolved_paths,
        )
        return ActionSummary("code_mode_read", f"[Code Mode] 只读分析 {display}")

    if tool == "run_linux_sandbox":
        cmd = _sanitize_snippet(str(arguments.get("command") or "").strip(), max_len=MAX_SUMMARY_SNIPPET)
        ws = arguments.get("workspace_root")
        if ws:
            display = _display_path(
                ws,
                workspaces,
                resolved_workspaces=resolved_workspaces,
                resolved_paths=resolved_paths,
            )
            return ActionSummary("linux_sandbox_read", f"[Linux 沙箱] 只读挂载 {display} 执行: {cmd}")
        return ActionSummary("linux_sandbox_read", f"[Linux 沙箱] 离线执行: {cmd}")

    if tool == "run_workspace_script":
        access_mode = str(arguments.get("access_mode") or "read_only")
        dry_run = bool(arguments.get("dry_run", False))
        category = "code_mode_read" if (access_mode == "read_only" or dry_run) else "code_mode_write"
        intent = _sanitize_snippet(str(arguments.get("intent_summary") or "").strip(), max_len=MAX_SUMMARY_SNIPPET)
        if intent:
            return ActionSummary(category, intent)
        display = _display_path(
            arguments.get("workspace_root"),
            workspaces,
            resolved_workspaces=resolved_workspaces,
            resolved_paths=resolved_paths,
        )
        mode_label = "只读分析" if category == "code_mode_read" else "工作区写入"
        return ActionSummary(category, f"[Code Mode] {mode_label} {display}")

    if tool in {"read_file", "read_binary_file"}:
        display = _display_path(
            arguments.get("path"),
            workspaces,
            resolved_workspaces=resolved_workspaces,
            resolved_paths=resolved_paths,
        )
        return ActionSummary("文件读取", f"[文件读取] 读取 {display}")

    if tool in {"list_directory", "search_files"}:
        display = _display_path(
            arguments.get("path"),
            workspaces,
            resolved_workspaces=resolved_workspaces,
            resolved_paths=resolved_paths,
        )
        return ActionSummary("目录检索", f"[目录检索] 扫描 {display}")

    if tool == "take_screenshot":
        return ActionSummary("屏幕截图", "[屏幕截图] 截取当前桌面画面")

    if tool in {"get_system_status", "get_task_status"}:
        return ActionSummary("状态查询", f"[状态查询] 调用 {tool}")

    return ActionSummary("工具调用", f"[工具调用] 执行 {tool}")
