"""MCP tool for isolated Linux sandbox execution powered by unkernel (WebAssembly Linux 7.x).

Provides ``run_linux_sandbox``: a read-only, offline, ephemeral Linux execution
environment backed by ``unkernel`` (requires Node.js >= 24.20). Because the guest
has zero network access and any mounted host workspace is hard-locked to
``readOnly: true`` after ``deps.sandbox.check_read`` validation, it carries
``readOnlyHint=True`` and runs through ``ToolGuard`` at ``read_only`` risk.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import json
import logging
import os
import re
import shutil
import stat as stat_mod
import subprocess
import tempfile
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import TextContent, ToolAnnotations

from ..config import project_root
from ..security.gate import Risk, _current_client
from ..security.sandbox import Sandbox, is_reparse_or_symlink
from .common import ToolDeps, compact_json_text
from .proc import hidden_subprocess_kwargs, run_process, truncate_text
from .tools_fs import SKIP_DIRS

logger = logging.getLogger("src.mcp.sandbox")

_INFRA_EXIT_CODES = frozenset({253, 254, 255})

MIN_SANDBOX_TIMEOUT_SEC = 1
MAX_SANDBOX_TIMEOUT_SEC = 60
DEFAULT_SANDBOX_TIMEOUT_SEC = 20

MIN_SANDBOX_MEMORY_MIB = 64
MAX_SANDBOX_MEMORY_MIB = 512
DEFAULT_SANDBOX_MEMORY_MIB = 128

MAX_SANDBOX_MOUNT_FILES = 5000
MAX_SANDBOX_MOUNT_DIRS = 2000
MAX_SANDBOX_MOUNT_TOTAL_BYTES = 64 * 1024 * 1024
_COPY_CHUNK_BYTES = 64 * 1024
_HARDLINK_DISABLE_ERRNOS = frozenset(
    code
    for name in ("EXDEV", "ENOTSUP", "EOPNOTSUPP", "EPERM", "EMLINK")
    if (code := getattr(errno, name, None)) is not None
)

MIN_NODE_VERSION = (24, 20, 0)
_VALID_DISTROS = frozenset({"none", "alpine"})
_RESULT_PREFIX = "__UNKERNEL_RESULT__:"
_SEMVER_RE = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")

_DISCOVERY_CACHE_LOCK = threading.Lock()
_NODE24_CACHE: dict[tuple[str, str, str, str], Path] = {}
_UNKERNEL_PACKAGE_CACHE: dict[tuple[str, Path], Path] = {}


def parse_node_version(raw: str) -> tuple[int, int, int] | None:
    """Extract a ``(major, minor, patch)`` tuple from a Node version string or folder name."""
    match = _SEMVER_RE.search(raw.strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _probe_node_version(node_path: Path) -> tuple[int, int, int] | None:
    try:
        completed = subprocess.run(  # noqa: S603
            [str(node_path), "-v"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            **hidden_subprocess_kwargs(),
        )
    except OSError:
        return None
    if completed.returncode != 0:
        return None
    return parse_node_version(completed.stdout)


def find_node24_executable() -> Path:
    """Locate a Node.js >= 24.20 binary (env override -> nvm dirs -> PATH)."""
    override = os.environ.get("UNKERNEL_NODE_PATH", "").strip()
    nvm_home = os.environ.get("NVM_HOME", "").strip()
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    path_env = os.environ.get("PATH", "")
    cache_key = (override, nvm_home, local_app_data, path_env)

    with _DISCOVERY_CACHE_LOCK:
        cached = _NODE24_CACHE.get(cache_key)
    if cached is not None:
        still_present = cached.exists() if override else cached.is_file()
        if still_present:
            return cached
        with _DISCOVERY_CACHE_LOCK:
            if _NODE24_CACHE.get(cache_key) == cached:
                _NODE24_CACHE.pop(cache_key, None)

    resolved: Path | None = None
    if override:
        candidate = Path(override)
        if not candidate.exists():
            raise ToolError(f"UNKERNEL_NODE_PATH 指向的 Node 不存在: {candidate}")
        resolved = candidate
    else:
        nvm_roots: list[Path] = []
        if nvm_home:
            nvm_roots.append(Path(nvm_home))
        if local_app_data:
            nvm_roots.append(Path(local_app_data) / "nvm")

        node_bin_name = "node.exe" if os.name == "nt" else "node"
        best: tuple[tuple[int, int, int], Path] | None = None
        seen_roots: set[str] = set()
        for nvm_root in nvm_roots:
            key = str(nvm_root).lower()
            if key in seen_roots or not nvm_root.is_dir():
                continue
            seen_roots.add(key)
            try:
                entries = list(nvm_root.iterdir())
            except OSError:
                continue
            for entry in entries:
                if not entry.is_dir():
                    continue
                ver = parse_node_version(entry.name)
                if ver is None or ver < MIN_NODE_VERSION:
                    continue
                candidate = entry / node_bin_name
                if not candidate.is_file():
                    continue
                if best is None or ver > best[0]:
                    best = (ver, candidate)

        if best is not None:
            resolved = best[1]
        else:
            which_node = shutil.which("node")
            if which_node:
                candidate = Path(which_node)
                ver = _probe_node_version(candidate)
                if ver is not None and ver >= MIN_NODE_VERSION:
                    resolved = candidate

    if resolved is None:
        raise ToolError(
            "未找到 Node.js >= 24.20（unkernel 依赖原生 JSPI）。请先运行 `nvm install 24` 或设置 UNKERNEL_NODE_PATH。"
        )

    with _DISCOVERY_CACHE_LOCK:
        _NODE24_CACHE[cache_key] = resolved
    return resolved


def find_unkernel_package_dir() -> Path:
    """Locate the installed ``unkernel`` npm package directory."""
    override = os.environ.get("UNKERNEL_PACKAGE_DIR", "").strip()
    root = project_root()
    cache_key = (override, root)

    with _DISCOVERY_CACHE_LOCK:
        cached = _UNKERNEL_PACKAGE_CACHE.get(cache_key)
    if cached is not None:
        if (cached / "dist" / "node.mjs").is_file():
            return cached
        with _DISCOVERY_CACHE_LOCK:
            if _UNKERNEL_PACKAGE_CACHE.get(cache_key) == cached:
                _UNKERNEL_PACKAGE_CACHE.pop(cache_key, None)

    resolved: Path | None = None
    if override:
        candidate = Path(override)
        if not (candidate / "dist" / "node.mjs").is_file():
            raise ToolError(f"UNKERNEL_PACKAGE_DIR 缺少 dist/node.mjs: {candidate}")
        resolved = candidate
    else:
        default_dir = root / ".runtime" / "unkernel" / "node_modules" / "unkernel"
        if (default_dir / "dist" / "node.mjs").is_file():
            resolved = default_dir
        else:
            raise ToolError(
                f"未找到 unkernel 运行时包（预期路径: {default_dir}）。"
                "请在项目目录运行 `npm install --prefix .runtime/unkernel unkernel`。"
            )

    with _DISCOVERY_CACHE_LOCK:
        _UNKERNEL_PACKAGE_CACHE[cache_key] = resolved
    return resolved


def _runner_script_path() -> Path:
    script = Path(__file__).resolve().with_name("unkernel_runner.mjs")
    if not script.is_file():
        raise ToolError(f"缺少沙箱执行脚本: {script}")
    return script


def _resolve_sandbox_runtime() -> tuple[Path, Path, Path]:
    """Resolve Node.js, unkernel package, and runner script paths via module globals."""
    return (
        find_node24_executable(),
        find_unkernel_package_dir(),
        _runner_script_path(),
    )


def _parse_runner_output(stdout: str) -> dict[str, Any] | None:
    for line in reversed(stdout.splitlines()):
        stripped = line.strip()
        if stripped.startswith(_RESULT_PREFIX):
            raw_json = stripped[len(_RESULT_PREFIX) :]
            try:
                parsed = json.loads(raw_json)
            except json.JSONDecodeError:
                return None
            if isinstance(parsed, dict):
                return parsed
    return None


def _handle_rmtree_error(func: Any, path: str, _exc_info: Any) -> None:
    with contextlib.suppress(OSError):
        os.chmod(path, stat_mod.S_IWRITE | stat_mod.S_IREAD | stat_mod.S_IEXEC)
    with contextlib.suppress(OSError):
        func(path)


def _cleanup_staged_workspace(staged_root: Path | None) -> None:
    if staged_root is None:
        return
    with contextlib.suppress(OSError):
        shutil.rmtree(staged_root, onerror=_handle_rmtree_error)


@dataclass(frozen=True)
class _StagedWorkspace:
    root: Path
    truncated: bool


def _copy_regular_file_safe(src_path: str, dst_path: Path, *, max_bytes: int) -> tuple[int | None, bool]:
    """Copy a regular non-symlink file up to *max_bytes*, returning ``(bytes_written, exceeded_budget)``."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(src_path, flags)
    except OSError:
        return None, False
    try:
        fst = os.fstat(fd)
        if not stat_mod.S_ISREG(fst.st_mode):
            os.close(fd)
            return None, False
        if fst.st_size > max_bytes:
            os.close(fd)
            return None, True
    except OSError:
        with contextlib.suppress(OSError):
            os.close(fd)
        return None, False

    written = 0
    try:
        with os.fdopen(fd, "rb") as src, dst_path.open("wb") as dst:
            while True:
                chunk = src.read(_COPY_CHUNK_BYTES)
                if not chunk:
                    break
                written += len(chunk)
                if written > max_bytes:
                    dst.close()
                    with contextlib.suppress(OSError):
                        dst_path.unlink(missing_ok=True)
                    return None, True
                dst.write(chunk)
    except OSError:
        with contextlib.suppress(OSError):
            dst_path.unlink(missing_ok=True)
        return None, False
    return written, False


def _stage_regular_file(
    src_path: str,
    dst_path: Path,
    *,
    src_stat: os.stat_result,
    max_bytes: int,
    allow_hardlink: bool,
) -> tuple[int | None, bool, bool]:
    """Stage a regular file via hardlink when eligible, falling back to safe copy.

    Returns ``(bytes_staged, exceeded_budget, next_allow_hardlink)``.
    """
    if allow_hardlink and (src_stat.st_mode & stat_mod.S_IWRITE) != 0:
        try:
            os.link(src_path, dst_path)
        except OSError as exc:
            next_allow = False if exc.errno in _HARDLINK_DISABLE_ERRNOS else allow_hardlink
            copied, exceeded = _copy_regular_file_safe(src_path, dst_path, max_bytes=max_bytes)
            return copied, exceeded, next_allow

        try:
            dst_st = os.lstat(dst_path)
        except OSError:
            with contextlib.suppress(OSError):
                dst_path.unlink(missing_ok=True)
            return None, False, allow_hardlink

        if (
            is_reparse_or_symlink(dst_path, st=dst_st)
            or not stat_mod.S_ISREG(dst_st.st_mode)
            or (
                src_stat.st_ino
                and dst_st.st_ino
                and (dst_st.st_ino != src_stat.st_ino or dst_st.st_dev != src_stat.st_dev)
            )
        ):
            with contextlib.suppress(OSError):
                dst_path.unlink(missing_ok=True)
            return None, False, allow_hardlink

        if dst_st.st_size > max_bytes:
            with contextlib.suppress(OSError):
                dst_path.unlink(missing_ok=True)
            return None, True, allow_hardlink

        return dst_st.st_size, False, allow_hardlink

    copied, exceeded = _copy_regular_file_safe(src_path, dst_path, max_bytes=max_bytes)
    return copied, exceeded, allow_hardlink


def _stage_filtered_workspace(
    source_root: Path,
    sandbox: Sandbox,
    *,
    max_files: int = MAX_SANDBOX_MOUNT_FILES,
    max_dirs: int = MAX_SANDBOX_MOUNT_DIRS,
    max_total_bytes: int = MAX_SANDBOX_MOUNT_TOTAL_BYTES,
) -> _StagedWorkspace:
    """Create a temporary directory containing only regular, non-protected files from *source_root*."""
    canonical_root = Path(os.path.realpath(str(source_root)))
    staged_root = Path(tempfile.mkdtemp(prefix="gpc-linux-sandbox-"))
    file_count = 0
    dir_count = 0
    total_bytes = 0
    truncated = False
    stop_traversal = False
    allow_hardlink = True
    try:
        queue: deque[tuple[Path, Path]] = deque([(canonical_root, staged_root)])
        while queue and not stop_traversal:
            src_dir, dst_dir = queue.popleft()
            try:
                with os.scandir(src_dir) as it:
                    items = sorted(it, key=lambda entry: entry.name.lower())
            except OSError:
                continue
            for item in items:
                try:
                    st = item.stat(follow_symlinks=False)
                except OSError:
                    continue
                if is_reparse_or_symlink(item.path, st=st) or sandbox.is_protected_resolved(item.path):
                    continue
                if stat_mod.S_ISDIR(st.st_mode):
                    if item.name.lower() in SKIP_DIRS:
                        continue
                    if file_count >= max_files:
                        truncated = True
                        stop_traversal = True
                        break
                    if dir_count >= max_dirs:
                        truncated = True
                        continue
                    dest_subdir = dst_dir / item.name
                    try:
                        dest_subdir.mkdir(exist_ok=True)
                    except OSError:
                        continue
                    dir_count += 1
                    queue.append((Path(item.path), dest_subdir))
                elif stat_mod.S_ISREG(st.st_mode):
                    if file_count >= max_files:
                        truncated = True
                        stop_traversal = True
                        break
                    remaining = max_total_bytes - total_bytes
                    if st.st_size > remaining:
                        truncated = True
                        if remaining <= 0:
                            stop_traversal = True
                            break
                        continue
                    staged_bytes, exceeded_budget, allow_hardlink = _stage_regular_file(
                        item.path,
                        dst_dir / item.name,
                        src_stat=st,
                        max_bytes=remaining,
                        allow_hardlink=allow_hardlink,
                    )
                    if exceeded_budget:
                        truncated = True
                        if remaining <= 0:
                            stop_traversal = True
                            break
                    if staged_bytes is None:
                        continue
                    file_count += 1
                    total_bytes += staged_bytes
                    if truncated and (file_count >= max_files or total_bytes >= max_total_bytes):
                        stop_traversal = True
                        break
    except BaseException:
        _cleanup_staged_workspace(staged_root)
        raise
    return _StagedWorkspace(root=staged_root, truncated=truncated)


async def run_linux_sandbox(
    deps: ToolDeps,
    command: str,
    workspace_root: str | None = None,
    distro: Literal["none", "alpine"] = "none",
    timeout_sec: int = DEFAULT_SANDBOX_TIMEOUT_SEC,
    memory_mib: int = DEFAULT_SANDBOX_MEMORY_MIB,
) -> dict[str, Any]:
    """Execute a shell command inside an offline, read-only unkernel Linux sandbox."""
    cmd_text = str(command or "").strip()
    if not cmd_text:
        raise ToolError("command 不能为空")

    distro_norm = str(distro or "none").strip().lower()
    if distro_norm not in _VALID_DISTROS:
        raise ToolError("distro 必须为 'none' 或 'alpine'")

    clamped_timeout = max(MIN_SANDBOX_TIMEOUT_SEC, min(int(timeout_sec), MAX_SANDBOX_TIMEOUT_SEC))
    clamped_memory = max(MIN_SANDBOX_MEMORY_MIB, min(int(memory_mib), MAX_SANDBOX_MEMORY_MIB))
    ws_arg = workspace_root.strip() if isinstance(workspace_root, str) and workspace_root.strip() else None

    args_for_gate: dict[str, Any] = {
        "command": cmd_text,
        "workspace_root": ws_arg,
        "distro": distro_norm,
        "timeout_sec": clamped_timeout,
        "memory_mib": clamped_memory,
    }

    def _dynamic_risk() -> tuple[Risk, str]:
        if ws_arg is not None:
            deps.sandbox.check_read(ws_arg)
        return "read_only", ""

    async def _execute() -> dict[str, Any]:
        resolved_ws: Path | None = None
        if ws_arg is not None:
            resolved_ws = deps.sandbox.check_read(ws_arg)
            if not resolved_ws.exists() or not resolved_ws.is_dir():
                raise ToolError(f"workspace_root 不存在或不是目录: {resolved_ws}")

        node_exe, pkg_dir, runner_script = await asyncio.to_thread(_resolve_sandbox_runtime)

        staged_ws: Path | None = None
        workspace_truncated = False
        try:
            if resolved_ws is not None:
                staged_info = await asyncio.to_thread(_stage_filtered_workspace, resolved_ws, deps.sandbox)
                staged_ws = staged_info.root
                workspace_truncated = staged_info.truncated

            payload = {
                "package_dir": str(pkg_dir),
                "command": cmd_text,
                "distro": distro_norm,
                "workspace_root": str(resolved_ws) if resolved_ws is not None else None,
                "mount_root": str(staged_ws) if staged_ws is not None else None,
                "timeout_sec": clamped_timeout,
                "memory_mib": clamped_memory,
            }
            argv = [str(node_exe), str(runner_script), json.dumps(payload, ensure_ascii=False)]

            started = time.perf_counter()
            # Give the outer Node wrapper a small buffer beyond guest exec timeout for VM boot/teardown.
            proc_result = await run_process(
                argv,
                cwd=staged_ws or project_root(),
                timeout=clamped_timeout + 15,
            )
            duration_ms = round((time.perf_counter() - started) * 1000.0, 1)
        finally:
            if staged_ws is not None:
                await asyncio.to_thread(_cleanup_staged_workspace, staged_ws)

        def _record_infra_error(reason: str, detail: dict[str, Any]) -> None:
            client_id, subject = _current_client()
            logger.warning(
                "unkernel 沙箱基础设施异常: reason=%s distro=%s duration_ms=%.1f cmd=%r detail=%s",
                reason,
                distro_norm,
                duration_ms,
                cmd_text[:120],
                detail,
            )
            deps.audit.record(
                "linux_sandbox_infra_error",
                tool="run_linux_sandbox",
                ok=False,
                error=reason,
                client_id=client_id,
                subject=subject,
                action_category="linux_sandbox_read",
                detail={
                    "distro": distro_norm,
                    "workspace_root": str(resolved_ws) if resolved_ws is not None else None,
                    "duration_ms": duration_ms,
                    **detail,
                },
            )

        if proc_result.timed_out:
            _record_infra_error("timeout", {"timeout_sec": clamped_timeout})
            return {
                "ok": False,
                "infra_error": True,
                "distro": distro_norm,
                "workspace_root": str(resolved_ws) if resolved_ws is not None else None,
                "mount_point": "/work" if resolved_ws is not None else None,
                "workspace_truncated": workspace_truncated,
                "read_only": True,
                "network": False,
                "command": cmd_text,
                "exit_code": None,
                "stdout": "",
                "stderr": proc_result.stderr,
                "duration_ms": duration_ms,
                "truncated": proc_result.truncated,
                "timed_out": True,
                "error": f"Linux 沙箱执行超时（>{clamped_timeout}s）",
            }

        parsed = _parse_runner_output(proc_result.stdout)
        if parsed is None:
            snippet = (proc_result.stderr or proc_result.stdout).strip()[:500]
            _record_infra_error(
                "runner_protocol_error",
                {"runner_exit_code": proc_result.exit_code, "snippet": snippet[:200]},
            )
            raise ToolError(f"Linux 沙箱运行异常（exit={proc_result.exit_code}）: {snippet}")

        stdout_text, stdout_trunc = truncate_text(str(parsed.get("stdout") or ""))
        stderr_text, stderr_trunc = truncate_text(str(parsed.get("stderr") or ""))
        exit_code = parsed.get("exit_code")
        runner_error = str(parsed["error"]) if parsed.get("error") else None
        is_infra_error = bool(runner_error) or (
            isinstance(exit_code, int) and exit_code in _INFRA_EXIT_CODES
        )
        if is_infra_error:
            _record_infra_error(
                "guest_infra_error",
                {"exit_code": exit_code, "error": (runner_error or "")[:200]},
            )
        response: dict[str, Any] = {
            "ok": bool(parsed.get("ok", False)),
            "infra_error": is_infra_error,
            "distro": distro_norm,
            "workspace_root": str(resolved_ws) if resolved_ws is not None else None,
            "mount_point": "/work" if resolved_ws is not None else None,
            "workspace_truncated": workspace_truncated,
            "read_only": True,
            "network": False,
            "command": cmd_text,
            "exit_code": exit_code,
            "stdout": stdout_text,
            "stderr": stderr_text,
            "duration_ms": duration_ms,
            "truncated": stdout_trunc or stderr_trunc or proc_result.truncated,
            "timed_out": False,
        }
        if parsed.get("signal"):
            response["signal"] = parsed["signal"]
        if runner_error:
            response["error"] = runner_error
        return response

    result_obj: dict[str, Any] = await deps.guard.run(
        "run_linux_sandbox",
        args_for_gate,
        "read_only",
        _execute,
        dynamic_risk_fn=_dynamic_risk,
    )
    return result_obj


def register(server: MCPServer, deps: ToolDeps) -> None:
    @server.tool(
        name="run_linux_sandbox",
        annotations=ToolAnnotations(
            title="隔离 Linux 沙箱执行",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def tool_run_linux_sandbox(
        command: str,
        workspace_root: str | None = None,
        distro: Literal["none", "alpine"] = "none",
        timeout_sec: int = DEFAULT_SANDBOX_TIMEOUT_SEC,
        memory_mib: int = DEFAULT_SANDBOX_MEMORY_MIB,
    ) -> TextContent:
        """离线、无持久化、只读挂载 /work 的 Wasm Linux 沙箱（readOnlyHint 免确认）。distro='none' 为 BusyBox，'alpine' 为 Alpine。"""
        return compact_json_text(await run_linux_sandbox(
            deps,
            command=command,
            workspace_root=workspace_root,
            distro=distro,
            timeout_sec=timeout_sec,
            memory_mib=memory_mib,
        ))
