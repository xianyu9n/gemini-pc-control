"""Low-level subprocess helpers (no dependency on the tool layer)."""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from mcp.server.mcpserver.exceptions import ToolError

CREATE_NO_WINDOW = 0x08000000
MAX_OUTPUT_CHARS = 200_000
TIMEOUT_DEFAULT = 60
TIMEOUT_MAX = 180

#: Git Bash must be addressed by full path: PATH's bash.exe is WSL on this box.
GIT_BASH_PATH = Path(os.environ.get("GIT_BASH_PATH", r"C:\Program Files\Git\bin\bash.exe"))

_SENSITIVE_ENV_KEYS = frozenset({
    "OWNER_APPROVAL_PASSWORD",
    "OAUTH_SIGNING_SECRET",
    "STATIC_CLIENT_SECRET",
    "APPROVAL_PIN",
    "ADMIN_API_TOKEN",
})


def sanitized_subprocess_env() -> dict[str, str]:
    """Return a copy of os.environ with server secrets stripped."""
    return {k: v for k, v in os.environ.items() if k.upper() not in _SENSITIVE_ENV_KEYS}


def hidden_subprocess_kwargs() -> dict[str, Any]:
    """CREATE_NO_WINDOW + hidden startup info so packaged runs never flash a console."""
    if os.name != "nt":
        return {}
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = subprocess.SW_HIDE
    return {"creationflags": CREATE_NO_WINDOW, "startupinfo": startupinfo}


def spawn_hidden_subprocess(args: Sequence[str], **kwargs: Any) -> subprocess.Popen:
    """Synchronous hidden spawn used by tunnel/desktop helpers."""
    options: dict[str, Any] = dict(hidden_subprocess_kwargs())
    options.update(kwargs)
    return subprocess.Popen(list(args), **options)


def bash_executable() -> str:
    if GIT_BASH_PATH.exists():
        return str(GIT_BASH_PATH)
    raise ToolError("未找到 Git Bash: " + str(GIT_BASH_PATH) + "（PATH 上的 bash 可能是 WSL，已拒绝使用）")


def pwsh_executable() -> str:
    found = shutil.which("pwsh") or shutil.which("pwsh.exe")
    if found:
        return found
    candidate = Path(r"C:\Program Files\PowerShell\7\pwsh.exe")
    if candidate.exists():
        return str(candidate)
    raise ToolError("未找到 PowerShell 7 (pwsh.exe)，请先安装")


def decode_console(data: bytes) -> str:
    """Decode console output: prefer UTF-8, fall back to GBK for legacy tools."""
    if not data:
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        return data.decode("gbk")
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace")


def truncate_text(value: str, limit: int = MAX_OUTPUT_CHARS) -> tuple[str, bool]:
    if len(value) <= limit:
        return value, False
    head = limit // 2
    tail = limit - head
    return value[:head] + "\n...[输出已截断]...\n" + value[-tail:], True


def clamp_timeout(value: int) -> int:
    try:
        timeout = int(value)
    except (TypeError, ValueError) as exc:
        raise ToolError("timeout_sec 必须是整数") from exc
    if timeout <= 0:
        raise ToolError("timeout_sec 必须大于 0")
    return min(timeout, TIMEOUT_MAX)


@dataclass
class ProcessResult:
    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: float
    timed_out: bool = False
    truncated: bool = False


async def _taskkill_tree(pid: int) -> None:
    if os.name == "nt":
        try:
            process = await asyncio.create_subprocess_exec(
                "taskkill", "/F", "/T", "/PID", str(pid),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                **hidden_subprocess_kwargs(),
            )
            await process.wait()
        except OSError:
            pass
        return
    try:  # pragma: no cover - non Windows
        os.killpg(os.getpgid(pid), 9)
    except (OSError, ProcessLookupError):  # pragma: no cover
        pass


def close_subprocess_transport(process: asyncio.subprocess.Process) -> None:
    """Release the Windows proactor pipe transport (avoids GC-time ResourceWarnings)."""
    transport = getattr(process, "_transport", None)
    if transport is not None:
        try:
            transport.close()
        except Exception:  # pragma: no cover - best effort
            pass


async def terminate_process_tree(process: asyncio.subprocess.Process, grace: float = 5.0) -> None:
    if process.returncode is not None:
        close_subprocess_transport(process)
        return
    await _taskkill_tree(process.pid)
    try:
        await asyncio.wait_for(process.wait(), grace)
    except asyncio.TimeoutError:  # pragma: no cover - stubborn child
        try:
            process.kill()
        except ProcessLookupError:
            pass
        try:
            await process.wait()
        except Exception:  # pragma: no cover
            pass
    close_subprocess_transport(process)


async def run_process(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout: int = TIMEOUT_DEFAULT,
    max_output_chars: int = MAX_OUTPUT_CHARS,
) -> ProcessResult:
    """Run a command hidden, capture output, and kill the whole tree on timeout."""
    started = time.perf_counter()
    process = await asyncio.create_subprocess_exec(
        *args,
        cwd=str(cwd) if cwd else None,
        env=sanitized_subprocess_env(),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        **hidden_subprocess_kwargs(),
    )
    try:
        out, err = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        await terminate_process_tree(process)
        raise ToolError("命令执行超时（" + str(timeout) + "s），已强制结束进程树")
    stdout = decode_console(out)
    stderr = decode_console(err)
    stdout, t1 = truncate_text(stdout, max_output_chars)
    stderr, t2 = truncate_text(stderr, max_output_chars)
    return ProcessResult(
        exit_code=process.returncode,
        stdout=stdout,
        stderr=stderr,
        duration_ms=(time.perf_counter() - started) * 1000.0,
        truncated=t1 or t2,
    )
