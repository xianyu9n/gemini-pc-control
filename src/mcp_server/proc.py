"""Low-level subprocess helpers (no dependency on the tool layer)."""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import sys
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from mcp.server.mcpserver.exceptions import ToolError

from ..codemode.job_object import WindowsJobObject

CREATE_NO_WINDOW = 0x08000000
MAX_OUTPUT_CHARS = 200_000
TIMEOUT_DEFAULT = 60
TIMEOUT_MAX = 180
_STREAM_READ_CHUNK = 16384

#: Git Bash must be addressed by full path: PATH's bash.exe is WSL on this box.
GIT_BASH_PATH = Path(os.environ.get("GIT_BASH_PATH", r"C:\Program Files\Git\bin\bash.exe"))

_SENSITIVE_ENV_KEYS = frozenset({
    "OWNER_APPROVAL_PASSWORD",
    "OAUTH_SIGNING_SECRET",
    "STATIC_CLIENT_SECRET",
    "APPROVAL_PIN",
    "ADMIN_API_TOKEN",
    "ADMIN_TOKEN",
})


def sanitized_subprocess_env() -> dict[str, str]:
    """Return a copy of os.environ with server secrets stripped and Git usr/bin on PATH."""
    env = {k: v for k, v in os.environ.items() if k.upper() not in _SENSITIVE_ENV_KEYS}
    if os.name == "nt":
        git_usr_bin = GIT_BASH_PATH.parent.parent / "usr" / "bin"
        if git_usr_bin.exists():
            git_usr_str = str(git_usr_bin)
            path_key = next((k for k in env if k.upper() == "PATH"), "PATH")
            cur_path = env.get(path_key, "")
            if git_usr_str.lower() not in cur_path.lower():
                env[path_key] = git_usr_str + os.pathsep + cur_path if cur_path else git_usr_str
    return env


def taskkill_executable() -> str:
    """Resolve taskkill.exe from System32 to avoid PATH hijacking."""
    if os.name == "nt":
        candidate = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "taskkill.exe"
        if candidate.exists():
            return str(candidate)
    return "taskkill"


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
    return subprocess.Popen(list(args), **options)  # noqa: S603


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


def decode_console(data: bytes, *, truncated: bool = False) -> str:
    """Decode console output: prefer UTF-8, fall back to GBK for legacy tools."""
    if not data:
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        if truncated and exc.end == len(data) and exc.reason == "unexpected end of data":
            return data[: exc.start].decode("utf-8")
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
    if sys.platform == "win32":
        try:
            process = await asyncio.create_subprocess_exec(
                taskkill_executable(), "/F", "/T", "/PID", str(pid),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                **hidden_subprocess_kwargs(),
            )
            await process.wait()
        except OSError:
            pass
        return
    try:  # pragma: no cover - non Windows
        pgid = os.getpgid(pid)
        if pgid != os.getpgid(0):
            os.killpg(pgid, 9)
        else:
            os.kill(pid, 9)
    except (OSError, ProcessLookupError):  # pragma: no cover
        pass


def close_subprocess_transport(process: asyncio.subprocess.Process) -> None:
    """Release the Windows proactor pipe transport (avoids GC-time ResourceWarnings)."""
    transport = getattr(process, "_transport", None)
    if transport is not None:
        try:
            transport.close()
        except Exception:  # pragma: no cover - best effort  # noqa: S110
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
        except Exception:  # pragma: no cover  # noqa: S110
            pass
    close_subprocess_transport(process)


async def _read_stream_bounded(stream: asyncio.StreamReader | None, max_bytes: int) -> tuple[bytes, bool]:
    """Drain *stream* completely while keeping at most *max_bytes* (head + rolling tail) in RAM."""
    if stream is None:
        return b"", False
    head_limit = max(1024, max_bytes // 2)
    tail_limit = max(1024, max_bytes - head_limit)
    head = bytearray()
    tail: deque[bytes] = deque()
    tail_size = 0
    truncated = False

    while True:
        chunk = await stream.read(_STREAM_READ_CHUNK)
        if not chunk:
            break
        if not truncated:
            remaining_head = head_limit - len(head)
            if remaining_head >= len(chunk):
                head.extend(chunk)
                continue
            if remaining_head > 0:
                head.extend(chunk[:remaining_head])
                chunk = chunk[remaining_head:]
            truncated = True
        # Rolling tail buffer bounded to tail_limit
        if len(chunk) >= tail_limit:
            tail.clear()
            tail.append(chunk[-tail_limit:])
            tail_size = tail_limit
        else:
            tail.append(chunk)
            tail_size += len(chunk)
            while tail_size > tail_limit and tail:
                overflow = tail_size - tail_limit
                oldest = tail[0]
                if len(oldest) <= overflow:
                    tail.popleft()
                    tail_size -= len(oldest)
                else:
                    tail[0] = oldest[overflow:]
                    tail_size -= overflow
                    break

    if not truncated:
        return bytes(head), False
    return bytes(head) + b"\n...[\xe8\xbe\x93\xe5\x87\xba\xe5\xb7\xb2\xe6\x88\xaa\xe6\x96\xad]...\n" + b"".join(tail), True


async def read_stream_head_bounded(stream: asyncio.StreamReader | None, max_bytes: int) -> tuple[bytes, bool]:
    """Drain *stream* completely while keeping only the first *max_bytes* in RAM."""
    if stream is None:
        return b"", False
    limit = max(0, max_bytes)
    head = bytearray()
    truncated = False

    while True:
        chunk = await stream.read(_STREAM_READ_CHUNK)
        if not chunk:
            break
        if truncated:
            continue
        remaining = limit - len(head)
        if remaining >= len(chunk):
            head.extend(chunk)
        else:
            if remaining > 0:
                head.extend(chunk[:remaining])
            truncated = True

    return bytes(head), truncated


def attach_cleanup_job(pid: int) -> WindowsJobObject | None:
    """Attach *pid* to a kill-on-close Windows Job Object (no RAM/child cap).

    Guarantees kernel-level process-tree cleanup on timeout, stop, or host crash
    without restricting normal dev tools (git, uv, pytest) from spawning children.
    """
    job: WindowsJobObject | None = None
    try:
        job = WindowsJobObject(memory_limit_bytes=0, active_process_limit=0, kill_on_close=True)
        if not job.is_active:
            return None
        job.assign_pid(pid)
        return job
    except OSError:
        if job is not None:
            job.close()
        return None


async def run_process(
    args: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout: int = TIMEOUT_DEFAULT,
    max_output_chars: int = MAX_OUTPUT_CHARS,
) -> ProcessResult:
    """Run a command hidden, capture bounded output, and kill the whole tree on timeout."""
    started = time.perf_counter()
    # Allow up to ~2x UTF-8 bytes of max_output_chars in bounded stream buffer (still small & OOM-safe)
    max_stream_bytes = max(4096, max_output_chars * 2)
    process = await asyncio.create_subprocess_exec(
        *args,
        cwd=str(cwd) if cwd else None,
        env=sanitized_subprocess_env(),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        **hidden_subprocess_kwargs(),
    )
    job = attach_cleanup_job(process.pid)

    async def _collect() -> tuple[bytes, bool, bytes, bool]:
        (out_b, out_t), (err_b, err_t) = await asyncio.gather(
            _read_stream_bounded(process.stdout, max_stream_bytes),
            _read_stream_bounded(process.stderr, max_stream_bytes),
        )
        await process.wait()
        return out_b, out_t, err_b, err_t

    try:
        out, out_trunc, err, err_trunc = await asyncio.wait_for(_collect(), timeout=timeout)
    except asyncio.TimeoutError as exc:
        if job is not None:
            job.terminate(1)
            job.close()
            job = None
        await terminate_process_tree(process)
        raise ToolError("命令执行超时（" + str(timeout) + "s），已强制结束进程树") from exc
    finally:
        if job is not None:
            job.close()
        close_subprocess_transport(process)

    stdout = decode_console(out)
    stderr = decode_console(err)
    stdout, t1 = truncate_text(stdout, max_output_chars)
    stderr, t2 = truncate_text(stderr, max_output_chars)
    return ProcessResult(
        exit_code=process.returncode,
        stdout=stdout,
        stderr=stderr,
        duration_ms=(time.perf_counter() - started) * 1000.0,
        truncated=out_trunc or err_trunc or t1 or t2,
    )
