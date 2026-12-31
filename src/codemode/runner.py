"""Isolated Python (-I) subprocess runner with minimal env, Job Object, and pipe IPC."""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import shutil
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from ..mcp_server.proc import (
    close_subprocess_transport,
    decode_console,
    hidden_subprocess_kwargs,
    terminate_process_tree,
)
from .job_object import WindowsJobObject
from .validator import validate_script

DEFAULT_TIMEOUT_SEC = 20.0
MIN_TIMEOUT_SEC = 0.1
MAX_TIMEOUT_SEC = 60.0

DEFAULT_MEMORY_LIMIT_MB = 512
MIN_MEMORY_LIMIT_MB = 32
MAX_MEMORY_LIMIT_MB = 2048

DEFAULT_MAX_IPC_LINE_BYTES = 4 * 1024 * 1024

BOOTSTRAP_PATH = Path(__file__).resolve().parent / "guest" / "bootstrap.py"

#: Windows NTSTATUS values commonly seen when Job Object memory limit terminates a process.
_WINDOWS_OOM_EXIT_CODES = frozenset({
    0xC0000017,  # STATUS_NO_MEMORY (unsigned)
    -1073741801,  # STATUS_NO_MEMORY (signed)
    0xC000012D,  # STATUS_COMMITMENT_LIMIT (unsigned)
    -1073741523,  # STATUS_COMMITMENT_LIMIT (signed)
})

RpcHandler = Callable[[str, dict[str, Any]], Awaitable[Any] | Any]


def resolve_base_python_executable() -> str:
    """Resolve the real Python interpreter, bypassing Windows venv launcher stubs.

    On Windows, ``.venv\\Scripts\\python.exe`` is a trampoline stub that spawns
    the base ``python.exe`` as a child process, which conflicts with
    ``ActiveProcessLimit = 1``. Because Code Mode runs with ``-I`` and
    stdlib-only ``bootstrap.py``, invoking the base interpreter directly is
    stricter and avoids an extra process hop.
    """
    base_exec = getattr(sys, "_base_executable", None)
    if isinstance(base_exec, str) and base_exec and Path(base_exec).exists():
        return base_exec
    if sys.platform == "win32":
        candidate = Path(sys.base_prefix) / "python.exe"
        if candidate.exists():
            return str(candidate)
    return sys.executable


def build_minimal_env(temp_dir: Path) -> dict[str, str]:
    """Build a strict whitelist environment that leaks zero host secrets."""
    temp_str = str(temp_dir)
    env: dict[str, str] = {
        "TEMP": temp_str,
        "TMP": temp_str,
        "PYTHONUTF8": "1",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
    }
    if os.name == "nt":
        system_root = os.environ.get("SystemRoot") or os.environ.get("SYSTEMROOT") or r"C:\Windows"
        env["SYSTEMROOT"] = system_root
        env["WINDIR"] = system_root
    return env


def _default_require_low_integrity() -> bool:
    """Default to Windows low integrity when on win32 unless explicitly opted out on the host."""
    raw = os.environ.get("CODEMODE_LOW_INTEGRITY")
    if raw is None or not raw.strip():
        return sys.platform == "win32"
    return raw.strip().lower() not in {"0", "false", "off", "no"}


@dataclass(frozen=True)
class RunnerConfig:
    """Resource and execution limits for an isolated Code Mode run."""

    timeout_sec: float = DEFAULT_TIMEOUT_SEC
    memory_limit_mb: int = DEFAULT_MEMORY_LIMIT_MB
    active_process_limit: int = 1
    max_ipc_line_bytes: int = DEFAULT_MAX_IPC_LINE_BYTES
    python_executable: str = field(default_factory=resolve_base_python_executable)
    # Defaults to True on Windows with explicit host-only opt-out via CODEMODE_LOW_INTEGRITY=0.
    # Never exposed as a guest or public MCP parameter.
    require_low_integrity: bool = field(default_factory=_default_require_low_integrity)

    def clamped_timeout(self) -> float:
        return max(MIN_TIMEOUT_SEC, min(float(self.timeout_sec), MAX_TIMEOUT_SEC))

    def clamped_memory_bytes(self) -> int:
        mb = max(MIN_MEMORY_LIMIT_MB, min(int(self.memory_limit_mb), MAX_MEMORY_LIMIT_MB))
        return mb * 1024 * 1024


@dataclass
class RunResult:
    """Structured result returned by :class:`IsolatedRunner`."""

    ok: bool
    stdout: str = ""
    stderr: str = ""
    emitted: dict[str, Any] = field(default_factory=dict)
    error_code: str | None = None
    error_type: str | None = None
    error_message: str | None = None
    error_lineno: int | None = None
    error_line: str | None = None
    error_traceback: str | None = None
    validation_issues: tuple[dict[str, object], ...] = ()
    exit_code: int | None = None
    timed_out: bool = False
    duration_ms: float = 0.0
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    pid: int | None = None
    temp_dir: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": self.ok,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "emitted": self.emitted,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "duration_ms": round(self.duration_ms, 2),
            "stdout_truncated": self.stdout_truncated,
            "stderr_truncated": self.stderr_truncated,
        }
        if not self.ok:
            error_obj: dict[str, Any] = {
                "code": self.error_code,
                "type": self.error_type,
                "message": self.error_message,
                "validation_issues": list(self.validation_issues),
            }
            if self.error_lineno is not None:
                error_obj["lineno"] = self.error_lineno
            if self.error_line is not None:
                error_obj["code_line"] = self.error_line
            if self.error_traceback is not None:
                error_obj["traceback"] = self.error_traceback
            payload["error"] = error_obj
        return payload


class _HardeningError(RuntimeError):
    """Do not send a script until the isolated guest confirms the required label."""


class IsolatedRunner:
    """Executes untrusted workspace scripts inside an isolated Python (-I) process."""

    def __init__(self, config: RunnerConfig | None = None) -> None:
        self._config = config or RunnerConfig()

    async def run(
        self,
        script: str,
        *,
        workspace_root: Path,
        rpc_handler: RpcHandler | None = None,
        timeout_sec: float | None = None,
        memory_limit_mb: int | None = None,
        skip_ast_validation: bool = False,
    ) -> RunResult:
        """Validate and run *script* locked to *workspace_root* over stdin/stdout JSON-RPC."""
        started = time.perf_counter()

        root = Path(workspace_root).resolve()
        if not root.exists() or not root.is_dir():
            return RunResult(
                ok=False,
                error_code="invalid_workspace",
                error_type="ValueError",
                error_message=f"workspace_root 不存在或不是目录: {root}",
                duration_ms=(time.perf_counter() - started) * 1000.0,
            )

        imported_modules: tuple[str, ...] | None = None
        if not skip_ast_validation:
            validation = validate_script(script)
            if not validation.ok:
                return RunResult(
                    ok=False,
                    error_code="ast_validation_failed",
                    error_type="ScriptValidationError",
                    error_message=validation.summary,
                    validation_issues=tuple(issue.to_dict() for issue in validation.issues),
                    duration_ms=(time.perf_counter() - started) * 1000.0,
                )
            imported_modules = validation.imported_modules

        effective_config = RunnerConfig(
            timeout_sec=self._config.timeout_sec if timeout_sec is None else timeout_sec,
            memory_limit_mb=self._config.memory_limit_mb if memory_limit_mb is None else memory_limit_mb,
            active_process_limit=self._config.active_process_limit,
            max_ipc_line_bytes=self._config.max_ipc_line_bytes,
            python_executable=self._config.python_executable,
            require_low_integrity=self._config.require_low_integrity,
        )
        effective_timeout = effective_config.clamped_timeout()
        memory_limit_bytes = effective_config.clamped_memory_bytes()

        temp_dir = Path(await asyncio.to_thread(tempfile.mkdtemp, prefix="codemode_run_"))
        process: asyncio.subprocess.Process | None = None
        job = WindowsJobObject(
            memory_limit_bytes=memory_limit_bytes,
            active_process_limit=effective_config.active_process_limit,
            kill_on_close=True,
        )
        child_pid: int | None = None

        try:
            process = await asyncio.create_subprocess_exec(
                effective_config.python_executable,
                "-I",
                "-B",
                "-X",
                "utf8",
                str(BOOTSTRAP_PATH),
                cwd=str(root),
                env=build_minimal_env(temp_dir),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=effective_config.max_ipc_line_bytes,
                **hidden_subprocess_kwargs(),
            )
            child_pid = process.pid

            # Assign to the Windows Job Object BEFORE sending the untrusted script over IPC.
            job.assign_pid(process.pid)

            final_frame = await asyncio.wait_for(
                self._communicate(process, script, rpc_handler, imported_modules=imported_modules),
                timeout=effective_timeout,
            )

            raw_stderr = b""
            if process.stderr is not None:
                raw_stderr = await asyncio.wait_for(process.stderr.read(), timeout=2.0)
            await asyncio.wait_for(process.wait(), timeout=2.0)

            return self._build_result_from_frame(
                final_frame=final_frame,
                raw_stderr=decode_console(raw_stderr),
                exit_code=process.returncode,
                pid=child_pid,
                temp_dir=str(temp_dir),
                duration_ms=(time.perf_counter() - started) * 1000.0,
            )

        except _HardeningError:
            return RunResult(
                ok=False, error_code="isolation_failed", error_type="PermissionError",
                error_message="Required Windows low integrity could not be verified; script was not sent",
                duration_ms=(time.perf_counter() - started) * 1000.0,
                pid=child_pid, temp_dir=str(temp_dir),
            )
        except asyncio.TimeoutError:
            job.terminate(1)
            job.close()
            if process is not None:
                await terminate_process_tree(process)
            return RunResult(
                ok=False,
                error_code="timeout",
                error_type="TimeoutError",
                error_message=f"脚本执行超时（{effective_timeout:.1f}s），已强制终止进程树",
                exit_code=process.returncode if process is not None else None,
                timed_out=True,
                duration_ms=(time.perf_counter() - started) * 1000.0,
                pid=child_pid,
                temp_dir=str(temp_dir),
            )
        finally:
            try:
                if process is not None:
                    if process.stdin is not None and not process.stdin.is_closing():
                        try:
                            process.stdin.close()
                        except OSError:
                            pass
                    if process.returncode is None:
                        job.terminate(1)
                    job.close()
                    if process.returncode is None:
                        try:
                            await asyncio.wait_for(process.wait(), timeout=2.0)
                        except asyncio.TimeoutError:
                            await terminate_process_tree(process)
                    close_subprocess_transport(process)
                else:
                    job.close()
            finally:
                await asyncio.shield(asyncio.to_thread(shutil.rmtree, temp_dir, ignore_errors=True))

    async def _communicate(
        self,
        process: asyncio.subprocess.Process,
        script: str,
        rpc_handler: RpcHandler | None,
        *,
        imported_modules: tuple[str, ...] | None = None,
    ) -> dict[str, Any] | None:
        assert process.stdin is not None  # noqa: S101
        assert process.stdout is not None  # noqa: S101

        if self._config.require_low_integrity:
            try:
                process.stdin.write(b'{"jsonrpc":"2.0","id":0,"method":"require_low_integrity"}\n')
                await process.stdin.drain()
                response = json.loads(await process.stdout.readline())
            except (OSError, ValueError) as exc:
                raise _HardeningError from exc
            if response != {"jsonrpc": "2.0", "id": 0, "result": "low"}:
                raise _HardeningError

        run_params: dict[str, Any] = {"script": script}
        if imported_modules is not None:
            run_params["imported_modules"] = list(imported_modules)
        run_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "run",
            "params": run_params,
        }
        process.stdin.write((json.dumps(run_req, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
        await process.stdin.drain()

        while True:
            raw_line = await process.stdout.readline()
            if not raw_line:
                return None
            try:
                frame = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
            if not isinstance(frame, dict):
                continue

            # Guest -> Host JSON-RPC call
            if "method" in frame:
                req_id = frame.get("id")
                method = str(frame.get("method", ""))
                params = frame.get("params")
                params_dict = params if isinstance(params, dict) else {}
                resp_frame = await self._dispatch_rpc(req_id, method, params_dict, rpc_handler)
                process.stdin.write(
                    (json.dumps(resp_frame, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
                )
                await process.stdin.drain()
                continue

            if frame.get("id") == 1:
                return frame

    async def _dispatch_rpc(
        self,
        req_id: Any,
        method: str,
        params: dict[str, Any],
        rpc_handler: RpcHandler | None,
    ) -> dict[str, Any]:
        if rpc_handler is None:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not available: {method}"},
            }
        try:
            outcome = rpc_handler(method, params)
            if inspect.isawaitable(outcome):
                outcome = await outcome
            return {"jsonrpc": "2.0", "id": req_id, "result": outcome}
        except PermissionError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32003, "message": str(exc)},
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": f"{type(exc).__name__}: {exc}"},
            }

    @staticmethod
    def _build_result_from_frame(
        *,
        final_frame: dict[str, Any] | None,
        raw_stderr: str,
        exit_code: int | None,
        pid: int | None,
        temp_dir: str,
        duration_ms: float,
    ) -> RunResult:
        if final_frame is None:
            is_oom = (exit_code in _WINDOWS_OOM_EXIT_CODES) or ("MemoryError" in raw_stderr)
            return RunResult(
                ok=False,
                stderr=raw_stderr,
                error_code="memory_limit_exceeded" if is_oom else "process_crashed",
                error_type="MemoryError" if is_oom else "ProcessError",
                error_message="子进程因超出内存上限被终止" if is_oom else (raw_stderr.strip() or f"子进程异常退出 (exit_code={exit_code})"),
                exit_code=exit_code,
                duration_ms=duration_ms,
                pid=pid,
                temp_dir=temp_dir,
            )

        if "error" in final_frame and final_frame["error"] is not None:
            err = final_frame["error"]
            msg = err.get("message", "IPC protocol error") if isinstance(err, dict) else str(err)
            return RunResult(
                ok=False,
                stderr=raw_stderr,
                error_code="ipc_error",
                error_type="ProtocolError",
                error_message=msg,
                exit_code=exit_code,
                duration_ms=duration_ms,
                pid=pid,
                temp_dir=temp_dir,
            )

        res = final_frame.get("result")
        if not isinstance(res, dict):
            return RunResult(
                ok=False,
                stderr=raw_stderr,
                error_code="ipc_error",
                error_type="ProtocolError",
                error_message="Guest returned malformed result payload",
                exit_code=exit_code,
                duration_ms=duration_ms,
                pid=pid,
                temp_dir=temp_dir,
            )

        err_obj = res.get("error")
        ok = bool(res.get("ok")) and err_obj is None
        emitted_raw = res.get("emitted")
        emitted: dict[str, Any] = emitted_raw if isinstance(emitted_raw, dict) else {}
        raw_lineno = err_obj.get("lineno") if isinstance(err_obj, dict) else None
        err_lineno = int(raw_lineno) if isinstance(raw_lineno, int) else None
        raw_code_line = err_obj.get("code_line") if isinstance(err_obj, dict) else None
        err_code_line = str(raw_code_line) if isinstance(raw_code_line, str) and raw_code_line else None
        raw_tb = err_obj.get("traceback") if isinstance(err_obj, dict) else None
        err_tb = str(raw_tb) if isinstance(raw_tb, str) and raw_tb else None
        return RunResult(
            ok=ok,
            stdout=str(res.get("stdout", "")),
            stderr=str(res.get("stderr", "")) or raw_stderr,
            emitted=emitted,
            error_code=str(err_obj.get("code")) if isinstance(err_obj, dict) and err_obj.get("code") else None,
            error_type=str(err_obj.get("type")) if isinstance(err_obj, dict) and err_obj.get("type") else None,
            error_message=str(err_obj.get("message")) if isinstance(err_obj, dict) and err_obj.get("message") else None,
            error_lineno=err_lineno,
            error_line=err_code_line,
            error_traceback=err_tb,
            exit_code=exit_code,
            duration_ms=duration_ms,
            stdout_truncated=bool(res.get("stdout_truncated", False)),
            stderr_truncated=bool(res.get("stderr_truncated", False)),
            pid=pid,
            temp_dir=temp_dir,
        )
