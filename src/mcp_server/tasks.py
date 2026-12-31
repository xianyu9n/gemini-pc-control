"""Asynchronous background tasks with a 500-line ring buffer per task.

Commands start hidden (CREATE_NO_WINDOW) and are stopped with taskkill /F /T so
no orphan child processes survive a panel stop or a window close.
Hardening & reliability:
* Reads stdout in fixed 8 KB chunks with manual line splitting and per-line
  truncation (avoids asyncio StreamReader.readline() 64 KB ValueError deadlock).
* Enforces max concurrent running tasks and bounded finished-task retention.
"""

from __future__ import annotations

import asyncio
import logging
import subprocess
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Sequence

from mcp.server.mcpserver.exceptions import ToolError

from ..codemode.job_object import WindowsJobObject
from .proc import (
    attach_cleanup_job,
    close_subprocess_transport,
    decode_console,
    hidden_subprocess_kwargs,
    sanitized_subprocess_env,
    spawn_hidden_subprocess,
    taskkill_executable,
    terminate_process_tree,
    truncate_text,
)

logger = logging.getLogger("src.mcp.tasks")

MAX_RING_LINES = 500
MAX_TAIL_CHARS = 120_000
MAX_LINE_BYTES = 16384
MAX_CONCURRENT_TASKS = 16
MAX_STORED_TASKS = 50


def _now_iso_from(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="seconds")


def _decode_line(entry: tuple[bytes, bool]) -> str:
    raw, truncated = entry
    text = decode_console(raw, truncated=truncated).rstrip("\r")
    return text + "…[行过长已截断]" if truncated else text


def _decode_tail(lines: list[tuple[bytes, bool]]) -> tuple[str, bool]:
    # Once both visible halves are full, the joining newline guarantees
    # truncation, and none of the remaining middle lines can affect the result.
    head: list[str] = []
    tail: list[str] = []
    head_limit = MAX_TAIL_CHARS // 2
    head_chars = tail_chars = -1  # no separator before the first line
    while len(head) < len(lines) and head_chars < head_limit:
        line = _decode_line(lines[len(head)])
        head.append(line)
        head_chars += 1 + len(line)
    while len(head) + len(tail) < len(lines) and tail_chars < MAX_TAIL_CHARS - head_limit:
        line = _decode_line(lines[-1 - len(tail)])
        tail.append(line)
        tail_chars += 1 + len(line)
    head.extend(reversed(tail))
    return truncate_text("\n".join(head), MAX_TAIL_CHARS)


@dataclass
class TaskRecord:
    id: str
    command: str
    shell: str
    cwd: str | None
    process: asyncio.subprocess.Process = field(repr=False)
    started_at: float = field(default_factory=time.time)
    status: str = "running"
    exit_code: int | None = None
    finished_at: float | None = None
    lines: deque[tuple[bytes, bool]] = field(
        default_factory=lambda: deque(maxlen=MAX_RING_LINES), repr=False
    )
    dropped_lines: int = 0
    _output_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False, compare=False)
    reader_task: asyncio.Task | None = field(default=None, repr=False)
    waiter_task: asyncio.Task | None = field(default=None, repr=False)
    job: WindowsJobObject | None = field(default=None, repr=False)

    def release_job(self, *, terminate: bool = False) -> None:
        if self.job is not None:
            job = self.job
            self.job = None
            if terminate:
                job.terminate(1)
            job.close()

    def append_line(self, line: bytes, truncated: bool = False) -> None:
        with self._output_lock:
            if len(self.lines) == MAX_RING_LINES:
                self.dropped_lines += 1
            self.lines.append((line, truncated))

    def summary(self) -> dict[str, Any]:
        return {
            "task_id": self.id,
            "status": self.status,
            "command": self.command,
            "shell": self.shell,
            "cwd": self.cwd,
            "pid": self.process.pid,
            "exit_code": self.exit_code,
            "started_at": _now_iso_from(self.started_at),
            "finished_at": _now_iso_from(self.finished_at),
            "duration_sec": round((self.finished_at or time.time()) - self.started_at, 2),
            "output_lines": len(self.lines),
            "dropped_lines": self.dropped_lines,
        }

    def detail(self, tail_lines: int = 80) -> dict[str, Any]:
        # Snapshot counters and immutable lines together. Decode outside the
        # lock so a slow reader cannot block the subprocess output pump.
        with self._output_lock:
            payload = self.summary()
            raw_tail = list(self.lines)[-max(1, tail_lines):]
        payload["tail"], payload["tail_truncated"] = _decode_tail(raw_tail)
        return payload


class BackgroundTaskManager:
    def __init__(
        self,
        *,
        max_concurrent: int = MAX_CONCURRENT_TASKS,
        max_stored: int = MAX_STORED_TASKS,
    ) -> None:
        self._tasks: dict[str, TaskRecord] = {}
        self._lock = asyncio.Lock()
        self._max_concurrent = max(1, int(max_concurrent))
        self._max_stored = max(self._max_concurrent, int(max_stored))

    # -- lifecycle ---------------------------------------------------------
    async def start(self, *, command: str, shell: str, cwd: str | None, argv: list[str]) -> TaskRecord:
        async with self._lock:
            if self.running_count() >= self._max_concurrent:
                raise ToolError(f"并发后台任务已达上限 ({self._max_concurrent})，请先停止部分任务")
            self._evict_finished_locked()

        process = await asyncio.create_subprocess_exec(
            *argv,
            cwd=cwd,
            env=sanitized_subprocess_env(),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            **hidden_subprocess_kwargs(),
        )
        record = TaskRecord(
            id=uuid.uuid4().hex[:12],
            command=command,
            shell=shell,
            cwd=cwd,
            process=process,
            job=attach_cleanup_job(process.pid),
        )
        async with self._lock:
            self._tasks[record.id] = record
            self._evict_finished_locked()
        record.reader_task = asyncio.create_task(self._read_output(record), name="task-reader-" + record.id)
        record.waiter_task = asyncio.create_task(self._wait(record), name="task-wait-" + record.id)
        logger.info("后台任务已启动 %s (%s) pid=%s", record.id, shell, process.pid)
        return record

    def _evict_finished_locked(self) -> None:
        if len(self._tasks) < self._max_stored:
            return
        finished = [
            (rec.finished_at or rec.started_at, key)
            for key, rec in self._tasks.items()
            if rec.status != "running"
        ]
        finished.sort()
        while len(self._tasks) >= self._max_stored and finished:
            _, key = finished.pop(0)
            self._tasks.pop(key, None)

    async def _read_output(self, record: TaskRecord) -> None:
        """Read stdout in bounded chunks so lines > 64 KB never raise ValueError or deadlock."""
        stream = record.process.stdout
        if stream is None:  # pragma: no cover
            return
        buf = bytearray()
        line_truncated = False
        while True:
            try:
                chunk = await stream.read(8192)
            except (ValueError, OSError):  # pragma: no cover - closed stream
                break
            if not chunk:
                break
            start = 0
            while True:
                nl = chunk.find(b"\n", start)
                if nl == -1:
                    rem = chunk[start:]
                    if not line_truncated:
                        space = MAX_LINE_BYTES - len(buf)
                        if len(rem) <= space:
                            buf.extend(rem)
                        else:
                            if space > 0:
                                buf.extend(rem[:space])
                            line_truncated = True
                    break
                piece = chunk[start:nl]
                if not buf and not line_truncated:
                    if len(piece) <= MAX_LINE_BYTES:
                        record.append_line(piece, False)
                    else:
                        record.append_line(piece[:MAX_LINE_BYTES], True)
                    start = nl + 1
                    continue
                if not line_truncated:
                    space = MAX_LINE_BYTES - len(buf)
                    if len(piece) <= space:
                        buf.extend(piece)
                    else:
                        if space > 0:
                            buf.extend(piece[:space])
                        line_truncated = True
                record.append_line(bytes(buf), line_truncated)
                buf.clear()
                line_truncated = False
                start = nl + 1
        if buf:
            record.append_line(bytes(buf), line_truncated)

    async def _wait(self, record: TaskRecord) -> None:
        code = await record.process.wait()
        record.exit_code = code
        record.finished_at = time.time()
        if record.status == "running":
            record.status = "exited" if code == 0 else "failed"
        if record.reader_task is not None:
            try:
                await asyncio.wait_for(record.reader_task, 3)
            except (asyncio.TimeoutError, asyncio.CancelledError):  # pragma: no cover
                pass
        record.release_job(terminate=False)
        close_subprocess_transport(record.process)
        logger.info("后台任务结束 %s status=%s exit=%s", record.id, record.status, code)

    # -- queries -----------------------------------------------------------
    def list(self) -> list[dict[str, Any]]:
        return [record.summary() for record in self._tasks.values()]

    def get(self, task_id: str) -> TaskRecord | None:
        return self._tasks.get(task_id)

    def status(self, task_id: str, tail_lines: int = 80) -> dict[str, Any]:
        record = self._tasks.get(task_id)
        if record is None:
            raise ToolError("后台任务不存在: " + task_id)
        return record.detail(tail_lines)

    def running_count(self) -> int:
        return sum(1 for record in self._tasks.values() if record.status == "running")

    # -- stopping ----------------------------------------------------------
    @staticmethod
    async def _cancel_tasks(records: Sequence["TaskRecord"]) -> None:
        pending: list[asyncio.Task] = []
        for record in records:
            for attribute in ("reader_task", "waiter_task"):
                task = getattr(record, attribute)
                if task is not None:
                    if not task.done():
                        task.cancel()
                    pending.append(task)
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        for record in records:
            if record.process.returncode is not None:
                close_subprocess_transport(record.process)

    async def stop(self, task_id: str) -> dict[str, Any]:
        record = self._tasks.get(task_id)
        if record is None:
            raise ToolError("后台任务不存在: " + task_id)
        if record.process.returncode is not None:
            return record.summary()
        record.status = "stopped"
        record.release_job(terminate=True)
        await terminate_process_tree(record.process)
        record.exit_code = record.process.returncode
        record.finished_at = time.time()
        await self._cancel_tasks([record])
        logger.info("后台任务已停止 %s", task_id)
        return record.summary()

    async def stop_all(self) -> int:
        records = list(self._tasks.values())
        active = [record for record in records if record.process.returncode is None]

        async def _stop_one(record: TaskRecord) -> None:
            record.status = "stopped"
            try:
                record.release_job(terminate=True)
                await terminate_process_tree(record.process)
            finally:
                record.exit_code = record.process.returncode
                record.finished_at = time.time()

        if active:
            results = await asyncio.gather(*(_stop_one(record) for record in active), return_exceptions=True)
            for record, result in zip(active, results, strict=True):
                if isinstance(result, BaseException):
                    logger.warning("停止后台任务 %s 失败: %s", record.id, result, exc_info=result)
        await self._cancel_tasks(records)
        return len(active)

    def kill_all_sync(self) -> int:
        """Best-effort synchronous kill used during window close / shutdown."""
        killed = 0
        tk = taskkill_executable()
        killers: list[subprocess.Popen[Any]] = []
        for record in self._tasks.values():
            if record.process.returncode is None:
                record.release_job(terminate=True)
                record.status = "stopped"
                killed += 1
                try:
                    killers.append(
                        spawn_hidden_subprocess(
                            [tk, "/F", "/T", "/PID", str(record.process.pid)],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        )
                    )
                except Exception:  # pragma: no cover - best effort  # noqa: S110
                    pass
        if killers:
            deadline = time.monotonic() + 5.0
            for killer in killers:
                remaining = max(0.0, deadline - time.monotonic())
                try:
                    killer.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    try:
                        killer.terminate()
                    except Exception:  # pragma: no cover - best effort  # noqa: S110
                        pass
                except Exception:  # pragma: no cover - best effort  # noqa: S110
                    pass
        return killed
