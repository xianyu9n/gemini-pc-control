"""Asynchronous background tasks with a 500-line ring buffer per task.

Commands start hidden (CREATE_NO_WINDOW) and are stopped with taskkill /F /T so
no orphan child processes survive a panel stop or a window close.
"""

from __future__ import annotations

import asyncio
import logging
import subprocess
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from mcp.server.mcpserver.exceptions import ToolError

from .proc import (
    close_subprocess_transport,
    decode_console,
    hidden_subprocess_kwargs,
    sanitized_subprocess_env,
    spawn_hidden_subprocess,
    terminate_process_tree,
    truncate_text,
)

logger = logging.getLogger("src.mcp.tasks")

MAX_RING_LINES = 500
MAX_TAIL_CHARS = 120_000


def _now_iso_from(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="seconds")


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
    lines: deque[str] = field(default_factory=lambda: deque(maxlen=MAX_RING_LINES), repr=False)
    dropped_lines: int = 0
    reader_task: asyncio.Task | None = field(default=None, repr=False)
    waiter_task: asyncio.Task | None = field(default=None, repr=False)

    def append_line(self, line: str) -> None:
        if len(self.lines) == MAX_RING_LINES:
            self.dropped_lines += 1
        self.lines.append(line)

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
        payload = self.summary()
        tail = "\n".join(list(self.lines)[-max(1, tail_lines):])
        tail, truncated = truncate_text(tail, MAX_TAIL_CHARS)
        payload["tail"] = tail
        payload["tail_truncated"] = truncated
        return payload


class BackgroundTaskManager:
    def __init__(self) -> None:
        self._tasks: dict[str, TaskRecord] = {}
        self._lock = asyncio.Lock()

    # -- lifecycle ---------------------------------------------------------
    async def start(self, *, command: str, shell: str, cwd: str | None, argv: list[str]) -> TaskRecord:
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
        )
        async with self._lock:
            self._tasks[record.id] = record
        record.reader_task = asyncio.create_task(self._read_output(record), name="task-reader-" + record.id)
        record.waiter_task = asyncio.create_task(self._wait(record), name="task-wait-" + record.id)
        logger.info("后台任务已启动 %s (%s) pid=%s", record.id, shell, process.pid)
        return record

    async def _read_output(self, record: TaskRecord) -> None:
        stream = record.process.stdout
        if stream is None:  # pragma: no cover
            return
        while True:
            try:
                raw = await stream.readline()
            except (ValueError, OSError):  # pragma: no cover - closed stream
                break
            if not raw:
                break
            record.append_line(decode_console(raw).rstrip("\r\n"))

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
    async def _cancel_tasks(records: list["TaskRecord"]) -> None:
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
        await terminate_process_tree(record.process)
        record.exit_code = record.process.returncode
        record.finished_at = time.time()
        await self._cancel_tasks([record])
        logger.info("后台任务已停止 %s", task_id)
        return record.summary()

    async def stop_all(self) -> int:
        stopped = 0
        records = list(self._tasks.values())
        for record in records:
            if record.process.returncode is None:
                record.status = "stopped"
                await terminate_process_tree(record.process)
                record.exit_code = record.process.returncode
                record.finished_at = time.time()
                stopped += 1
        await self._cancel_tasks(records)
        return stopped

    def kill_all_sync(self) -> int:
        """Best-effort synchronous kill used during window close / shutdown."""
        killed = 0
        for record in self._tasks.values():
            if record.process.returncode is None:
                try:
                    spawn_hidden_subprocess(
                        ["taskkill", "/F", "/T", "/PID", str(record.process.pid)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    ).wait(timeout=5)
                except Exception:  # pragma: no cover - best effort
                    pass
                record.status = "stopped"
                killed += 1
        return killed
