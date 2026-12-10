"""JSONL audit log with O(1) in-memory ring tail, rotation, and live subscription feed."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

logger = logging.getLogger("src.security.audit")

DEFAULT_MAX_LOG_BYTES = 10 * 1024 * 1024  # 10 MB
DEFAULT_BACKUP_COUNT = 5
_TAIL_READ_CHUNK = 65536


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _read_tail_lines(path: Path, max_lines: int) -> list[str]:
    """Read at most *max_lines* from the end of *path* without loading the entire file."""
    if not path.exists():
        return []
    try:
        size = path.stat().st_size
    except OSError:
        return []
    if size == 0:
        return []
    chunks: list[bytes] = []
    newline_count = 0
    pos = size
    try:
        with open(path, "rb") as handle:
            while pos > 0 and newline_count <= max_lines:
                read_len = min(_TAIL_READ_CHUNK, pos)
                pos -= read_len
                handle.seek(pos)
                data = handle.read(read_len)
                chunks.append(data)
                newline_count += data.count(b"\n")
    except OSError:
        return []
    raw = b"".join(reversed(chunks)).decode("utf-8", errors="replace")
    lines = raw.splitlines()
    return lines[-max_lines:]


class AuditLog:
    """Append-only JSONL writer with size rotation and O(1) in-memory tail cache."""

    def __init__(
        self,
        path: Path | str,
        *,
        max_tail: int = 500,
        max_bytes: int = DEFAULT_MAX_LOG_BYTES,
        backup_count: int = DEFAULT_BACKUP_COUNT,
    ) -> None:
        self._path = Path(path).resolve(strict=False)
        self._lock = threading.RLock()
        self._listeners: list[Callable[[dict[str, Any]], None]] = []
        self._max_tail = max(1, int(max_tail))
        self._max_bytes = max(4096, int(max_bytes))
        self._backup_count = max(1, int(backup_count))
        self._ring: deque[dict[str, Any]] = deque(maxlen=self._max_tail)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.touch(exist_ok=True)
        self._seed_ring()

    def _seed_ring(self) -> None:
        for line in _read_tail_lines(self._path, self._max_tail):
            text = line.strip()
            if not text:
                continue
            try:
                entry = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(entry, dict):
                self._ring.append(entry)

    @property
    def path(self) -> Path:
        return self._path

    def _rotate_if_needed_locked(self, incoming_bytes: int) -> None:
        try:
            current_size = self._path.stat().st_size
        except OSError:
            return
        if current_size + incoming_bytes <= self._max_bytes:
            return
        for idx in range(self._backup_count, 0, -1):
            src = self._path if idx == 1 else self._path.with_name(f"{self._path.name}.{idx - 1}")
            dst = self._path.with_name(f"{self._path.name}.{idx}")
            if src.exists():
                try:
                    os.replace(src, dst)
                except OSError:
                    pass

    # -- writes ------------------------------------------------------------
    def record(
        self,
        event: str,
        *,
        tool: str | None = None,
        ok: bool | None = None,
        error: str | None = None,
        duration_ms: float | None = None,
        client_id: str | None = None,
        subject: str | None = None,
        arguments: Mapping[str, Any] | None = None,
        approval: str | None = None,
        action_category: str | None = None,
        action_summary: str | None = None,
        detail: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "ts": _now_iso(),
            "event": event,
            "tool": tool,
            "ok": ok,
            "error": error,
            "duration_ms": round(duration_ms, 1) if duration_ms is not None else None,
            "client_id": client_id,
            "subject": subject,
            "arguments": dict(arguments) if arguments else None,
            "approval": approval,
            "action_category": action_category,
            "action_summary": action_summary,
            "detail": dict(detail) if detail else None,
        }
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
        encoded = line.encode("utf-8")
        with self._lock:
            self._rotate_if_needed_locked(len(encoded))
            with open(self._path, "ab") as handle:
                handle.write(encoded)
            self._ring.append(entry)
            listeners = list(self._listeners)
        for listener in listeners:
            try:
                listener(entry)
            except Exception:  # pragma: no cover - UI listener failure
                logger.exception("审计日志监听器执行失败")
        return entry

    def tool_call(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return self.record("tool_call", *args, **kwargs)

    def approval(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return self.record("approval", *args, **kwargs)

    # -- reads -------------------------------------------------------------
    def tail(self, limit: int = 200) -> list[dict[str, Any]]:
        limit = max(1, min(limit, self._max_tail))
        with self._lock:
            if not self._ring:
                return []
            return list(self._ring)[-limit:]

    def size_bytes(self) -> int:
        try:
            return os.path.getsize(self._path)
        except OSError:
            return 0

    def subscribe(self, listener: Callable[[dict[str, Any]], None]) -> Callable[[], None]:
        with self._lock:
            self._listeners.append(listener)

        def unsubscribe() -> None:
            with self._lock:
                if listener in self._listeners:
                    self._listeners.remove(listener)

        return unsubscribe


def elapsed_ms(started: float) -> float:
    return (time.perf_counter() - started) * 1000.0
