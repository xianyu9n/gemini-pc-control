"""JSONL audit log with a live subscription feed for the desktop panel."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

logger = logging.getLogger("src.security.audit")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class AuditLog:
    """Append-only JSONL writer; every write is also pushed to subscribers."""

    def __init__(self, path: Path | str, *, max_tail: int = 500) -> None:
        self._path = Path(path).resolve(strict=False)
        self._lock = threading.RLock()
        self._listeners: list[Callable[[dict[str, Any]], None]] = []
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.touch(exist_ok=True)
        self._max_tail = max_tail

    @property
    def path(self) -> Path:
        return self._path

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
            "detail": dict(detail) if detail else None,
        }
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            with open(self._path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        for listener in list(self._listeners):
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
        if not self._path.exists():
            return []
        with self._lock:
            lines = self._path.read_text(encoding="utf-8").splitlines()
        entries: list[dict[str, Any]] = []
        for line in lines[-limit:]:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return entries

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
