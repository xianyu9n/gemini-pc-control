"""Lightweight automatic undo snapshot store for reversible workspace edits.

Before write_file / edit_file mutates a file inside the workspace, UndoStore
saves a bounded backup copy under data/undo/ (at most 50 entries / 64 MB total,
skipping files > 10 MB) so the owner can roll back edits in one click without
requiring per-edit confirmation prompts.
"""

from __future__ import annotations

import hashlib
import logging
import os
import secrets
import shutil
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .sandbox import Sandbox, SecurityError

logger = logging.getLogger("src.security.undo")

DEFAULT_MAX_ENTRIES = 50
DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


@dataclass
class UndoEntry:
    id: str
    path: str
    tool: str
    existed: bool
    backup_path: str | None
    size_bytes: int
    sha256_before: str | None
    created_at: float
    restored: bool = False

    def public_view(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "path": self.path,
            "tool": self.tool,
            "existed": self.existed,
            "size_bytes": self.size_bytes,
            "created_at": datetime.fromtimestamp(self.created_at, tz=timezone.utc).isoformat(timespec="seconds"),
            "restored": self.restored,
        }


class UndoStore:
    """Thread-safe bounded ring of pre-write file snapshots."""

    def __init__(
        self,
        undo_dir: Path | str,
        *,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._dir = Path(undo_dir).resolve(strict=False)
        self._max_entries = max(1, int(max_entries))
        self._max_total_bytes = max(1024 * 1024, int(max_total_bytes))
        self._max_file_bytes = max(65536, int(max_file_bytes))
        self._entries: deque[UndoEntry] = deque()
        self._total_bytes = 0
        self._lock = threading.RLock()

    def snapshot_before_write(self, target: Path, *, tool: str) -> UndoEntry | None:
        """Capture *target* before modification. Returns None if too large or unreadable."""
        entry_id = "undo_" + secrets.token_hex(8)
        now = time.time()
        existed = target.exists() and target.is_file()
        backup_path: str | None = None
        size_bytes = 0
        sha_before: str | None = None

        if existed:
            try:
                size_bytes = target.stat().st_size
            except OSError:
                return None
            if size_bytes > self._max_file_bytes:
                return None
            try:
                self._dir.mkdir(parents=True, exist_ok=True)
                dest = self._dir / (entry_id + ".bak")
                shutil.copy2(target, dest)
                sha_before = _file_sha256(dest)
                backup_path = str(dest)
            except OSError as exc:
                logger.warning("写入前快照失败 %s: %s", target, exc)
                return None

        entry = UndoEntry(
            id=entry_id,
            path=str(target),
            tool=tool,
            existed=existed,
            backup_path=backup_path,
            size_bytes=size_bytes,
            sha256_before=sha_before,
            created_at=now,
        )
        with self._lock:
            self._entries.append(entry)
            self._total_bytes += size_bytes
            self._evict_locked()
        return entry

    def _evict_locked(self) -> None:
        while len(self._entries) > self._max_entries or (
            self._total_bytes > self._max_total_bytes and len(self._entries) > 1
        ):
            oldest = self._entries.popleft()
            self._total_bytes = max(0, self._total_bytes - oldest.size_bytes)
            if oldest.backup_path:
                try:
                    Path(oldest.backup_path).unlink(missing_ok=True)
                except OSError:
                    pass

    def list_entries(self, limit: int = 30) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), self._max_entries))
        with self._lock:
            items = list(self._entries)[-limit:]
        return [item.public_view() for item in reversed(items)]

    def restore(self, entry_id: str, sandbox: Sandbox) -> dict[str, Any]:
        with self._lock:
            entry = next((item for item in self._entries if item.id == entry_id), None)
        if entry is None:
            raise KeyError("撤销记录不存在: " + entry_id)
        target = sandbox.check_write(entry.path)
        if entry.existed:
            if not entry.backup_path or not Path(entry.backup_path).exists():
                raise FileNotFoundError("备份文件已失效: " + entry_id)
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.parent / (".undo-restore-" + secrets.token_hex(6) + ".tmp")
            try:
                shutil.copy2(entry.backup_path, tmp)
                os.replace(tmp, target)
            except OSError:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            action = "restored"
        else:
            if target.exists() and target.is_file():
                target.unlink()
            action = "deleted_created_file"
        with self._lock:
            entry.restored = True
        logger.info("已撤销文件修改: %s (%s -> %s)", entry.id, entry.path, action)
        return {"id": entry.id, "path": str(target), "action": action}
