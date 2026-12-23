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
import stat as stat_mod
import threading
import time
from collections import deque
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .sandbox import Sandbox

logger = logging.getLogger("src.security.undo")

DEFAULT_MAX_ENTRIES = 50
DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024
_COPY_CHUNK_SIZE = 256 * 1024

StatSignature = tuple[int, int, int, int]


def _stat_signature(st: os.stat_result) -> StatSignature:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def _mtime_granularity_ns(mtime_ns: int) -> int:
    """Conservative filesystem timestamp granularity in nanoseconds."""
    if mtime_ns % 1_000_000_000 == 0:
        return 2_000_000_000
    if mtime_ns % 1_000_000 == 0:
        return 20_000_000
    return 20_000_000 if os.name == "nt" else 5_000_000


def _is_mtime_safe(mtime_ns: int, now_ns: int | None = None) -> bool:
    """True only when mtime_ns is strictly older than the FS timestamp granularity window."""
    current = time.time_ns() if now_ns is None else now_ns
    return (current - mtime_ns) >= _mtime_granularity_ns(mtime_ns)


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _copy_and_sha256(src: Path | str, dst: Path | str) -> tuple[str, int, os.stat_result]:
    """Stream-copy src to dst while computing SHA-256 in a single pass, preserving metadata."""
    digest = hashlib.sha256()
    total = 0
    with open(src, "rb") as reader, open(dst, "wb") as writer:
        while True:
            chunk = reader.read(_COPY_CHUNK_SIZE)
            if not chunk:
                break
            writer.write(chunk)
            digest.update(chunk)
            total += len(chunk)
        src_stat = os.fstat(reader.fileno())
    shutil.copystat(src, dst)
    return digest.hexdigest(), total, src_stat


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
    sha256_after: str | None = None
    staged: bool = False
    retry_after: str | None = None
    preimage_stat: StatSignature | None = None

    def matches_preimage(self, target: Path) -> bool:
        if not self.existed:
            return not os.path.lexists(target)
        try:
            st = os.lstat(target)
        except OSError:
            return False
        if not stat_mod.S_ISREG(st.st_mode) or stat_mod.S_ISLNK(st.st_mode):
            return False
        if st.st_size != self.size_bytes:
            return False
        if (
            self.preimage_stat is not None
            and _stat_signature(st) == self.preimage_stat
            and _is_mtime_safe(st.st_mtime_ns)
        ):
            return True
        return _file_sha256(target) == self.sha256_before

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

    def snapshot_before_write(
        self,
        target: Path,
        *,
        tool: str,
        staged: bool = False,
        preimage_bytes: bytes | None = None,
        preimage_sha256: str | None = None,
        preimage_stat: os.stat_result | None = None,
    ) -> UndoEntry | None:
        """Legacy immediate snapshots remain supported. Real tools use staged_write()."""
        entry_id = "undo_" + secrets.token_hex(8)
        now = time.time()
        existed = target.exists() and target.is_file()
        backup_path: str | None = None
        size_bytes = 0
        sha_before: str | None = None
        preimage_sig: StatSignature | None = None

        if existed:
            try:
                st = os.lstat(target)
                is_reg = stat_mod.S_ISREG(st.st_mode)
                size_bytes = st.st_size if is_reg else target.stat().st_size
            except OSError:
                return None
            if size_bytes > self._max_file_bytes:
                return None
            dest = self._dir / (entry_id + ".bak")
            try:
                self._dir.mkdir(parents=True, exist_ok=True)
                if (
                    preimage_bytes is not None
                    and preimage_stat is not None
                    and is_reg
                    and len(preimage_bytes) == st.st_size
                    and _stat_signature(st) == _stat_signature(preimage_stat)
                ):
                    with open(dest, "wb") as writer:
                        writer.write(preimage_bytes)
                    shutil.copystat(target, dest)
                    sha_before = (
                        preimage_sha256
                        if preimage_sha256 is not None
                        else hashlib.sha256(preimage_bytes).hexdigest()
                    )
                    preimage_sig = _stat_signature(st)
                else:
                    sha_before, size_bytes, copied_stat = _copy_and_sha256(target, dest)
                    if size_bytes > self._max_file_bytes:
                        self._unlink_backup(str(dest))
                        return None
                    if is_reg and _stat_signature(st) == _stat_signature(copied_stat):
                        preimage_sig = _stat_signature(copied_stat)
                backup_path = str(dest)
            except OSError as exc:
                self._unlink_backup(str(dest))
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
            staged=True,
            preimage_stat=preimage_sig,
        )
        if not staged:
            self.publish([entry])
        return entry

    @staticmethod
    def _unlink_backup(path: str | None) -> None:
        if path:
            try:
                Path(path).unlink(missing_ok=True)
            except OSError as exc:
                logger.warning("无法清理撤销快照: %s", exc)

    @contextmanager
    def serialized(self) -> Iterator[None]:
        """Serialize an individual write or a rollback with desktop restores."""
        with self._lock:
            yield

    @contextmanager
    def staged_write(
        self,
        target: Path,
        *,
        tool: str,
        sha256_after: str,
        defer_publish: bool = False,
        preimage_bytes: bytes | None = None,
        preimage_sha256: str | None = None,
        preimage_stat: os.stat_result | None = None,
    ) -> Iterator[UndoEntry | None]:
        """Never expose an in-progress write to the undo UI or evict an existing record on failure."""
        with self._lock:
            entry = self.snapshot_before_write(
                target,
                tool=tool,
                staged=True,
                preimage_bytes=preimage_bytes,
                preimage_sha256=preimage_sha256,
                preimage_stat=preimage_stat,
            )
            if entry is not None:
                entry.sha256_after = sha256_after
            try:
                yield entry
            except BaseException:
                if entry is not None:
                    self.discard(entry)
                raise
            if entry is not None and not defer_publish:
                self.publish([entry])

    def publish(self, entries: Iterable[UndoEntry]) -> None:
        with self._lock:
            for entry in entries:
                if not entry.staged or entry.restored:
                    raise RuntimeError("撤销记录已结算")
                entry.staged = False
                self._entries.append(entry)
                self._total_bytes += entry.size_bytes
            self._evict_locked()

    def discard(self, entry: UndoEntry) -> None:
        """Retire an unpublished snapshot, including those superseded by rollback."""
        with self._lock:
            if entry.staged:
                entry.staged = False
                self._unlink_backup(entry.backup_path)

    def _evict_locked(self) -> None:
        while len(self._entries) > self._max_entries or (
            self._total_bytes > self._max_total_bytes and len(self._entries) > 1
        ):
            oldest = self._entries.popleft()
            self._total_bytes = max(0, self._total_bytes - oldest.size_bytes)
            self._unlink_backup(oldest.backup_path)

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
            if entry.restored:
                raise ValueError("该记录已撤销: " + entry_id)
            if entry.retry_after is not None and not any(
                item.id == entry.retry_after and item.restored for item in self._entries
            ):
                raise ValueError("须先恢复同一文件的较新记录: " + entry.retry_after)
            return self._restore_locked(entry, sandbox)

    def _restore_locked(self, entry: UndoEntry, sandbox: Sandbox) -> dict[str, Any]:
        entry_id = entry.id
        target = sandbox.check_write(entry.path)

        def verify_target() -> None:
            if entry.sha256_after is not None and (
                target != Path(entry.path) or sandbox.check_write(entry.path) != target
                or not target.is_file() or target.is_symlink() or _file_sha256(target) != entry.sha256_after
            ):
                raise ValueError("文件在写入后发生变化，拒绝覆盖: " + entry_id)

        verify_target()
        if entry.existed:
            if not entry.backup_path or not Path(entry.backup_path).exists():
                raise FileNotFoundError("备份文件已失效: " + entry_id)
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.parent / (".undo-restore-" + secrets.token_hex(6) + ".tmp")
            try:
                copied_sha, _, _ = _copy_and_sha256(entry.backup_path, tmp)
                if entry.sha256_before is not None and copied_sha != entry.sha256_before:
                    raise ValueError("备份校验失败: " + entry_id)
                verify_target()
                os.replace(tmp, target)
            except Exception:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            action = "restored"
        else:
            if target.exists() and target.is_file():
                verify_target()
                target.unlink()
            action = "deleted_created_file"
        entry.restored = True
        logger.info("已撤销文件修改: %s (%s -> %s)", entry.id, entry.path, action)
        return {"id": entry.id, "path": str(target), "action": action}
