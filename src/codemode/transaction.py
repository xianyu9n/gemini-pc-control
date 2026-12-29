"""Run-local write journal for Code Mode. No network, persistent state, or broad cleanup."""
from __future__ import annotations

import hashlib
import os
import secrets
import stat as stat_mod
from dataclasses import dataclass
from pathlib import Path
from threading import RLock
from typing import Any

from ..mcp_server.tools_fs import _atomic_write_text, _encode_normalized_text, _written_sha256
from ..security.sandbox import Sandbox, is_critical_write_target, is_within
from ..security.undo import (
    DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_TOTAL_BYTES,
    StatSignature,
    UndoEntry,
    UndoStore,
    _is_mtime_safe,
    _stat_signature,
)

# Serialize bridge mutations (not guest execution); late worker writes must not
# race rollback after asyncio cancellation. External edits are checked by hash.
WRITE_LOCK = RLock()


@dataclass
class _Change:
    target: Path
    before: bytes | None
    after_hash: str
    undo: UndoEntry
    new_dirs: list[Path]
    after_stat: StatSignature | None = None
    size_after: int | None = None


def _same_image(
    target: Path,
    expected: str | None,
    *,
    expected_stat: StatSignature | None = None,
    expected_size: int | None = None,
) -> bool:
    if expected is None:
        return not os.path.lexists(target)
    try:
        st = target.lstat()
    except OSError:
        return False
    if not stat_mod.S_ISREG(st.st_mode) or stat_mod.S_ISLNK(st.st_mode):
        return False
    if expected_size is not None and st.st_size != expected_size:
        return False
    if (
        expected_stat is not None
        and _stat_signature(st) == expected_stat
        and _is_mtime_safe(st.st_mtime_ns)
    ):
        return True
    with target.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest() == expected


class WriteJournal:
    """Bounded byte-exact preimages independent of the shared UndoStore eviction ring."""

    def __init__(self, sandbox: Sandbox, undo: UndoStore, root: Path) -> None:
        self.root = root
        self.sandbox = sandbox
        self.undo = undo
        self._changes: list[_Change] = []
        self._size = 0
        self._latest: dict[Path, str] = {}
        self.closed = False

    def _validate_path(self, target: Path) -> Path:
        checked = self.sandbox.check_write(str(target))
        if checked != target or not is_within(checked, self.root) or is_critical_write_target(checked):
            raise PermissionError("workspace scope changed")
        return checked

    def _validate(
        self,
        target: Path,
        expected: str | None,
        *,
        expected_stat: StatSignature | None = None,
        expected_size: int | None = None,
    ) -> None:
        checked = self._validate_path(target)
        if not _same_image(
            checked,
            expected,
            expected_stat=expected_stat,
            expected_size=expected_size,
        ):
            raise RuntimeError("concurrent edit; refusing to overwrite")

    def _precheck_target(self, target: Path, expected_size: int | None) -> None:
        checked = self._validate_path(target)
        try:
            st = checked.lstat()
        except OSError as exc:
            raise RuntimeError("concurrent edit; refusing to overwrite") from exc
        if not stat_mod.S_ISREG(st.st_mode) or stat_mod.S_ISLNK(st.st_mode):
            raise RuntimeError("concurrent edit; refusing to overwrite")
        if expected_size is not None and st.st_size != expected_size:
            raise RuntimeError("concurrent edit; refusing to overwrite")

    def write(
        self,
        target: Path,
        before: bytes | None,
        text: str,
        newline: str,
        *,
        preimage_stat: os.stat_result | None = None,
    ) -> str:
        if self.closed:
            raise RuntimeError("transaction already closed")
        size = len(before) if before is not None else 0
        if len(self._changes) >= DEFAULT_MAX_ENTRIES or self._size + size > DEFAULT_MAX_TOTAL_BYTES:
            raise ValueError("transaction snapshot budget exhausted")
        expected = hashlib.sha256(before).hexdigest() if before is not None else None
        if target in self._latest and expected != self._latest[target]:
            raise RuntimeError("concurrent edit since last write")
        self._validate_path(target)
        parents = []
        parent = target.parent
        while parent != self.root and not parent.exists():
            parents.append(parent)
            parent = parent.parent
        payload = _encode_normalized_text(text, newline)
        after_hash = _written_sha256(payload, newline)
        with self.undo.staged_write(
            target,
            tool="run_workspace_script",
            sha256_after=after_hash,
            defer_publish=True,
            preimage_bytes=before,
            preimage_sha256=expected,
            preimage_stat=preimage_stat,
        ) as entry:
            if entry is None or entry.existed != (before is not None) or entry.sha256_before != expected:
                raise RuntimeError("cannot capture a consistent pre-write snapshot")
            _atomic_write_text(
                target,
                payload,
                newline=newline,
                before_replace=lambda: self._validate(target, expected, expected_stat=entry.preimage_stat),
            )
        self._changes.append(
            _Change(
                target,
                before,
                after_hash,
                entry,
                parents,
                after_stat=entry.postimage_stat,
                size_after=entry.size_after,
            )
        )
        self._latest[target] = after_hash
        self._size += size
        return entry.id

    def _restore(self, change: _Change) -> None:
        target = change.target
        if change.before is None:
            self._validate(
                target,
                change.after_hash,
                expected_stat=change.after_stat,
                expected_size=change.size_after,
            )
            target.unlink()
        else:
            self._precheck_target(target, change.size_after)
            tmp = target.with_name(".cm-restore-" + secrets.token_hex(8) + ".tmp")
            with tmp.open("xb") as handle:
                try:
                    handle.write(change.before)
                except OSError:
                    handle.close()
                    tmp.unlink(missing_ok=True)
                    raise
            try:
                self._validate(
                    target,
                    change.after_hash,
                    expected_stat=change.after_stat,
                    expected_size=change.size_after,
                )
                os.replace(tmp, target)
            finally:
                tmp.unlink(missing_ok=True)
        change.undo.restored = True
        for parent in change.new_dirs:
            if self.sandbox.check_write(str(parent)) != parent or not is_within(parent, self.root):
                raise RuntimeError("parent path changed")
            # Never remove a nonempty directory or someone else's later work.
            if parent.exists() and not any(parent.iterdir()):
                parent.rmdir()

    def finish(self, *, rollback: bool) -> dict[str, Any]:
        with WRITE_LOCK, self.undo.serialized():
            if self.closed:
                raise RuntimeError("transaction already closed")
            self.closed = True
            restored: list[str] = []
            failures: list[dict[str, str]] = []
            if rollback:
                blocked: dict[Path, str] = {}
                retry: list[UndoEntry] = []
                for change in reversed(self._changes):
                    try:
                        if change.target in blocked:
                            raise RuntimeError("later edit conflicted; skipped previous image")
                        self._restore(change)
                        restored.append(change.undo.id)
                    except Exception as exc:
                        if not change.undo.restored:
                            # Keep failed preimages in the bounded undo ring. For repeated
                            # writes a newer failure must be resolved before an older one.
                            change.undo.retry_after = blocked.get(change.target)
                            blocked[change.target] = change.undo.id
                            retry.append(change.undo)
                        failures.append({
                            "undo_id": change.undo.id,
                            "path": change.target.relative_to(self.root).as_posix(),
                            "reason": str(exc)[:250],
                        })
                    finally:
                        if change.undo.restored:
                            self.undo.discard(change.undo)
                self.undo.publish(reversed(retry))
            else:
                self.undo.publish(change.undo for change in self._changes)
            self._changes.clear()
            return {
                "status": "rollback_incomplete" if failures else ("rolled_back" if rollback else "committed"),
                "restored_ids": restored, "errors": failures,
            }
