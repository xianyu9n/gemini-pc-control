"""Shared helpers and dependency container for the MCP tool modules."""

from __future__ import annotations

import bisect
import json
import os
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from mcp.server.mcpserver import Audio, Image
from mcp.types import AudioContent, EmbeddedResource, ImageContent, ResourceLink, TextContent

from ..config import Settings, StateStore
from ..security.approval import ApprovalQueue
from ..security.audit import AuditLog
from ..security.gate import ToolGuard
from ..security.sandbox import Sandbox
from ..security.undo import UndoStore
from .proc import (
    CREATE_NO_WINDOW,
    GIT_BASH_PATH,
    MAX_OUTPUT_CHARS,
    TIMEOUT_DEFAULT,
    TIMEOUT_MAX,
    ProcessResult,
    bash_executable,
    clamp_timeout,
    decode_console,
    hidden_subprocess_kwargs,
    pwsh_executable,
    run_process,
    spawn_hidden_subprocess,
    terminate_process_tree,
    truncate_text,
)
from .tasks import BackgroundTaskManager

if TYPE_CHECKING:
    from .tools_system import SystemStatusCache

__all__ = [
    "CREATE_NO_WINDOW",
    "FileHashCache",
    "GIT_BASH_PATH",
    "MAX_OUTPUT_CHARS",
    "StatSignature",
    "TIMEOUT_DEFAULT",
    "TIMEOUT_MAX",
    "TextLineIndex",
    "TextLineIndexCache",
    "ProcessResult",
    "ToolDeps",
    "bash_executable",
    "clamp_timeout",
    "compact_json_text",
    "compact_tool_result",
    "decode_console",
    "hidden_subprocess_kwargs",
    "pwsh_executable",
    "run_process",
    "spawn_hidden_subprocess",
    "stat_signature",
    "terminate_process_tree",
    "truncate_text",
]


StatSignature = tuple[int, int, int, int]

_CONTENT_BLOCK_TYPES = (
    TextContent,
    ImageContent,
    AudioContent,
    ResourceLink,
    EmbeddedResource,
    Image,
    Audio,
)


def compact_json_text(payload: Any) -> TextContent:
    """Serialize *payload* as compact UTF-8 JSON inside a single MCP TextContent block."""
    return TextContent(
        type="text",
        text=json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str),
    )


def compact_tool_result(result: Any) -> Any:
    """Pass content blocks/lists through unchanged and serialize JSON payloads compactly."""
    if isinstance(result, _CONTENT_BLOCK_TYPES):
        return result
    if isinstance(result, (list, tuple)) and result and all(isinstance(item, _CONTENT_BLOCK_TYPES) for item in result):
        return result
    return compact_json_text(result)


def stat_signature(st: os.stat_result) -> StatSignature:
    """Return a stat-based cache validation signature (st_dev, st_ino, st_size, st_mtime_ns)."""
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


class IncrementalHash(Protocol):
    """Minimal protocol satisfied by hashlib SHA-256 hash objects."""

    def copy(self) -> IncrementalHash: ...
    def update(self, data: bytes, /) -> None: ...
    def hexdigest(self) -> str: ...


class FileHashCache:
    """Bounded, thread-safe stat-validated cache for whole-file digests and incremental append hashers."""

    def __init__(self, max_read_entries: int = 64, max_write_entries: int = 16) -> None:
        self._max_read_entries = max(1, int(max_read_entries))
        self._max_write_entries = max(1, int(max_write_entries))
        self._lock = threading.Lock()
        self._read_digests: OrderedDict[str, tuple[StatSignature, str]] = OrderedDict()
        self._write_hashers: OrderedDict[str, tuple[StatSignature, IncrementalHash]] = OrderedDict()

    @staticmethod
    def _key(path: Path) -> str:
        return os.path.normcase(str(path))

    def get_read_digest(self, path: Path, sig: StatSignature) -> str | None:
        key = self._key(path)
        with self._lock:
            entry = self._read_digests.get(key)
            if entry is None:
                return None
            if entry[0] != sig:
                del self._read_digests[key]
                return None
            self._read_digests.move_to_end(key)
            return entry[1]

    def put_read_digest(self, path: Path, sig: StatSignature, digest: str) -> None:
        key = self._key(path)
        with self._lock:
            self._read_digests[key] = (sig, digest)
            self._read_digests.move_to_end(key)
            while len(self._read_digests) > self._max_read_entries:
                self._read_digests.popitem(last=False)

    def get_write_hasher(self, path: Path, sig: StatSignature) -> IncrementalHash | None:
        key = self._key(path)
        with self._lock:
            entry = self._write_hashers.get(key)
            if entry is None:
                return None
            if entry[0] != sig:
                del self._write_hashers[key]
                return None
            self._write_hashers.move_to_end(key)
            return entry[1].copy()

    def put_write_hasher(self, path: Path, sig: StatSignature, hasher: IncrementalHash) -> None:
        key = self._key(path)
        cloned = hasher.copy()
        with self._lock:
            self._write_hashers[key] = (sig, cloned)
            self._write_hashers.move_to_end(key)
            while len(self._write_hashers) > self._max_write_entries:
                self._write_hashers.popitem(last=False)

    def invalidate(self, path: Path) -> None:
        key = self._key(path)
        with self._lock:
            self._read_digests.pop(key, None)
            self._write_hashers.pop(key, None)


@dataclass(frozen=True, slots=True)
class TextLineIndex:
    """Immutable stat-validated sparse line-offset index for a text file."""

    sig: StatSignature
    total_lines: int
    checkpoints: tuple[tuple[int, int], ...]

    def nearest_checkpoint(self, line_number: int) -> tuple[int, int]:
        """Return the (line_number, byte_offset) checkpoint with largest line <= *line_number*."""
        if not self.checkpoints:
            return (1, 0)
        idx = bisect.bisect_right(self.checkpoints, line_number, key=lambda cp: cp[0])
        if idx <= 0:
            return self.checkpoints[0]
        return self.checkpoints[idx - 1]


class TextLineIndexCache:
    """Bounded, thread-safe stat-validated LRU cache for sparse text line-offset indexes."""

    def __init__(self, max_entries: int = 64) -> None:
        self._max_entries = max(1, int(max_entries))
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, TextLineIndex] = OrderedDict()

    @staticmethod
    def _key(path: Path) -> str:
        return os.path.normcase(str(path))

    def get(self, path: Path, sig: StatSignature) -> TextLineIndex | None:
        key = self._key(path)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if entry.sig != sig:
                del self._entries[key]
                return None
            self._entries.move_to_end(key)
            return entry

    def put(self, path: Path, index: TextLineIndex) -> None:
        key = self._key(path)
        with self._lock:
            self._entries[key] = index
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def invalidate(self, path: Path) -> None:
        key = self._key(path)
        with self._lock:
            self._entries.pop(key, None)


@dataclass
class ToolDeps:
    """Everything a tool module needs, shared for the process lifetime."""

    settings: Settings
    state: StateStore
    sandbox: Sandbox
    audit: AuditLog
    approvals: ApprovalQueue
    tasks: BackgroundTaskManager
    guard: ToolGuard
    undo: UndoStore
    hash_cache: FileHashCache = field(default_factory=FileHashCache)
    line_index_cache: TextLineIndexCache = field(default_factory=TextLineIndexCache)
    system_status_cache: SystemStatusCache | None = None

    @classmethod
    def build(cls, settings: Settings, state: StateStore) -> "ToolDeps":
        from .tools_system import SystemStatusCache

        sandbox = Sandbox(settings, state)
        audit = AuditLog(settings.data_dir / "audit.jsonl")
        approvals = ApprovalQueue(
            proposal_ttl_seconds=settings.proposal_ttl_seconds,
            state_store=state,
        )
        tasks = BackgroundTaskManager()
        guard = ToolGuard(settings, state, audit=audit, approvals=approvals)
        undo = UndoStore(settings.data_dir / "undo")
        return cls(
            settings=settings,
            state=state,
            sandbox=sandbox,
            audit=audit,
            approvals=approvals,
            tasks=tasks,
            guard=guard,
            undo=undo,
            hash_cache=FileHashCache(),
            line_index_cache=TextLineIndexCache(),
            system_status_cache=SystemStatusCache(),
        )
