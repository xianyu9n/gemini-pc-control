"""Bounded, transient JSON scratchpad. Isolated by service/client/subject/root."""
from __future__ import annotations

import asyncio
import json
import re
import time
import weakref
from dataclasses import dataclass
from threading import RLock
from typing import Any

MAX_VALUE_BYTES = 1 << 20
MAX_STORE_BYTES = 16 << 20
MAX_KEYS = 1024
DEFAULT_TTL = 600
MAX_TTL = 3600
_Key = tuple[str, str, str, str]


@dataclass(frozen=True)
class _Value:
    raw: bytes
    expires: float


class ScratchStore:
    """A per-service cache. No disk file, child-process state, or shared default user."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._items: dict[_Key, _Value] = {}
        self._alarm: asyncio.TimerHandle | None = None

    def _expire(self) -> None:
        with self._lock:
            self._alarm = None
            self._prune()
            self._schedule()

    def _prune(self) -> None:
        now = time.monotonic()
        self._items = {k: v for k, v in self._items.items() if v.expires > now}

    def _schedule(self) -> None:
        if self._alarm is not None:
            self._alarm.cancel()
            self._alarm = None
        if self._items:
            loop = asyncio.get_running_loop()
            delay = max(0.0, min(v.expires for v in self._items.values()) - time.monotonic())
            self._alarm = loop.call_later(delay, self._expire)

    def read(self, key: _Key) -> _Value | None:
        with self._lock:
            self._prune()
            return self._items.get(key)

    def merge(self, changes: dict[_Key, _Value], *, commit: bool) -> None:
        with self._lock:
            self._prune()
            now = time.monotonic()
            updated = self._items | {k: v for k, v in changes.items() if v.expires > now}
            if len(updated) > MAX_KEYS or sum(len(v.raw) for v in updated.values()) > MAX_STORE_BYTES:
                raise ValueError("scratch store quota exceeded")
            if commit:
                self._items = updated
                self._schedule()


_STORES: weakref.WeakKeyDictionary[object, ScratchStore] = weakref.WeakKeyDictionary()
_LOCK = RLock()


class ScratchSession:
    """Per-run staging; publish only if the whole run succeeds."""

    def __init__(self, service: object, root: str, client_id: str | None, subject: str | None) -> None:
        with _LOCK:
            self._store = _STORES.setdefault(service, ScratchStore())
        self._scope = (root, client_id or "", subject or "")
        self._pending: dict[_Key, _Value] = {}

    def _key(self, name: Any) -> _Key:
        if not self._scope[1] and not self._scope[2]:
            raise PermissionError("scratch requires an authenticated client or subject")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,96}", name):
            raise ValueError("invalid scratch key")
        return (*self._scope, name)

    def save(self, name: Any, value: Any, ttl_sec: Any) -> dict[str, int]:
        key = self._key(name)
        if type(ttl_sec) is not int or not 1 <= ttl_sec <= MAX_TTL:
            raise ValueError(f"ttl_sec must be an integer from 1 to {MAX_TTL}")
        raw = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
        if len(raw) > MAX_VALUE_BYTES:
            raise ValueError("scratch value exceeds 1 MiB")
        now = time.monotonic()
        pending = {k: v for k, v in self._pending.items() if v.expires > now}
        pending[key] = _Value(raw, now + ttl_sec)
        self._store.merge(pending, commit=False)
        self._pending = pending
        return {"bytes": len(raw), "ttl_sec": ttl_sec}

    def load(self, name: Any) -> Any:
        key = self._key(name)
        item = self._pending[key] if key in self._pending else self._store.read(key)
        if item is None or item.expires <= time.monotonic():
            return None
        return json.loads(item.raw)

    def commit(self) -> None:
        if self._pending:
            self._store.merge(self._pending, commit=True)
            self._pending.clear()
