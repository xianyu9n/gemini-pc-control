"""Bounded, transient JSON scratchpad. Isolated by service/client/subject/root."""
from __future__ import annotations

import asyncio
import heapq
import itertools
import json
import re
import time
import weakref
from collections.abc import Iterable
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
        self._total_bytes: int = 0
        self._expiry_heap: list[tuple[float, _Key]] = []
        self._alarm: asyncio.TimerHandle | None = None

    def _compact_heap(self) -> None:
        if len(self._expiry_heap) > 2 * len(self._items) + 64:
            self._expiry_heap = [(v.expires, k) for k, v in self._items.items()]
            heapq.heapify(self._expiry_heap)

    def _expire(self) -> None:
        with self._lock:
            self._alarm = None
            self._prune()
            self._schedule()

    def _prune(self, now: float | None = None) -> None:
        if now is None:
            now = time.monotonic()
        while self._expiry_heap and self._expiry_heap[0][0] <= now:
            expires, key = heapq.heappop(self._expiry_heap)
            current = self._items.get(key)
            if current is not None and current.expires == expires:
                del self._items[key]
                self._total_bytes -= len(current.raw)
        self._compact_heap()

    def _schedule(self) -> None:
        if self._alarm is not None:
            self._alarm.cancel()
            self._alarm = None
        while self._expiry_heap:
            expires, key = self._expiry_heap[0]
            current = self._items.get(key)
            if current is not None and current.expires == expires:
                loop = asyncio.get_running_loop()
                delay = max(0.0, expires - time.monotonic())
                self._alarm = loop.call_later(delay, self._expire)
                return
            heapq.heappop(self._expiry_heap)

    def read(self, key: _Key) -> _Value | None:
        with self._lock:
            item = self._items.get(key)
            if item is None:
                return None
            if item.expires <= time.monotonic():
                del self._items[key]
                self._total_bytes -= len(item.raw)
                return None
            return item

    def _check_capacity(self, updates: Iterable[tuple[_Key, _Value]]) -> None:
        """Check exact deltas against the live store under the store lock."""
        count = len(self._items)
        total = self._total_bytes
        for key, value in updates:
            existing = self._items.get(key)
            if existing is None:
                count += 1
            else:
                total -= len(existing.raw)
            total += len(value.raw)
        if count > MAX_KEYS or total > MAX_STORE_BYTES:
            raise ValueError("scratch store quota exceeded")

    def check_quota(
        self,
        pending: dict[_Key, _Value],
        key: _Key,
        candidate: _Value,
        pending_bytes: int,
        now: float,
    ) -> None:
        with self._lock:
            count = len(self._items) + len(pending) + int(key not in pending)
            if count <= MAX_KEYS and self._total_bytes + pending_bytes <= MAX_STORE_BYTES:
                return
            self._prune(now)
            others = ((k, v) for k, v in pending.items() if k != key)
            self._check_capacity(itertools.chain(others, ((key, candidate),)))

    def merge(self, changes: dict[_Key, _Value]) -> None:
        with self._lock:
            now = time.monotonic()
            self._prune(now)
            live = [(k, v) for k, v in changes.items() if v.expires > now]
            # Recheck the quota because another run may have committed since save().
            self._check_capacity(live)
            for key, value in live:
                existing = self._items.get(key)
                if existing is not None:
                    self._total_bytes -= len(existing.raw)
                self._items[key] = value
                self._total_bytes += len(value.raw)
                heapq.heappush(self._expiry_heap, (value.expires, key))
            self._compact_heap()
            self._schedule()


_STORES: weakref.WeakKeyDictionary[object, ScratchStore] = weakref.WeakKeyDictionary()
_LOCK = RLock()


class ScratchSession:
    """Per-run staging; publish only if the whole run succeeds."""

    def __init__(self, service: object, root: str, client_id: str | None, subject: str | None) -> None:
        with _LOCK:
            self._store = _STORES.setdefault(service, ScratchStore())
        self._scope = (root, client_id or "", subject or "")
        self._lock = RLock()
        self._pending: dict[_Key, _Value] = {}
        # Expiry frees the value but must not expose an older committed value in this run.
        self._expired_pending: set[_Key] = set()
        self._pending_bytes: int = 0
        self._pending_heap: list[tuple[float, _Key]] = []

    def _compact_pending_heap(self) -> None:
        if len(self._pending_heap) > 2 * len(self._pending) + 64:
            self._pending_heap = [(v.expires, k) for k, v in self._pending.items()]
            heapq.heapify(self._pending_heap)

    def _prune_pending(self, now: float) -> None:
        while self._pending_heap and self._pending_heap[0][0] <= now:
            expires, key = heapq.heappop(self._pending_heap)
            current = self._pending.get(key)
            if current is not None and current.expires == expires:
                del self._pending[key]
                self._expired_pending.add(key)
                self._pending_bytes -= len(current.raw)
        self._compact_pending_heap()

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
        with self._lock:
            now = time.monotonic()
            self._prune_pending(now)
            new_item = _Value(raw, now + ttl_sec)
            old_pending = self._pending.get(key)
            new_pending_bytes = (
                self._pending_bytes - (len(old_pending.raw) if old_pending is not None else 0) + len(raw)
            )
            self._store.check_quota(self._pending, key, new_item, new_pending_bytes, now)
            self._expired_pending.discard(key)
            self._pending[key] = new_item
            self._pending_bytes = new_pending_bytes
            heapq.heappush(self._pending_heap, (new_item.expires, key))
            self._compact_pending_heap()
        return {"bytes": len(raw), "ttl_sec": ttl_sec}

    def load(self, name: Any) -> Any:
        key = self._key(name)
        with self._lock:
            item = self._pending.get(key)
            if item is None:
                if key in self._expired_pending:
                    return None
                item = self._store.read(key)
                if item is None:
                    return None
            elif item.expires <= (now := time.monotonic()):
                self._prune_pending(now)
                return None
            raw = item.raw
        return json.loads(raw)

    def commit(self) -> None:
        with self._lock:
            if self._pending:
                self._store.merge(self._pending)
                self._pending.clear()
                self._pending_bytes = 0
                self._pending_heap.clear()
            self._expired_pending.clear()
