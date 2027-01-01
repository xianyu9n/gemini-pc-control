"""Bounded, transient JSON scratchpad. Isolated by service/client/subject/root."""
from __future__ import annotations

import asyncio
import heapq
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

    def check_quota(
        self,
        pending: dict[_Key, _Value],
        candidate_key: _Key,
        candidate_val: _Value,
        pending_count: int,
        pending_bytes: int,
        now: float,
    ) -> None:
        with self._lock:
            if len(self._items) + pending_count <= MAX_KEYS and self._total_bytes + pending_bytes <= MAX_STORE_BYTES:
                return
            self._prune(now)
            if len(self._items) + pending_count <= MAX_KEYS and self._total_bytes + pending_bytes <= MAX_STORE_BYTES:
                return
            delta_keys = 0
            delta_bytes = 0
            for k, v in pending.items():
                if k == candidate_key or v.expires <= now:
                    continue
                existing = self._items.get(k)
                if existing is None:
                    delta_keys += 1
                    delta_bytes += len(v.raw)
                else:
                    delta_bytes += len(v.raw) - len(existing.raw)
            if candidate_val.expires > now:
                existing = self._items.get(candidate_key)
                if existing is None:
                    delta_keys += 1
                    delta_bytes += len(candidate_val.raw)
                else:
                    delta_bytes += len(candidate_val.raw) - len(existing.raw)
            if len(self._items) + delta_keys > MAX_KEYS or self._total_bytes + delta_bytes > MAX_STORE_BYTES:
                raise ValueError("scratch store quota exceeded")

    def merge(self, changes: dict[_Key, _Value], *, commit: bool) -> None:
        with self._lock:
            now = time.monotonic()
            self._prune(now)
            delta_keys = 0
            delta_bytes = 0
            live_changes: list[tuple[_Key, _Value]] = []
            for k, v in changes.items():
                if v.expires <= now:
                    continue
                live_changes.append((k, v))
                existing = self._items.get(k)
                if existing is None:
                    delta_keys += 1
                    delta_bytes += len(v.raw)
                else:
                    delta_bytes += len(v.raw) - len(existing.raw)
            if len(self._items) + delta_keys > MAX_KEYS or self._total_bytes + delta_bytes > MAX_STORE_BYTES:
                raise ValueError("scratch store quota exceeded")
            if commit:
                for k, v in live_changes:
                    existing = self._items.get(k)
                    if existing is not None:
                        self._total_bytes -= len(existing.raw)
                    self._items[k] = v
                    self._total_bytes += len(v.raw)
                    heapq.heappush(self._expiry_heap, (v.expires, k))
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
            new_pending_count = len(self._pending) + (0 if old_pending is not None else 1)
            new_pending_bytes = (
                self._pending_bytes - (len(old_pending.raw) if old_pending is not None else 0) + len(raw)
            )
            self._store.check_quota(
                self._pending,
                key,
                new_item,
                new_pending_count,
                new_pending_bytes,
                now,
            )
            self._pending[key] = new_item
            self._pending_bytes = new_pending_bytes
            heapq.heappush(self._pending_heap, (new_item.expires, key))
            self._compact_pending_heap()
        return {"bytes": len(raw), "ttl_sec": ttl_sec}

    def load(self, name: Any) -> Any:
        key = self._key(name)
        with self._lock:
            now = time.monotonic()
            item = self._pending.get(key)
            if item is not None:
                if item.expires <= now:
                    del self._pending[key]
                    self._pending_bytes -= len(item.raw)
                    return None
            else:
                item = self._store.read(key)
                if item is None or item.expires <= now:
                    return None
            raw = item.raw
        return json.loads(raw)

    def commit(self) -> None:
        with self._lock:
            if self._pending:
                self._store.merge(self._pending, commit=True)
                self._pending.clear()
                self._pending_bytes = 0
                self._pending_heap.clear()
