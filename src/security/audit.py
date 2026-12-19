"""JSONL audit log with O(1) in-memory ring tail, rotation, and live subscription feed."""

from __future__ import annotations

import json
import logging
import math
import os
import re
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

ESTIMATOR_VERSION = "cjk_json_heuristic_v1"
CODEMODE_TOOLS = frozenset({"run_workspace_script", "run_readonly_workspace_script"})

_CJK_RE = re.compile(r"[\u3000-\u303f\u3400-\u4dbf\u4e00-\u9fff\uff00-\uffef]")
_JSON_PUNCT_RE = re.compile(r'[\{\}\[\]":,]')


def estimate_tokens(text: str) -> int:
    """Deterministic, offline CJK+JSON-aware token estimate (aligned with benchmarks/harness.py)."""
    if not text:
        return 0
    cjk_chars = len(_CJK_RE.findall(text))
    punct_chars = len(_JSON_PUNCT_RE.findall(text))
    other_chars = len(text) - cjk_chars - punct_chars
    return max(1, int(math.ceil(cjk_chars * 0.72 + punct_chars * 0.35 + other_chars * 0.25)))


def measure_payload(payload: Any) -> tuple[int, int, int]:
    """Return (utf8_bytes, chars, est_tokens) for a tool request or response payload."""
    if payload is None:
        return 0, 0, 0
    if isinstance(payload, str):
        if not payload:
            return 0, 0, 0
        return len(payload.encode("utf-8")), len(payload), estimate_tokens(payload)
    if isinstance(payload, (bytes, bytearray)):
        size = len(payload)
        return size, 0, max(1, math.ceil(size / 4)) if size else 0
    # Handle MCP Image or similar binary wrapper objects without serializing raw bytes into JSON.
    raw_data = getattr(payload, "data", None)
    if isinstance(raw_data, (bytes, bytearray)) and not isinstance(payload, Mapping):
        size = len(raw_data)
        return size, 0, max(1, math.ceil(size / 4)) if size else 0
    # Handle mixed MCP content block lists such as [Image(...), TextContent(...)].
    if isinstance(payload, (list, tuple)) and payload and any(
        (isinstance(getattr(item, "data", None), (bytes, bytearray)) and not isinstance(item, Mapping))
        or (isinstance(getattr(item, "text", None), str) and not isinstance(item, Mapping))
        for item in payload
    ):
        total_b = total_c = total_t = 0
        for item in payload:
            raw_text = getattr(item, "text", None)
            if isinstance(raw_text, str) and not isinstance(item, Mapping):
                b, c, t = measure_payload(raw_text)
            else:
                b, c, t = measure_payload(item)
            total_b += b
            total_c += c
            total_t += t
        return total_b, total_c, total_t
    try:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    except Exception:  # pragma: no cover - defensive fallback for exotic objects
        raw = str(payload)
    return len(raw.encode("utf-8")), len(raw), estimate_tokens(raw)


def build_io_metrics(arguments: Mapping[str, Any] | None, response: Any) -> dict[str, int]:
    """Compute non-sensitive I/O size and estimated token metrics for a single tool_call."""
    req_bytes, req_chars, est_req_tokens = measure_payload(dict(arguments)) if arguments else (0, 0, 0)
    res_bytes, res_chars, est_res_tokens = measure_payload(response)
    return {
        "request_bytes": req_bytes,
        "request_chars": req_chars,
        "est_request_tokens": est_req_tokens,
        "response_bytes": res_bytes,
        "response_chars": res_chars,
        "est_response_tokens": est_res_tokens,
        "est_total_tokens": est_req_tokens + est_res_tokens,
    }


def _nonneg_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, (int, float)) and value > 0:
        return int(value)
    return 0


def _empty_bucket() -> dict[str, int]:
    return {
        "calls": 0,
        "ok_calls": 0,
        "error_calls": 0,
        "request_bytes": 0,
        "response_bytes": 0,
        "est_request_tokens": 0,
        "est_response_tokens": 0,
        "est_total_tokens": 0,
    }


def _accumulate_tool_entry(buckets: dict[str, dict[str, int]], entry: Mapping[str, Any]) -> None:
    if entry.get("event") != "tool_call":
        return
    tool = entry.get("tool")
    if not isinstance(tool, str) or not tool:
        return
    bucket = buckets.get(tool)
    if bucket is None:
        bucket = _empty_bucket()
        buckets[tool] = bucket
    bucket["calls"] += 1
    if entry.get("ok") is False:
        bucket["error_calls"] += 1
    else:
        bucket["ok_calls"] += 1
    detail = entry.get("detail")
    if isinstance(detail, Mapping):
        req_b = _nonneg_int(detail.get("request_bytes"))
        res_b = _nonneg_int(detail.get("response_bytes"))
        req_t = _nonneg_int(detail.get("est_request_tokens"))
        res_t = _nonneg_int(detail.get("est_response_tokens"))
        tot_t = _nonneg_int(detail.get("est_total_tokens")) or (req_t + res_t)
        bucket["request_bytes"] += req_b
        bucket["response_bytes"] += res_b
        bucket["est_request_tokens"] += req_t
        bucket["est_response_tokens"] += res_t
        bucket["est_total_tokens"] += tot_t


def _summarize_buckets(buckets: Mapping[str, Mapping[str, int]]) -> dict[str, Any]:
    totals = _empty_bucket()
    codemode = _empty_bucket()
    regular = _empty_bucket()
    by_tool: list[dict[str, Any]] = []

    for tool, stats in buckets.items():
        category = "codemode" if tool in CODEMODE_TOOLS else "regular"
        group = codemode if category == "codemode" else regular
        for key in totals:
            val = int(stats.get(key, 0))
            totals[key] += val
            group[key] += val
        calls = int(stats.get("calls", 0))
        tot_tok = int(stats.get("est_total_tokens", 0))
        by_tool.append(
            {
                "tool": tool,
                "category": category,
                "calls": calls,
                "ok_calls": int(stats.get("ok_calls", 0)),
                "error_calls": int(stats.get("error_calls", 0)),
                "request_bytes": int(stats.get("request_bytes", 0)),
                "response_bytes": int(stats.get("response_bytes", 0)),
                "est_request_tokens": int(stats.get("est_request_tokens", 0)),
                "est_response_tokens": int(stats.get("est_response_tokens", 0)),
                "est_total_tokens": tot_tok,
                "avg_tokens_per_call": round(tot_tok / calls, 1) if calls else 0.0,
            }
        )

    by_tool.sort(key=lambda item: (-item["est_total_tokens"], -item["calls"], item["tool"]))

    def _group_summary(g: dict[str, int]) -> dict[str, Any]:
        c = g["calls"]
        return {
            "calls": c,
            "request_bytes": g["request_bytes"],
            "response_bytes": g["response_bytes"],
            "est_request_tokens": g["est_request_tokens"],
            "est_response_tokens": g["est_response_tokens"],
            "est_total_tokens": g["est_total_tokens"],
            "avg_tokens_per_call": round(g["est_total_tokens"] / c, 1) if c else 0.0,
        }

    return {
        "totals": totals,
        "comparison": {
            "codemode": _group_summary(codemode),
            "regular": _group_summary(regular),
        },
        "by_tool": by_tool,
    }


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
        self._session_started_at = _now_iso()
        self._session_tools: dict[str, dict[str, int]] = {}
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
            _accumulate_tool_entry(self._session_tools, entry)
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

    def token_stats(self, recent_limit: int = 40) -> dict[str, Any]:
        """Aggregate estimated tool I/O token metrics for the current session and recent ring."""
        clamped_limit = max(1, min(int(recent_limit), self._max_tail))
        with self._lock:
            session_snapshot = {tool: dict(stats) for tool, stats in self._session_tools.items()}
            ring_entries = list(self._ring)

        ring_buckets: dict[str, dict[str, int]] = {}
        recent_calls: list[dict[str, Any]] = []
        for entry in ring_entries:
            if entry.get("event") != "tool_call":
                continue
            _accumulate_tool_entry(ring_buckets, entry)
            tool = entry.get("tool")
            if not isinstance(tool, str) or not tool:
                continue
            raw_detail = entry.get("detail")
            detail: Mapping[str, Any] = raw_detail if isinstance(raw_detail, Mapping) else {}
            req_b = _nonneg_int(detail.get("request_bytes"))
            res_b = _nonneg_int(detail.get("response_bytes"))
            req_t = _nonneg_int(detail.get("est_request_tokens"))
            res_t = _nonneg_int(detail.get("est_response_tokens"))
            tot_t = _nonneg_int(detail.get("est_total_tokens")) or (req_t + res_t)
            recent_calls.append(
                {
                    "ts": entry.get("ts"),
                    "tool": tool,
                    "category": "codemode" if tool in CODEMODE_TOOLS else "regular",
                    "ok": entry.get("ok"),
                    "duration_ms": entry.get("duration_ms"),
                    "request_bytes": req_b,
                    "response_bytes": res_b,
                    "est_request_tokens": req_t,
                    "est_response_tokens": res_t,
                    "est_total_tokens": tot_t,
                }
            )

        return {
            "estimator": ESTIMATOR_VERSION,
            "session_started_at": self._session_started_at,
            "ring_capacity": self._max_tail,
            "session": _summarize_buckets(session_snapshot),
            "ring": _summarize_buckets(ring_buckets),
            "recent": recent_calls[-clamped_limit:],
        }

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
