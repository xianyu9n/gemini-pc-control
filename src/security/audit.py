"""JSONL audit log with O(1) in-memory ring tail, rotation, and live subscription feed."""

from __future__ import annotations

import asyncio
import atexit
import itertools
import json
import logging
import math
import os
import queue
import re
import threading
import time
import weakref
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Callable, Mapping

logger = logging.getLogger("src.security.audit")

DEFAULT_MAX_LOG_BYTES = 10 * 1024 * 1024  # 10 MB
DEFAULT_BACKUP_COUNT = 5
DEFAULT_QUEUE_SIZE = 4096
DEFAULT_IDLE_CLOSE_SECONDS = 1.0
_MAX_WRITE_BATCH = 256
_QUEUE_PUT_TIMEOUT = 0.5
_TAIL_READ_CHUNK = 65536


class _FlushRequest:
    __slots__ = ("done",)

    def __init__(self) -> None:
        self.done = threading.Event()


_WAKEUP = object()
_WriteItem = bytes | _FlushRequest | object

ESTIMATOR_VERSION = "cjk_json_heuristic_v1"
CODEMODE_TOOLS = frozenset({"run_workspace_script", "run_readonly_workspace_script"})

_CJK_RUN_RE = re.compile(r"[\u3000-\u303f\u3400-\u4dbf\u4e00-\u9fff\uff00-\uffef]+")
_CTRL_CHARS = "".join(chr(c) for c in range(32) if c not in (8, 9, 10, 12, 13))
_PUNCT_TRANS = str.maketrans("", "", '{}[]":,')
_ESC_TRANS = str.maketrans("", "", '"\\\n\r\t\b\f')
_CTRL_TRANS = str.maketrans("", "", _CTRL_CHARS)
_ASCII_TRANS_MIN_LEN = 256
_TOKEN_SAMPLE_THRESHOLD = 65536
_TOKEN_SAMPLE_STRATA = 32
_TOKEN_SAMPLE_SLICE_LEN = 512
_UTF8_CHUNK_CHARS = 65536
_MAX_MEASURE_DEPTH = 64
_ASYNC_OFFLOAD_STR_THRESHOLD = 16384
_ASYNC_OFFLOAD_CONTAINER_THRESHOLD = 32
_BOUNDED_SAMPLE_CHARS = 256


def _count_cjk_chars(text: str) -> int:
    return len(text) - len(_CJK_RUN_RE.sub("", text))


def _count_json_punct(text: str, *, is_ascii: bool = False, quote_count: int | None = None) -> int:
    if is_ascii and len(text) >= _ASCII_TRANS_MIN_LEN:
        return len(text) - len(text.translate(_PUNCT_TRANS))
    quotes = text.count('"') if quote_count is None else quote_count
    return (
        text.count("{")
        + text.count("}")
        + text.count("[")
        + text.count("]")
        + quotes
        + text.count(":")
        + text.count(",")
    )


def _count_json_escapes(text: str, *, is_ascii: bool = False, quote_count: int | None = None) -> int:
    if is_ascii and len(text) >= _ASCII_TRANS_MIN_LEN:
        extra = len(text) - len(text.translate(_ESC_TRANS))
        if not text.isprintable():
            extra += 5 * (len(text) - len(text.translate(_CTRL_TRANS)))
        return extra
    quotes = text.count('"') if quote_count is None else quote_count
    extra = (
        quotes
        + text.count("\\")
        + text.count("\n")
        + text.count("\r")
        + text.count("\t")
        + text.count("\b")
        + text.count("\f")
    )
    if not text.isprintable():
        extra += 5 * sum(text.count(ch) for ch in _CTRL_CHARS)
    return extra


def _utf8_byte_len(text: str) -> int:
    if text.isascii():
        return len(text)
    n = len(text)
    if n <= _UTF8_CHUNK_CHARS:
        return len(text.encode("utf-8"))
    total = 0
    for idx in range(0, n, _UTF8_CHUNK_CHARS):
        total += len(text[idx : idx + _UTF8_CHUNK_CHARS].encode("utf-8"))
    return total


def _weighted_text_tokens(text: str, *, include_json_escapes: bool = False) -> tuple[float, int]:
    """Return (weighted_tokens, extra_escape_chars) using exact scan <= 65536 chars and stratified O(1) sampling above."""
    n = len(text)
    if n == 0:
        return 0.0, 0
    is_ascii = text.isascii()
    if n <= _TOKEN_SAMPLE_THRESHOLD:
        cjk_chars = 0 if is_ascii else _count_cjk_chars(text)
        if include_json_escapes:
            quote_count = None if (is_ascii and n >= _ASCII_TRANS_MIN_LEN) else text.count('"')
            punct_chars = _count_json_punct(text, is_ascii=is_ascii, quote_count=quote_count)
            extra_esc = _count_json_escapes(text, is_ascii=is_ascii, quote_count=quote_count)
        else:
            punct_chars = _count_json_punct(text, is_ascii=is_ascii)
            extra_esc = 0
        other_chars = n - cjk_chars - punct_chars + extra_esc
        return cjk_chars * 0.72 + punct_chars * 0.35 + other_chars * 0.25, extra_esc

    strata = _TOKEN_SAMPLE_STRATA
    slice_len = _TOKEN_SAMPLE_SLICE_LEN
    step = (n - slice_len) // (strata - 1)
    sample_cjk = 0
    sample_punct = 0
    sample_esc = 0
    sampled_len = strata * slice_len

    for i in range(strata):
        start = i * step
        chunk = text[start : start + slice_len]
        chunk_ascii = is_ascii or chunk.isascii()
        if not chunk_ascii:
            sample_cjk += _count_cjk_chars(chunk)
        if include_json_escapes:
            quote_count = None if chunk_ascii else chunk.count('"')
            sample_punct += _count_json_punct(chunk, is_ascii=chunk_ascii, quote_count=quote_count)
            sample_esc += _count_json_escapes(chunk, is_ascii=chunk_ascii, quote_count=quote_count)
        else:
            sample_punct += _count_json_punct(chunk, is_ascii=chunk_ascii)

    scale = n / sampled_len
    sample_other = sampled_len - sample_cjk - sample_punct + sample_esc
    weighted = (sample_cjk * 0.72 + sample_punct * 0.35 + sample_other * 0.25) * scale
    est_extra_esc = int(round(sample_esc * scale)) if include_json_escapes else 0
    return weighted, est_extra_esc


def estimate_tokens(text: str) -> int:
    """Deterministic, offline CJK+JSON-aware token estimate (aligned with benchmarks/harness.py)."""
    if not text:
        return 0
    weighted, _ = _weighted_text_tokens(text)
    return max(1, int(math.ceil(weighted)))


def _measure_json_str(text: str) -> tuple[int, int, float]:
    """Return (utf8_bytes, chars, weighted_tokens) for a string serialized inside JSON."""
    raw_bytes = _utf8_byte_len(text)
    raw_chars = len(text)
    weighted, extra_esc = _weighted_text_tokens(text, include_json_escapes=True)
    # Surrounding quotes add 2 bytes, 2 chars, and 2 JSON punctuation chars (2 * 0.35).
    return raw_bytes + extra_esc + 2, raw_chars + extra_esc + 2, weighted + 0.70


def _measure_json_leaf(obj: Any) -> tuple[int, int, float]:
    try:
        raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str)
    except Exception:  # pragma: no cover - defensive fallback for exotic objects
        raw = str(obj)
    weighted, _ = _weighted_text_tokens(raw)
    return _utf8_byte_len(raw), len(raw), weighted


def _measure_json_node(obj: Any, visited: set[int], depth: int) -> tuple[int, int, float]:
    """Recursively measure a JSON-like value without serializing container trees."""
    if obj is None:
        return 4, 4, 1.0  # "null": 4 * 0.25
    if isinstance(obj, bool):
        return (4, 4, 1.0) if obj else (5, 5, 1.25)  # "true" / "false"
    if isinstance(obj, str):
        return _measure_json_str(obj)
    if isinstance(obj, int):
        raw = str(obj)
        n = len(raw)
        return n, n, n * 0.25
    if isinstance(obj, float):
        return _measure_json_leaf(obj)

    if isinstance(obj, Mapping):
        obj_id = id(obj)
        if obj_id in visited:
            # Safe cyclic placeholder "{...}": 5 bytes, 5 chars, 2 punct + 3 other
            return 5, 5, 1.45
        if depth >= _MAX_MEASURE_DEPTH:
            raw = str(obj)
            weighted, _ = _weighted_text_tokens(raw)
            return _utf8_byte_len(raw), len(raw), weighted
        n_items = len(obj)
        if n_items == 0:
            return 2, 2, 0.70  # "{}"
        visited.add(obj_id)
        try:
            # '{' + '}' + (n_items - 1) ',' + n_items ':' => 2 * n_items + 1 JSON punct chars
            punct_delims = 2 * n_items + 1
            total_b = punct_delims
            total_c = punct_delims
            total_w = punct_delims * 0.35
            for key, val in obj.items():
                if isinstance(key, str):
                    kb, kc, kw = _measure_json_str(key)
                elif key is None:
                    kb, kc, kw = 6, 6, 1.70  # '"null"': 2 punct + 4 other
                elif isinstance(key, bool):
                    kb, kc, kw = (6, 6, 1.70) if key else (7, 7, 1.95)
                else:
                    kb, kc, kw = _measure_json_str(str(key))
                vb, vc, vw = _measure_json_node(val, visited, depth + 1)
                total_b += kb + vb
                total_c += kc + vc
                total_w += kw + vw
            return total_b, total_c, total_w
        finally:
            visited.discard(obj_id)

    if isinstance(obj, (list, tuple)):
        obj_id = id(obj)
        if obj_id in visited:
            # Safe cyclic placeholder "[...]": 5 bytes, 5 chars, 2 punct + 3 other
            return 5, 5, 1.45
        if depth >= _MAX_MEASURE_DEPTH:
            raw = str(obj)
            weighted, _ = _weighted_text_tokens(raw)
            return _utf8_byte_len(raw), len(raw), weighted
        n_items = len(obj)
        if n_items == 0:
            return 2, 2, 0.70  # "[]"
        visited.add(obj_id)
        try:
            # '[' + ']' + (n_items - 1) ',' => n_items + 1 JSON punct chars
            punct_delims = n_items + 1
            total_b = punct_delims
            total_c = punct_delims
            total_w = punct_delims * 0.35
            for item in obj:
                ib, ic, iw = _measure_json_node(item, visited, depth + 1)
                total_b += ib
                total_c += ic
                total_w += iw
            return total_b, total_c, total_w
        finally:
            visited.discard(obj_id)

    return _measure_json_leaf(obj)


def measure_payload(payload: Any) -> tuple[int, int, int]:
    """Return (utf8_bytes, chars, est_tokens) for a tool request or response payload."""
    if payload is None:
        return 0, 0, 0
    if isinstance(payload, str):
        if not payload:
            return 0, 0, 0
        return _utf8_byte_len(payload), len(payload), estimate_tokens(payload)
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
    total_b, total_c, total_w = _measure_json_node(payload, set(), 0)
    return total_b, total_c, max(1, int(math.ceil(total_w))) if total_c else 0


def _payload_needs_offload(payload: Any, depth: int = 0) -> bool:
    """Fast O(1) budgeted heuristic to decide if measuring payload should offload to a worker thread."""
    if payload is None or isinstance(payload, (bool, int, float, bytes, bytearray)):
        return False
    if isinstance(payload, str):
        return len(payload) > _ASYNC_OFFLOAD_STR_THRESHOLD
    if not isinstance(payload, (Mapping, list, tuple)):
        raw_text = getattr(payload, "text", None)
        return isinstance(raw_text, str) and len(raw_text) > _ASYNC_OFFLOAD_STR_THRESHOLD

    chars = 0
    nodes = 0
    visited: set[int] = set()

    def _walk(obj: Any, cur_depth: int) -> bool:
        nonlocal chars, nodes
        if obj is None or isinstance(obj, (bool, int, float, bytes, bytearray)):
            return False
        if isinstance(obj, str):
            chars += len(obj)
            return chars > _ASYNC_OFFLOAD_STR_THRESHOLD
        if isinstance(obj, Mapping):
            n_items = len(obj)
            if n_items > _ASYNC_OFFLOAD_CONTAINER_THRESHOLD:
                return True
            if cur_depth >= 2:
                return n_items > 0
            obj_id = id(obj)
            if obj_id in visited:
                return False
            visited.add(obj_id)
            try:
                for k, v in obj.items():
                    nodes += 1
                    if nodes > _ASYNC_OFFLOAD_CONTAINER_THRESHOLD:
                        return True
                    if isinstance(k, str):
                        chars += len(k)
                        if chars > _ASYNC_OFFLOAD_STR_THRESHOLD:
                            return True
                    if isinstance(v, str):
                        chars += len(v)
                        if chars > _ASYNC_OFFLOAD_STR_THRESHOLD:
                            return True
                    elif _walk(v, cur_depth + 1):
                        return True
                return False
            finally:
                visited.discard(obj_id)
        if isinstance(obj, (list, tuple)):
            n_items = len(obj)
            if n_items > _ASYNC_OFFLOAD_CONTAINER_THRESHOLD:
                return True
            if cur_depth >= 2:
                return n_items > 0
            obj_id = id(obj)
            if obj_id in visited:
                return False
            visited.add(obj_id)
            try:
                for item in obj:
                    nodes += 1
                    if nodes > _ASYNC_OFFLOAD_CONTAINER_THRESHOLD:
                        return True
                    if isinstance(item, str):
                        chars += len(item)
                        if chars > _ASYNC_OFFLOAD_STR_THRESHOLD:
                            return True
                    elif _walk(item, cur_depth + 1):
                        return True
                return False
            finally:
                visited.discard(obj_id)
        raw_text = getattr(obj, "text", None)
        if isinstance(raw_text, str):
            chars += len(raw_text)
            return chars > _ASYNC_OFFLOAD_STR_THRESHOLD
        return False

    return _walk(payload, depth)


def _estimate_str_bounded(text: str, *, json_escapes: bool = False) -> tuple[int, int, float]:
    """Measure both edges exactly and sample the interior with a fixed character budget."""
    n = len(text)
    width = _BOUNDED_SAMPLE_CHARS
    if n <= 3 * width:
        weight, escapes = _weighted_text_tokens(text, include_json_escapes=json_escapes)
        return _utf8_byte_len(text) + escapes, n + escapes, weight

    # Give headers and trailers their true weight, even if the body uses a
    # different encoding mix. Take one centered window per interior stratum.
    edges = text[:width] + text[-width:]
    middle = n - 2 * width
    strata = 8
    span = width // strata
    chunks = []
    for i in range(strata):
        start = width + (2 * i + 1) * middle // (2 * strata) - span // 2
        chunks.append(text[start : start + span])
    sample = "".join(chunks)
    scale = middle / len(sample)
    edge_weight, edge_esc = _weighted_text_tokens(edges, include_json_escapes=json_escapes)
    sample_weight, sample_esc = _weighted_text_tokens(sample, include_json_escapes=json_escapes)
    escapes = edge_esc + round(sample_esc * scale)
    size = _utf8_byte_len(edges) + round(_utf8_byte_len(sample) * scale)
    return size + escapes, n + escapes, edge_weight + sample_weight * scale


def _estimate_payload_bounded(payload: Any) -> tuple[int, int, int]:
    """O(1) bounded synchronous size/token estimate for oversized cancellation payloads."""
    if payload is None:
        return 0, 0, 0
    if isinstance(payload, str):
        b, c, w = _estimate_str_bounded(payload)
        return b, c, max(1, int(math.ceil(w))) if c else 0
    if isinstance(payload, (bytes, bytearray)):
        size = len(payload)
        return size, 0, max(1, math.ceil(size / 4)) if size else 0
    raw_data = getattr(payload, "data", None)
    if isinstance(raw_data, (bytes, bytearray)) and not isinstance(payload, Mapping):
        size = len(raw_data)
        return size, 0, max(1, math.ceil(size / 4)) if size else 0

    nodes = 0
    visited: set[int] = set()

    def _walk(obj: Any, cur_depth: int) -> tuple[int, int, float]:
        nonlocal nodes
        if obj is None:
            return 4, 4, 1.0
        if isinstance(obj, bool):
            return (4, 4, 1.0) if obj else (5, 5, 1.25)
        if isinstance(obj, str):
            b, c, w = _estimate_str_bounded(obj, json_escapes=True)
            return b + 2, c + 2, w + 0.70
        if isinstance(obj, (int, float)):
            raw = str(obj)
            n = len(raw)
            return n, n, n * 0.25
        if isinstance(obj, (bytes, bytearray)):
            size = len(obj)
            return size, 0, size / 4.0
        if isinstance(obj, Mapping):
            n_items = len(obj)
            if n_items == 0:
                return 2, 2, 0.70
            obj_id = id(obj)
            if obj_id in visited or cur_depth >= 2 or nodes >= _ASYNC_OFFLOAD_CONTAINER_THRESHOLD:
                est = max(5, n_items * 8)
                return est, est, est * 0.25
            visited.add(obj_id)
            try:
                sub_b = sub_c = 0
                sub_w = 0.0
                inspected = 0
                for k, v in obj.items():
                    if nodes >= _ASYNC_OFFLOAD_CONTAINER_THRESHOLD:
                        break
                    nodes += 1
                    inspected += 1
                    kb, kc, kw = _estimate_str_bounded(k if isinstance(k, str) else str(k), json_escapes=True)
                    vb, vc, vw = _walk(v, cur_depth + 1)
                    sub_b += kb + 2 + vb
                    sub_c += kc + 2 + vc
                    sub_w += kw + 0.70 + vw
                scale = (n_items / inspected) if inspected else 1.0
                delims = 2 * n_items + 1
                return (
                    delims + int(round(sub_b * scale)),
                    delims + int(round(sub_c * scale)),
                    delims * 0.35 + sub_w * scale,
                )
            finally:
                visited.discard(obj_id)
        if isinstance(obj, (list, tuple)):
            n_items = len(obj)
            if n_items == 0:
                return 2, 2, 0.70
            obj_id = id(obj)
            if obj_id in visited or cur_depth >= 2 or nodes >= _ASYNC_OFFLOAD_CONTAINER_THRESHOLD:
                est = max(5, n_items * 4)
                return est, est, est * 0.25
            visited.add(obj_id)
            try:
                sub_b = sub_c = 0
                sub_w = 0.0
                inspected = 0
                for item in obj:
                    if nodes >= _ASYNC_OFFLOAD_CONTAINER_THRESHOLD:
                        break
                    nodes += 1
                    inspected += 1
                    ib, ic, iw = _walk(item, cur_depth + 1)
                    sub_b += ib
                    sub_c += ic
                    sub_w += iw
                scale = (n_items / inspected) if inspected else 1.0
                delims = n_items + 1
                return (
                    delims + int(round(sub_b * scale)),
                    delims + int(round(sub_c * scale)),
                    delims * 0.35 + sub_w * scale,
                )
            finally:
                visited.discard(obj_id)
        raw_text = getattr(obj, "text", None)
        if isinstance(raw_text, str):
            return _estimate_str_bounded(raw_text)
        raw_bin = getattr(obj, "data", None)
        if isinstance(raw_bin, (bytes, bytearray)):
            size = len(raw_bin)
            return size, 0, size / 4.0
        return 8, 8, 2.0

    total_b, total_c, total_w = _walk(payload, 0)
    return total_b, total_c, max(1, int(math.ceil(total_w))) if (total_b or total_c) else 0


def build_bounded_io_metrics(arguments: Mapping[str, Any] | None, response: Any) -> dict[str, int]:
    """Compute bounded O(1) I/O size and token estimates without stalling the event loop."""
    metrics = _io_metrics(arguments, response, _estimate_payload_bounded)
    metrics["io_estimated"] = True
    return metrics


def build_io_metrics(arguments: Mapping[str, Any] | None, response: Any) -> dict[str, int]:
    """Compute non-sensitive I/O size and estimated token metrics for a single tool_call."""
    return _io_metrics(arguments, response, measure_payload)


def _io_metrics(
    arguments: Mapping[str, Any] | None, response: Any, measure: Callable[[Any], tuple[int, int, int]],
) -> dict[str, int]:
    req_bytes, req_chars, est_req_tokens = measure(arguments) if arguments else (0, 0, 0)
    res_bytes, res_chars, est_res_tokens = measure(response)
    return {
        "request_bytes": req_bytes,
        "request_chars": req_chars,
        "est_request_tokens": est_req_tokens,
        "response_bytes": res_bytes,
        "response_chars": res_chars,
        "est_response_tokens": est_res_tokens,
        "est_total_tokens": est_req_tokens + est_res_tokens,
    }


async def async_build_io_metrics(arguments: Mapping[str, Any] | None, response: Any) -> dict[str, int]:
    """Compute I/O metrics asynchronously, offloading large or high-fan-out payloads off the event loop."""
    if (arguments and _payload_needs_offload(arguments)) or _payload_needs_offload(response):
        return await asyncio.to_thread(build_io_metrics, arguments, response)
    return build_io_metrics(arguments, response)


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
        "estimated_calls": 0,
        "estimated_request_bytes": 0,
        "estimated_response_bytes": 0,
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
        if detail.get("io_estimated"):
            bucket["estimated_calls"] += 1
            bucket["estimated_request_bytes"] += req_b
            bucket["estimated_response_bytes"] += res_b
        else:
            bucket["request_bytes"] += req_b
            bucket["response_bytes"] += res_b
        bucket["est_request_tokens"] += req_t
        bucket["est_response_tokens"] += res_t
        bucket["est_total_tokens"] += tot_t


def _subtract_tool_entry(buckets: dict[str, dict[str, int]], entry: Mapping[str, Any]) -> None:
    if entry.get("event") != "tool_call":
        return
    tool = entry.get("tool")
    if not isinstance(tool, str) or not tool:
        return
    bucket = buckets.get(tool)
    if bucket is None:
        return
    bucket["calls"] -= 1
    if bucket["calls"] <= 0:
        del buckets[tool]
        return
    if entry.get("ok") is False:
        bucket["error_calls"] -= 1
    else:
        bucket["ok_calls"] -= 1
    detail = entry.get("detail")
    if isinstance(detail, Mapping):
        req_b = _nonneg_int(detail.get("request_bytes"))
        res_b = _nonneg_int(detail.get("response_bytes"))
        req_t = _nonneg_int(detail.get("est_request_tokens"))
        res_t = _nonneg_int(detail.get("est_response_tokens"))
        tot_t = _nonneg_int(detail.get("est_total_tokens")) or (req_t + res_t)
        if detail.get("io_estimated"):
            bucket["estimated_calls"] -= 1
            bucket["estimated_request_bytes"] -= req_b
            bucket["estimated_response_bytes"] -= res_b
        else:
            bucket["request_bytes"] -= req_b
            bucket["response_bytes"] -= res_b
        bucket["est_request_tokens"] -= req_t
        bucket["est_response_tokens"] -= res_t
        bucket["est_total_tokens"] -= tot_t


def _format_recent_tool_call(entry: Mapping[str, Any]) -> dict[str, Any] | None:
    if entry.get("event") != "tool_call":
        return None
    tool = entry.get("tool")
    if not isinstance(tool, str) or not tool:
        return None
    raw_detail = entry.get("detail")
    detail: Mapping[str, Any] = raw_detail if isinstance(raw_detail, Mapping) else {}
    req_b = _nonneg_int(detail.get("request_bytes"))
    res_b = _nonneg_int(detail.get("response_bytes"))
    req_t = _nonneg_int(detail.get("est_request_tokens"))
    res_t = _nonneg_int(detail.get("est_response_tokens"))
    tot_t = _nonneg_int(detail.get("est_total_tokens")) or (req_t + res_t)
    return {
        "ts": entry.get("ts"),
        "tool": tool,
        "category": "codemode" if tool in CODEMODE_TOOLS else "regular",
        "ok": entry.get("ok"),
        "duration_ms": entry.get("duration_ms"),
        **({"io_estimated": True} if detail.get("io_estimated") else {}),
        "request_bytes": req_b,
        "response_bytes": res_b,
        "est_request_tokens": req_t,
        "est_response_tokens": res_t,
        "est_total_tokens": tot_t,
    }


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
                **stats,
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
            "estimated_calls": g["estimated_calls"],
            "estimated_request_bytes": g["estimated_request_bytes"],
            "estimated_response_bytes": g["estimated_response_bytes"],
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


def _clone_summary(summary: Mapping[str, Any]) -> dict[str, Any]:
    comparison = summary["comparison"]
    return {
        "totals": dict(summary["totals"]),
        "comparison": {
            "codemode": dict(comparison["codemode"]),
            "regular": dict(comparison["regular"]),
        },
        "by_tool": [dict(item) for item in summary["by_tool"]],
    }


def _clone_token_stats(payload: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "estimator": payload["estimator"],
        "session_started_at": payload["session_started_at"],
        "ring_capacity": payload["ring_capacity"],
        "session": _clone_summary(payload["session"]),
        "ring": _clone_summary(payload["ring"]),
        "recent": [dict(item) for item in payload["recent"]],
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
    """Append-only JSONL writer with background disk I/O, size rotation, and O(1) in-memory tail cache."""

    def __init__(
        self,
        path: Path | str,
        *,
        max_tail: int = 500,
        max_bytes: int = DEFAULT_MAX_LOG_BYTES,
        backup_count: int = DEFAULT_BACKUP_COUNT,
        queue_size: int = DEFAULT_QUEUE_SIZE,
        idle_close_seconds: float = DEFAULT_IDLE_CLOSE_SECONDS,
    ) -> None:
        self._path = Path(path).resolve(strict=False)
        self._lock = threading.RLock()
        self._io_lock = threading.Lock()
        self._listeners: list[Callable[[dict[str, Any]], None]] = []
        self._max_tail = max(1, int(max_tail))
        self._max_bytes = max(4096, int(max_bytes))
        self._backup_count = max(1, int(backup_count))
        self._idle_close_seconds = max(0.05, float(idle_close_seconds))
        self._ring: deque[dict[str, Any]] = deque(maxlen=self._max_tail)
        self._session_started_at = _now_iso()
        self._session_tools: dict[str, dict[str, int]] = {}
        self._ring_tools: dict[str, dict[str, int]] = {}
        self._recent_tool_calls: deque[dict[str, Any]] = deque(maxlen=self._max_tail)
        self._token_stats_cache: dict[tuple[int, int], dict[str, Any]] = {}
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.touch(exist_ok=True)
        self._seed_ring()
        self._tool_call_version = 0

        self._handle: BinaryIO | None = None
        self._current_size: int | None = None
        self._closed = False
        self._stop_event = threading.Event()
        self._write_queue: queue.Queue[_WriteItem] = queue.Queue(maxsize=max(1, int(queue_size)))
        self._writer_thread = threading.Thread(
            target=self._writer_loop,
            name=f"AuditLog-writer-{self._path.name}",
            daemon=True,
        )
        self._writer_thread.start()

        self_ref = weakref.ref(self)

        def _atexit_close() -> None:
            inst = self_ref()
            if inst is not None:
                try:
                    inst.close(timeout=2.0)
                except Exception:  # noqa: BLE001, S110  # pragma: no cover - best effort at interpreter exit
                    pass

        self._atexit_cb: Callable[[], None] = _atexit_close
        atexit.register(_atexit_close)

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
                _accumulate_tool_entry(self._ring_tools, entry)
                formatted = _format_recent_tool_call(entry)
                if formatted is not None:
                    self._recent_tool_calls.append(formatted)

    @property
    def path(self) -> Path:
        return self._path

    # -- background I/O (must hold self._io_lock) --------------------------
    def _close_handle_io(self) -> None:
        handle = self._handle
        self._handle = None
        self._current_size = None
        if handle is not None:
            try:
                handle.flush()
            except OSError:
                pass
            try:
                handle.close()
            except OSError:
                pass

    def _ensure_open_io(self) -> BinaryIO:
        if self._handle is None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            handle = open(self._path, "ab")
            self._handle = handle
            if self._current_size is None:
                try:
                    self._current_size = os.fstat(handle.fileno()).st_size
                except OSError:
                    self._current_size = 0
        return self._handle

    def _rotate_io(self) -> None:
        self._close_handle_io()
        for idx in range(self._backup_count, 0, -1):
            src = self._path if idx == 1 else self._path.with_name(f"{self._path.name}.{idx - 1}")
            dst = self._path.with_name(f"{self._path.name}.{idx}")
            if src.exists():
                try:
                    os.replace(src, dst)
                except OSError:
                    pass
        self._current_size = 0

    def _write_lines_io(self, lines: list[bytes]) -> None:
        if not lines:
            return
        try:
            if self._handle is None:
                try:
                    self._current_size = self._path.stat().st_size
                except OSError:
                    self._current_size = 0
            elif self._current_size is None:
                try:
                    self._current_size = os.fstat(self._handle.fileno()).st_size
                except OSError:
                    self._current_size = 0

            current_size = self._current_size or 0
            pending: list[bytes] = []
            pending_bytes = 0

            def _flush_pending() -> None:
                nonlocal current_size, pending_bytes
                if not pending:
                    return
                handle = self._ensure_open_io()
                handle.write(b"".join(pending))
                current_size += pending_bytes
                self._current_size = current_size
                pending.clear()
                pending_bytes = 0

            for line in lines:
                line_len = len(line)
                if current_size + pending_bytes + line_len > self._max_bytes:
                    _flush_pending()
                    if current_size > 0 and current_size + line_len > self._max_bytes:
                        self._rotate_io()
                        current_size = 0
                pending.append(line)
                pending_bytes += line_len

            _flush_pending()
            if self._handle is not None:
                self._handle.flush()
        except OSError:
            logger.exception("写入审计日志失败")
            self._close_handle_io()

    def _drain_queue_io(
        self,
        extra_lines: list[bytes] | None = None,
        *,
        close_handle: bool = False,
    ) -> None:
        lines: list[bytes] = []
        flushes: list[threading.Event] = []
        with self._io_lock:
            while True:
                try:
                    item = self._write_queue.get_nowait()
                except queue.Empty:
                    break
                if isinstance(item, bytes):
                    lines.append(item)
                elif isinstance(item, _FlushRequest):
                    flushes.append(item.done)
            if extra_lines:
                lines.extend(extra_lines)
            if lines:
                self._write_lines_io(lines)
            elif self._handle is not None:
                try:
                    self._handle.flush()
                except OSError:
                    logger.exception("刷新审计日志句柄失败")
                    self._close_handle_io()
            if close_handle:
                self._close_handle_io()
        for done in flushes:
            done.set()

    def _writer_loop(self) -> None:
        while True:
            try:
                first = self._write_queue.get(timeout=self._idle_close_seconds)
            except queue.Empty:
                with self._io_lock:
                    self._close_handle_io()
                if self._stop_event.is_set() and self._write_queue.empty():
                    break
                continue

            lines: list[bytes] = []
            flushes: list[threading.Event] = []
            stop_after = False

            item: _WriteItem | None = first
            while item is not None:
                if isinstance(item, bytes):
                    lines.append(item)
                elif isinstance(item, _FlushRequest):
                    flushes.append(item.done)
                elif item is _WAKEUP and self._stop_event.is_set():
                    stop_after = True
                if len(lines) >= _MAX_WRITE_BATCH:
                    break
                try:
                    item = self._write_queue.get_nowait()
                except queue.Empty:
                    break

            if lines or flushes:
                with self._io_lock:
                    if lines:
                        self._write_lines_io(lines)
                    elif self._handle is not None:
                        try:
                            self._handle.flush()
                        except OSError:
                            logger.exception("刷新审计日志句柄失败")
                            self._close_handle_io()
                for done in flushes:
                    done.set()

            if (stop_after or self._stop_event.is_set()) and self._write_queue.empty():
                with self._io_lock:
                    self._close_handle_io()
                break

    def _enqueue_with_backpressure(self, encoded: bytes) -> None:
        if not self._stop_event.is_set() and self._writer_thread.is_alive():
            try:
                self._write_queue.put(encoded, timeout=_QUEUE_PUT_TIMEOUT)
                return
            except queue.Full:
                pass
        self._drain_queue_io([encoded], close_handle=self._closed)

    # -- lifecycle ---------------------------------------------------------
    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until all previously recorded entries and rotations are flushed to disk."""
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._lock:
            closed = self._closed
        if closed or not self._writer_thread.is_alive():
            if self._writer_thread.is_alive() and threading.current_thread() is not self._writer_thread:
                remaining = max(0.0, deadline - time.monotonic())
                self._writer_thread.join(timeout=remaining)
            self._drain_queue_io(close_handle=closed)
            return (not self._writer_thread.is_alive()) if closed else True

        req = _FlushRequest()
        remaining = max(0.0, deadline - time.monotonic())
        try:
            self._write_queue.put(req, timeout=remaining)
        except queue.Full:
            return False
        remaining = max(0.0, deadline - time.monotonic())
        if req.done.wait(timeout=remaining):
            return True
        if not self._writer_thread.is_alive():
            self._drain_queue_io(close_handle=self._closed)
            return True
        return False

    def close(self, timeout: float = 5.0) -> bool:
        """Flush all queued entries, stop the writer thread, and close the file handle."""
        with self._lock:
            self._closed = True
        try:
            atexit.unregister(self._atexit_cb)
        except Exception:  # noqa: BLE001, S110  # pragma: no cover - defensive
            pass
        self._stop_event.set()
        try:
            self._write_queue.put_nowait(_WAKEUP)
        except queue.Full:
            pass
        if self._writer_thread.is_alive() and threading.current_thread() is not self._writer_thread:
            self._writer_thread.join(timeout=max(0.0, float(timeout)))
        self._drain_queue_io(close_handle=True)
        return not self._writer_thread.is_alive()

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
        needs_fallback = False
        was_closed = False
        formatted_recent = _format_recent_tool_call(entry)
        with self._lock:
            evicted = self._ring[0] if len(self._ring) == self._ring.maxlen else None
            self._ring.append(entry)
            if evicted is not None:
                _subtract_tool_entry(self._ring_tools, evicted)
                if (
                    evicted.get("event") == "tool_call"
                    and isinstance(evicted.get("tool"), str)
                    and evicted["tool"]
                    and self._recent_tool_calls
                ):
                    self._recent_tool_calls.popleft()
            _accumulate_tool_entry(self._session_tools, entry)
            _accumulate_tool_entry(self._ring_tools, entry)
            if formatted_recent is not None:
                self._recent_tool_calls.append(formatted_recent)
            if event == "tool_call" or (evicted is not None and evicted.get("event") == "tool_call"):
                self._tool_call_version += 1
                self._token_stats_cache.clear()
            listeners = list(self._listeners)
            if self._closed:
                was_closed = True
            else:
                try:
                    self._write_queue.put_nowait(encoded)
                except queue.Full:
                    needs_fallback = True
        if was_closed:
            self._drain_queue_io([encoded], close_handle=True)
        elif needs_fallback:
            self._enqueue_with_backpressure(encoded)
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
            version = self._tool_call_version
            cached = self._token_stats_cache.get((version, clamped_limit))
            if cached is not None:
                return _clone_token_stats(cached)
            session_snapshot = {tool: dict(stats) for tool, stats in self._session_tools.items()}
            ring_snapshot = {tool: dict(stats) for tool, stats in self._ring_tools.items()}
            recent_calls = list(itertools.islice(reversed(self._recent_tool_calls), clamped_limit))

        recent_calls.reverse()

        payload: dict[str, Any] = {
            "estimator": ESTIMATOR_VERSION,
            "session_started_at": self._session_started_at,
            "ring_capacity": self._max_tail,
            "session": _summarize_buckets(session_snapshot),
            "ring": _summarize_buckets(ring_snapshot),
            "recent": recent_calls,
        }
        with self._lock:
            if self._tool_call_version == version:
                if len(self._token_stats_cache) >= 16:
                    self._token_stats_cache.clear()
                self._token_stats_cache[(version, clamped_limit)] = payload
        return _clone_token_stats(payload)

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
