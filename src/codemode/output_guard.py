"""Tiered output truncation and TTL-managed log persistence for Code Mode.

Prevents context-window overflow when scripts produce large stdout/stderr logs:
- Tier 1 (< 4,000 chars and within budget): returned inline in full.
- Tier 2 (4,000 .. 64,000 chars): head 40% + tail 60% with omission banner,
  and full log persisted to ``.runtime/codemode_runs/<run_id>/stdout.log``.
- Tier 3 (> 64,000 chars, capture capped at 2 MB): full log persisted to disk,
  returning concise head/tail + error-line summary + ``log_ref``.
"""

from __future__ import annotations

import os
import re
import shutil
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..config import project_root

TIER1_MAX_CHARS = 4_000
TIER2_MAX_CHARS = 64_000
MAX_CAPTURE_BYTES = 2 * 1024 * 1024

DEFAULT_MAX_OUTPUT_CHARS = 6_000
MIN_OUTPUT_CHARS = 500
MAX_OUTPUT_CHARS_LIMIT = 12_000

DEFAULT_LOG_TTL_SECONDS = 24 * 3600.0
DEFAULT_MAX_SAVED_RUNS = 100
DEFAULT_CLEANUP_COOLDOWN_SECONDS = 60.0

_CLEANUP_COOLDOWN_LOCK = threading.Lock()
_LAST_CLEANUP_MONOTONIC: dict[str, float] = {}
_MAX_COOLDOWN_ENTRIES = 256

_ERROR_LINE_RE = re.compile(
    r"(?:traceback|error|exception|failed|fatal|errno|permissionerror|assertionerror)",
    re.IGNORECASE,
)
# Case-sensitive lowercase pattern avoids per-character Unicode case-folding in re.IGNORECASE;
# permissionerror and assertionerror are already matched by "error".
_ERROR_LINE_LOWER_RE = re.compile(
    r"(?:traceback|error|exception|failed|fatal|errno)",
)


@dataclass(frozen=True)
class GuardedOutput:
    """Result of applying tiered truncation and optional log spilling."""

    text: str
    tier: int
    total_chars: int
    total_lines: int
    truncated: bool
    log_ref: str | None = None
    error_line_count: int = 0
    error_samples: tuple[str, ...] = ()
    omitted_chars: int = 0
    omitted_lines: int = 0
    capture_capped: bool = False

    def to_meta(self) -> dict[str, Any]:
        return {
            "tier": self.tier,
            "total_chars": self.total_chars,
            "total_lines": self.total_lines,
            "truncated": self.truncated,
            "log_ref": self.log_ref,
            "error_line_count": self.error_line_count,
            "omitted_chars": self.omitted_chars,
            "omitted_lines": self.omitted_lines,
            "capture_capped": self.capture_capped,
        }


def default_runs_dir() -> Path:
    return project_root() / ".runtime" / "codemode_runs"


def clamp_output_budget(max_output_chars: int) -> int:
    return max(MIN_OUTPUT_CHARS, min(int(max_output_chars), MAX_OUTPUT_CHARS_LIMIT))


def cleanup_expired_runs(
    base_dir: Path,
    *,
    ttl_seconds: float = DEFAULT_LOG_TTL_SECONDS,
    max_runs: int = DEFAULT_MAX_SAVED_RUNS,
    now: float | None = None,
) -> int:
    """Remove expired or excess run directories under *base_dir*."""
    current = time.time() if now is None else now
    removed = 0
    surviving: list[tuple[float, str]] = []
    try:
        with os.scandir(base_dir) as entries:
            for entry in entries:
                try:
                    if not entry.is_dir():
                        continue
                    mtime = entry.stat().st_mtime
                except OSError:
                    continue
                if ttl_seconds >= 0 and (current - mtime) > ttl_seconds:
                    shutil.rmtree(entry.path, ignore_errors=True)
                    removed += 1
                else:
                    surviving.append((mtime, entry.path))
    except OSError:
        return 0

    if max_runs > 0 and len(surviving) > max_runs:
        surviving.sort(key=lambda item: item[0])
        excess = len(surviving) - max_runs
        for _mtime, child_path in surviving[:excess]:
            shutil.rmtree(child_path, ignore_errors=True)
            removed += 1
    return removed


def _should_run_cleanup(
    base_dir: Path,
    *,
    cooldown_seconds: float = DEFAULT_CLEANUP_COOLDOWN_SECONDS,
) -> bool:
    if cooldown_seconds <= 0:
        return True
    key = os.path.normcase(os.path.abspath(os.fspath(base_dir)))
    now = time.monotonic()
    with _CLEANUP_COOLDOWN_LOCK:
        last = _LAST_CLEANUP_MONOTONIC.get(key)
        if last is not None and (now - last) < cooldown_seconds:
            return False
        if len(_LAST_CLEANUP_MONOTONIC) >= _MAX_COOLDOWN_ENTRIES:
            expired = [k for k, ts in _LAST_CLEANUP_MONOTONIC.items() if (now - ts) >= cooldown_seconds]
            for k in expired:
                _LAST_CLEANUP_MONOTONIC.pop(k, None)
        _LAST_CLEANUP_MONOTONIC[key] = now
        return True


def _cap_utf8_bytes(text: str, max_bytes: int) -> tuple[str, bool]:
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text, False
    capped = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return capped, True


def _write_run_log(
    text: str,
    *,
    run_id: str,
    base_dir: Path,
    filename: str,
    ttl_seconds: float,
    max_runs: int,
) -> Path:
    if _should_run_cleanup(base_dir):
        cleanup_expired_runs(base_dir, ttl_seconds=ttl_seconds, max_runs=max_runs)
    safe_run_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", run_id).strip("._") or "run"
    run_dir = base_dir / safe_run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    log_path = run_dir / filename
    log_path.write_text(text, encoding="utf-8", errors="replace")
    return log_path


def _count_error_lines(text: str, *, max_samples: int = 3) -> tuple[int, tuple[str, ...]]:
    count = 0
    samples: list[str] = []
    last_line_end = -1
    text_len = len(text)
    lowered = text.lower()
    if len(lowered) == text_len:
        matches = _ERROR_LINE_LOWER_RE.finditer(lowered)
    else:
        matches = _ERROR_LINE_RE.finditer(text)
    for match in matches:
        start = match.start()
        if start < last_line_end:
            continue
        end = match.end()
        nl_after = text.find("\n", end)
        limit = text_len if nl_after == -1 else nl_after
        cr_after = text.find("\r", end, limit)
        line_end = cr_after if cr_after != -1 else limit
        last_line_end = line_end
        count += 1
        if len(samples) < max_samples:
            nl_before = text.rfind("\n", 0, start)
            cr_before = text.rfind("\r", nl_before + 1, start)
            line_start = (cr_before if cr_before != -1 else nl_before) + 1
            trimmed = text[line_start:line_end].strip()
            if len(trimmed) > 120:
                trimmed = trimmed[:119] + "…"
            samples.append(trimmed)
    return count, tuple(samples)


def _head_tail_truncate(
    text: str,
    *,
    budget: int,
    marker_builder: Any,
) -> tuple[str, int, int]:
    """Keep 40% head + 60% tail strictly within *budget* characters."""
    total_chars = len(text)
    if total_chars <= budget:
        return text, 0, 0

    # Reserve space for the middle marker first, then split remaining budget 40/60.
    probe_marker = marker_builder(total_chars, text.count("\n"))
    avail = max(0, budget - len(probe_marker))
    head_len = int(avail * 0.4)
    tail_len = avail - head_len

    head = text[:head_len] if head_len > 0 else ""
    tail = text[-tail_len:] if tail_len > 0 else ""
    middle = text[head_len : total_chars - tail_len if tail_len > 0 else total_chars]
    omitted_chars = len(middle)
    omitted_lines = middle.count("\n")

    marker = marker_builder(omitted_chars, omitted_lines)
    combined = head + marker + tail
    if len(combined) > budget:
        # Tighten head/tail symmetrically if final marker exceeded probe length.
        overflow = len(combined) - budget
        trim_head = min(len(head), overflow // 2 + overflow % 2)
        trim_tail = min(len(tail), overflow - trim_head)
        head = head[: len(head) - trim_head] if trim_head else head
        tail = tail[trim_tail:] if trim_tail else tail
        combined = (head + marker + tail)[:budget]
    return combined, omitted_chars, omitted_lines


def guard_output(
    text: str,
    *,
    run_id: str,
    max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
    base_dir: Path | None = None,
    filename: str = "stdout.log",
    ttl_seconds: float = DEFAULT_LOG_TTL_SECONDS,
    max_runs: int = DEFAULT_MAX_SAVED_RUNS,
) -> GuardedOutput:
    """Apply Tier 1/2/3 output protection and return a bounded preview."""
    budget = clamp_output_budget(max_output_chars)
    capped_text, capture_capped = _cap_utf8_bytes(text, MAX_CAPTURE_BYTES)
    total_chars = len(capped_text)
    total_lines = capped_text.count("\n") + (1 if capped_text else 0)

    # Tier 1: small output fitting inline budget -> no disk spill.
    if total_chars < TIER1_MAX_CHARS and total_chars <= budget:
        return GuardedOutput(
            text=capped_text,
            tier=1,
            total_chars=total_chars,
            total_lines=total_lines,
            truncated=False,
            log_ref=None,
            error_line_count=0,
            capture_capped=capture_capped,
        )

    runs_root = base_dir if base_dir is not None else default_runs_dir()
    log_path = _write_run_log(
        capped_text,
        run_id=run_id,
        base_dir=runs_root,
        filename=filename,
        ttl_seconds=ttl_seconds,
        max_runs=max_runs,
    )
    log_ref = str(log_path)

    # Tier 2: medium output (4,000 .. 64,000 chars, or < 4,000 exceeding caller's tight budget).
    if total_chars <= TIER2_MAX_CHARS:
        if total_chars <= budget:
            return GuardedOutput(
                text=capped_text,
                tier=2,
                total_chars=total_chars,
                total_lines=total_lines,
                truncated=False,
                log_ref=log_ref,
                error_line_count=0,
                capture_capped=capture_capped,
            )

        def _tier2_marker(omitted_c: int, omitted_l: int) -> str:
            return f"\n... [已省略约 {omitted_l} 行 / {omitted_c} 字符，完整日志见 log_ref] ...\n"

        preview, omitted_chars, omitted_lines = _head_tail_truncate(
            capped_text,
            budget=budget,
            marker_builder=_tier2_marker,
        )
        return GuardedOutput(
            text=preview,
            tier=2,
            total_chars=total_chars,
            total_lines=total_lines,
            truncated=True,
            log_ref=log_ref,
            error_line_count=0,
            omitted_chars=omitted_chars,
            omitted_lines=omitted_lines,
            capture_capped=capture_capped,
        )

    # Tier 3: large output (> 64,000 chars) -> force disk spill + error-line stats + compact head/tail.
    error_count, error_samples = _count_error_lines(capped_text)

    def _tier3_marker(omitted_c: int, omitted_l: int) -> str:
        cap_note = "（采集已达 2MB 上限）" if capture_capped else ""
        return (
            f"\n... [Tier 3 强制落盘{cap_note}：已省略约 {omitted_l} 行 / {omitted_c} 字符，"
            f"命中错误关键字行 {error_count} 条，请用 read_file/search_files 查阅 log_ref] ...\n"
        )

    preview, omitted_chars, omitted_lines = _head_tail_truncate(
        capped_text,
        budget=budget,
        marker_builder=_tier3_marker,
    )
    return GuardedOutput(
        text=preview,
        tier=3,
        total_chars=total_chars,
        total_lines=total_lines,
        truncated=True,
        log_ref=log_ref,
        error_line_count=error_count,
        error_samples=error_samples,
        omitted_chars=omitted_chars,
        omitted_lines=omitted_lines,
        capture_capped=capture_capped,
    )
