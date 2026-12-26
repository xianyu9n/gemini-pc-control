"""Deterministic, all-or-nothing hunk matching on normalized text."""
from __future__ import annotations

import re
from typing import Any

MAX_HUNKS = 64
_HSPACE_RE = re.compile(r"[ \t]+")


def _compile_flexible_pattern(needle: str) -> tuple[re.Pattern[str], bool]:
    # Fold horizontal whitespace ONLY. Strip leading [ \t]+ so CPython keeps a
    # non-whitespace literal prefix for fast scanning even on indented hunks.
    core = needle.lstrip(" \t")
    has_leading = len(core) != len(needle)
    parts = _HSPACE_RE.split(core)
    return re.compile(r"[ \t]+".join(re.escape(part) for part in parts)), has_leading


def _find_flexible_match(
    text: str,
    pattern: re.Pattern[str],
    has_leading: bool,
    pos: int = 0,
) -> tuple[int, int, int] | None:
    """Return (span_start, span_end, core_start) for the next valid match, or None."""
    while True:
        match = pattern.search(text, pos)
        if match is None:
            return None
        core_start = match.start()
        if not has_leading:
            return core_start, match.end(), core_start
        if core_start > 0 and text[core_start - 1] in " \t":
            span_start = core_start - 1
            while span_start > 0 and text[span_start - 1] in " \t":
                span_start -= 1
            return span_start, match.end(), core_start
        pos = core_start + 1


def replace_hunks(text: str, params: dict[str, Any]) -> str:
    """Resolve every hunk against the same source and reject overlap/ambiguity."""
    chunks = params.get("hunks")
    if chunks is None:
        chunks = [{"old_text": params.get("old_text"), "new_text": params.get("new_text")}]
    elif params.get("old_text") is not None or params.get("new_text") is not None:
        raise ValueError("use hunks OR old_text/new_text, not both")
    if not isinstance(chunks, list) or not 1 <= len(chunks) <= MAX_HUNKS:
        raise ValueError(f"hunks must contain 1..{MAX_HUNKS} entries")
    flexible = params.get("ignore_whitespace", False)
    if not isinstance(flexible, bool):
        raise ValueError("ignore_whitespace must be a boolean")
    spans: list[tuple[int, int, str]] = []
    for number, hunk in enumerate(chunks, 1):
        if not isinstance(hunk, dict) or set(hunk) != {"old_text", "new_text"}:
            raise ValueError("each hunk must contain exactly old_text and new_text")
        old, new = hunk["old_text"], hunk["new_text"]
        if not isinstance(old, str) or not old or not isinstance(new, str):
            raise ValueError("old_text must be nonempty and new_text must be text")
        needle = old.replace("\r\n", "\n").replace("\r", "\n")
        if flexible:
            if not needle.strip():
                raise ValueError("whitespace-only old_text is ambiguous")
            pattern, has_leading = _compile_flexible_pattern(needle)
            first = _find_flexible_match(text, pattern, has_leading)
            if first is None:
                raise ValueError(f"hunk {number}: 未找到 old_text")
            start, end, core_start = first
            if _find_flexible_match(text, pattern, has_leading, core_start + 1) is not None:
                raise ValueError(f"hunk {number}: old_text 重复，请提供更长上下文以唯一匹配")
        else:
            start = text.find(needle)
            if start < 0:
                raise ValueError(f"hunk {number}: 未找到 old_text")
            if text.find(needle, start + 1) >= 0:
                raise ValueError(f"hunk {number}: old_text 重复，请提供更长上下文以唯一匹配")
            end = start + len(needle)
        spans.append((start, end, new.replace("\r\n", "\n").replace("\r", "\n")))
    prev = 0
    parts: list[str] = []
    for start, end, replacement in sorted(spans):
        if start < prev:
            raise ValueError("hunks overlap")
        parts.extend((text[prev:start], replacement))
        prev = end
    parts.append(text[prev:])
    return "".join(parts)
