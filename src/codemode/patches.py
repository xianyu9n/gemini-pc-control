"""Deterministic, all-or-nothing hunk matching on normalized text."""
from __future__ import annotations

import re
from array import array
from io import StringIO
from typing import Any

MAX_HUNKS = 64


def _collapse(text: str) -> tuple[str, array[int]]:
    # Fold horizontal whitespace ONLY. Do not span lines or discard indentation.
    points: array[int] = array("I")
    out = StringIO()
    for pos, char in enumerate(text):
        if char in " \t":
            if pos and text[pos - 1] in " \t":
                continue
            char = " "
        out.write(char)
        points.append(pos)
    points.append(len(text))
    return out.getvalue(), points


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
    source, points = _collapse(text) if flexible else (text, [])
    spans: list[tuple[int, int, str]] = []
    for number, hunk in enumerate(chunks, 1):
        if not isinstance(hunk, dict) or set(hunk) != {"old_text", "new_text"}:
            raise ValueError("each hunk must contain exactly old_text and new_text")
        old, new = hunk["old_text"], hunk["new_text"]
        if not isinstance(old, str) or not old or not isinstance(new, str):
            raise ValueError("old_text must be nonempty and new_text must be text")
        needle = old.replace("\r\n", "\n").replace("\r", "\n")
        if flexible:
            needle = re.sub(r"[ \t]+", " ", needle)
            if not needle.strip():
                raise ValueError("whitespace-only old_text is ambiguous")
        start = source.find(needle)
        if start < 0:
            raise ValueError(f"hunk {number}: 未找到 old_text")
        if source.find(needle, start + 1) >= 0:
            raise ValueError(f"hunk {number}: old_text 重复，请提供更长上下文以唯一匹配")
        end = start + len(needle)
        if flexible:
            start, end = points[start], points[end]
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
