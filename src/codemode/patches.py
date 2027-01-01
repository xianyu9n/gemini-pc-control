"""Deterministic, all-or-nothing hunk matching on normalized text."""
from __future__ import annotations

import difflib
import re
from collections.abc import Sequence
from typing import Any

MAX_HUNKS = 64
MAX_DIFF_WINDOW_LINES = 2_000
_HSPACE_RE = re.compile(r"[ \t]+")
PatchSpan = tuple[int, int, str]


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


def replace_hunks_with_spans(text: str, params: dict[str, Any]) -> tuple[str, list[PatchSpan]]:
    """Resolve every hunk against the same source, reject overlap/ambiguity, and return (updated_text, sorted_spans)."""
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
    spans: list[PatchSpan] = []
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
    sorted_spans = sorted(spans)
    prev = 0
    parts: list[str] = []
    for start, end, replacement in sorted_spans:
        if start < prev:
            raise ValueError("hunks overlap")
        parts.extend((text[prev:start], replacement))
        prev = end
    parts.append(text[prev:])
    return "".join(parts), sorted_spans


def replace_hunks(text: str, params: dict[str, Any]) -> str:
    """Resolve every hunk against the same source and reject overlap/ambiguity."""
    updated_text, _ = replace_hunks_with_spans(text, params)
    return updated_text


def _format_range_unified(start: int, stop: int) -> str:
    """Format a 0-based [start, stop) line range per the unified diff spec."""
    beginning = start + 1
    length = stop - start
    if length == 1:
        return f"{beginning}"
    if not length:
        beginning -= 1
    return f"{beginning},{length}"


def _span_window(text: str, span: PatchSpan, context: int) -> tuple[int, int]:
    """Expand a character span to full line boundaries plus ``context`` lines on each side."""
    start, end, replacement = span
    text_len = len(text)
    line_start = text.rfind("\n", 0, start) + 1
    if end > start and text[end - 1] == "\n" and (
        replacement.endswith("\n") or (replacement == "" and start == line_start)
    ):
        line_end = end
    else:
        next_nl = text.find("\n", end)
        line_end = text_len if next_nl < 0 else next_nl + 1

    win_start = line_start
    for _ in range(context):
        if win_start == 0:
            break
        win_start = text.rfind("\n", 0, win_start - 1) + 1

    win_end = line_end
    for _ in range(context):
        if win_end >= text_len:
            break
        next_nl = text.find("\n", win_end)
        if next_nl < 0:
            win_end = text_len
            break
        win_end = next_nl + 1

    return win_start, win_end


def _common_line_affixes(old_lines: Sequence[str], new_lines: Sequence[str]) -> tuple[int, int]:
    """Return (prefix_len, suffix_len) of identical leading/trailing lines in O(N) time."""
    n_old = len(old_lines)
    n_new = len(new_lines)
    limit = min(n_old, n_new)
    prefix = 0
    while prefix < limit and old_lines[prefix] == new_lines[prefix]:
        prefix += 1
    remaining = limit - prefix
    suffix = 0
    while suffix < remaining and old_lines[n_old - 1 - suffix] == new_lines[n_new - 1 - suffix]:
        suffix += 1
    return prefix, suffix


def _emit_direct_replacement_hunk(
    out: list[str],
    *,
    old_lines: Sequence[str],
    new_lines: Sequence[str],
    prefix: int,
    suffix: int,
    old_base_line: int,
    new_base_line: int,
    context: int,
    fromfile: str,
    tofile: str,
    started: bool,
) -> bool:
    """Emit a single prefix/suffix-trimmed unified diff hunk without SequenceMatcher."""
    old_stop = len(old_lines) - suffix
    new_stop = len(new_lines) - suffix
    if prefix == old_stop and prefix == new_stop:
        return started

    i1 = max(0, prefix - context)
    j1 = i1
    i2 = min(len(old_lines), old_stop + context)
    j2 = min(len(new_lines), new_stop + context)

    if not started:
        out.append(f"--- {fromfile}\n")
        out.append(f"+++ {tofile}\n")
        started = True
    file1_range = _format_range_unified(old_base_line + i1, old_base_line + i2)
    file2_range = _format_range_unified(new_base_line + j1, new_base_line + j2)
    out.append(f"@@ -{file1_range} +{file2_range} @@\n")
    if i1 < prefix:
        out.extend(" " + line for line in old_lines[i1:prefix])
    if prefix < old_stop:
        out.extend("-" + line for line in old_lines[prefix:old_stop])
    if prefix < new_stop:
        out.extend("+" + line for line in new_lines[prefix:new_stop])
    if old_stop < i2:
        out.extend(" " + line for line in old_lines[old_stop:i2])
    return started


def unified_diff_from_spans(
    text: str,
    spans: Sequence[PatchSpan],
    *,
    fromfile: str,
    tofile: str,
    context: int = 3,
) -> str:
    """Generate a unified diff strictly from merged context windows around resolved spans."""
    if not spans:
        return ""
    context = max(0, context)
    sorted_spans = sorted(spans)

    merged_windows: list[tuple[int, int, list[PatchSpan]]] = []
    for span in sorted_spans:
        win_start, win_end = _span_window(text, span, context)
        if merged_windows and win_start <= merged_windows[-1][1]:
            prev_start, prev_end, prev_spans = merged_windows[-1]
            merged_windows[-1] = (prev_start, max(prev_end, win_end), prev_spans)
            prev_spans.append(span)
        else:
            merged_windows.append((win_start, win_end, [span]))

    out: list[str] = []
    started = False
    old_base_line = 0
    prev_win_start = 0
    line_delta = 0

    for win_start, win_end, win_spans in merged_windows:
        old_window = text[win_start:win_end]
        parts: list[str] = []
        cursor = win_start
        for start, end, replacement in win_spans:
            parts.append(text[cursor:start])
            parts.append(replacement)
            cursor = end
        parts.append(text[cursor:win_end])
        new_window = "".join(parts)

        if old_window == new_window:
            continue

        old_base_line += text.count("\n", prev_win_start, win_start)
        prev_win_start = win_start
        new_base_line = old_base_line + line_delta

        old_lines = old_window.splitlines(keepends=True)
        new_lines = new_window.splitlines(keepends=True)

        # A large supplied hunk can include thousands of lines of identical context.
        # Trim both ends before autojunk can discard those lines as anchors.
        delta = len(new_lines) - len(old_lines)
        prefix, suffix = _common_line_affixes(old_lines, new_lines)
        old_core = len(old_lines) - prefix - suffix
        new_core = len(new_lines) - prefix - suffix
        use_fallback = max(old_core, new_core) > MAX_DIFF_WINDOW_LINES

        if use_fallback:
            started = _emit_direct_replacement_hunk(
                out,
                old_lines=old_lines,
                new_lines=new_lines,
                prefix=prefix,
                suffix=suffix,
                old_base_line=old_base_line,
                new_base_line=new_base_line,
                context=context,
                fromfile=fromfile,
                tofile=tofile,
                started=started,
            )
        else:
            left = max(0, prefix - context)
            right = max(0, suffix - context)
            if left or right:
                old_lines = old_lines[left : len(old_lines) - right]
                new_lines = new_lines[left : len(new_lines) - right]
            old_offset = old_base_line + left
            new_offset = new_base_line + left
            matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=True)
            for group in matcher.get_grouped_opcodes(context):
                if not started:
                    out.append(f"--- {fromfile}\n")
                    out.append(f"+++ {tofile}\n")
                    started = True
                first, last = group[0], group[-1]
                file1_range = _format_range_unified(old_offset + first[1], old_offset + last[2])
                file2_range = _format_range_unified(new_offset + first[3], new_offset + last[4])
                out.append(f"@@ -{file1_range} +{file2_range} @@\n")
                for tag, i1, i2, j1, j2 in group:
                    if tag == "equal":
                        out.extend(" " + line for line in old_lines[i1:i2])
                    if tag in {"replace", "delete"}:
                        out.extend("-" + line for line in old_lines[i1:i2])
                    if tag in {"replace", "insert"}:
                        out.extend("+" + line for line in new_lines[j1:j2])

        line_delta += delta

    return "".join(out)
