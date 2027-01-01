"""Deterministic, all-or-nothing hunk matching on normalized text."""
from __future__ import annotations

import difflib
import re
from collections.abc import Sequence
from typing import Any

MAX_HUNKS = 64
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


def _count_span_lines(text: str, start: int, end: int) -> int:
    if end <= start:
        return 0
    return text.count("\n", start, end) + (0 if text[end - 1] == "\n" else 1)


def _advance_lines(text: str, start: int, end: int, max_lines: int) -> tuple[int, int]:
    pos = start
    lines = 0
    while pos < end and lines < max_lines:
        nl = text.find("\n", pos, end)
        lines += 1
        if nl < 0:
            return end, lines
        pos = nl + 1
    return pos, lines


def _append_bounded(out: list[str], chunk: str, chars: int, max_chars: int | None) -> tuple[int, bool]:
    if max_chars is None:
        out.append(chunk)
        return chars + len(chunk), False
    if chars + len(chunk) > max_chars:
        remaining = max_chars - chars
        if remaining > 0:
            out.append(chunk[:remaining])
            chars += remaining
        return chars, True
    out.append(chunk)
    return chars + len(chunk), False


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


def unified_diff_from_spans(
    text: str,
    spans: Sequence[PatchSpan],
    *,
    fromfile: str,
    tofile: str,
    context: int = 3,
    max_chars: int | None = None,
    max_span_lines: int | None = None,
    window_lines: int | None = None,
    truncated_suffix: str = "\n... [diff 已截断]",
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
    chars = 0
    started = False
    old_base_line = 0
    prev_win_start = 0
    line_delta = 0
    char_truncated = False
    windowed = False
    windowed_old_lines = 0
    windowed_new_lines = 0
    preview_old_lines = 0
    preview_new_lines = 0
    effective_window_lines = (
        max(1, window_lines if window_lines is not None else min(400, max_span_lines))
        if max_span_lines is not None
        else None
    )

    for win_start, win_end, win_spans in merged_windows:
        if char_truncated:
            break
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

        old_line_count = _count_span_lines(old_window, 0, len(old_window))
        new_line_count = _count_span_lines(new_window, 0, len(new_window))

        if (
            max_span_lines is not None
            and effective_window_lines is not None
            and (old_line_count > max_span_lines or new_line_count > max_span_lines)
        ):
            old_slice_end, prev_old = _advance_lines(old_window, 0, len(old_window), effective_window_lines)
            new_slice_end, prev_new = _advance_lines(new_window, 0, len(new_window), effective_window_lines)
            old_lines = old_window[:old_slice_end].splitlines(keepends=True)
            new_lines = new_window[:new_slice_end].splitlines(keepends=True)
            windowed = True
            windowed_old_lines += old_line_count
            windowed_new_lines += new_line_count
            preview_old_lines += prev_old
            preview_new_lines += prev_new
        else:
            old_lines = old_window.splitlines(keepends=True)
            new_lines = new_window.splitlines(keepends=True)

        matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
        for group in matcher.get_grouped_opcodes(context):
            if not started:
                for header in (f"--- {fromfile}\n", f"+++ {tofile}\n"):
                    chars, char_truncated = _append_bounded(out, header, chars, max_chars)
                    if char_truncated:
                        break
                started = True
                if char_truncated:
                    break
            first, last = group[0], group[-1]
            file1_range = _format_range_unified(old_base_line + first[1], old_base_line + last[2])
            file2_range = _format_range_unified(new_base_line + first[3], new_base_line + last[4])
            chars, char_truncated = _append_bounded(
                out, f"@@ -{file1_range} +{file2_range} @@\n", chars, max_chars
            )
            if char_truncated:
                break
            for tag, i1, i2, j1, j2 in group:
                if tag == "equal":
                    for line in old_lines[i1:i2]:
                        chars, char_truncated = _append_bounded(out, " " + line, chars, max_chars)
                        if char_truncated:
                            break
                    if char_truncated:
                        break
                if tag in {"replace", "delete"}:
                    for line in old_lines[i1:i2]:
                        chars, char_truncated = _append_bounded(out, "-" + line, chars, max_chars)
                        if char_truncated:
                            break
                    if char_truncated:
                        break
                if tag in {"replace", "insert"}:
                    for line in new_lines[j1:j2]:
                        chars, char_truncated = _append_bounded(out, "+" + line, chars, max_chars)
                        if char_truncated:
                            break
                    if char_truncated:
                        break
            if char_truncated:
                break

        line_delta += new_line_count - old_line_count

    result = "".join(out)
    if windowed:
        if result and not result.endswith("\n"):
            result += "\n"
        return (
            f"{result}... [diff 已截断: 变更范围 {windowed_old_lines} -> {windowed_new_lines} 行，"
            f"仅展示前 {preview_old_lines}/{preview_new_lines} 行窗口]"
        )
    if char_truncated:
        return result + truncated_suffix
    return result
