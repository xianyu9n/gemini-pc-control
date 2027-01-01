"""Deterministic, all-or-nothing hunk matching on normalized text."""
from __future__ import annotations

import difflib
import re
from collections.abc import Iterator, Sequence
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


def _common_prefix_len(left: str, right: str) -> int:
    limit = min(len(left), len(right))
    prefix = 0
    chunk = 65_536
    while prefix < limit:
        step = min(chunk, limit - prefix)
        if left[prefix : prefix + step] == right[prefix : prefix + step]:
            prefix += step
        elif chunk > 1:
            chunk //= 2
        else:
            break
    return prefix


def _common_suffix_len(left: str, right: str, prefix: int) -> int:
    left_len = len(left)
    right_len = len(right)
    limit = min(left_len - prefix, right_len - prefix)
    suffix = 0
    chunk = 65_536
    while suffix < limit:
        step = min(chunk, limit - suffix)
        if left[left_len - suffix - step : left_len - suffix] == right[right_len - suffix - step : right_len - suffix]:
            suffix += step
        elif chunk > 1:
            chunk //= 2
        else:
            break
    return suffix


def _changed_line_bounds(old_text: str, new_text: str) -> tuple[int, int, int]:
    """Trim identical whole lines before choosing a preview or matching repetitive input."""
    prefix = _common_prefix_len(old_text, new_text)
    suffix = _common_suffix_len(old_text, new_text, prefix)

    start = prefix if (prefix == 0 or old_text[prefix - 1] == "\n") else old_text.rfind("\n", 0, prefix) + 1
    old_len = len(old_text)
    new_len = len(new_text)
    old_end = old_len - suffix
    new_end = new_len - suffix

    if suffix > 0:
        old_at_boundary = old_end == 0 or old_text[old_end - 1] == "\n"
        new_at_boundary = new_end == 0 or new_text[new_end - 1] == "\n"
        if not (old_at_boundary and new_at_boundary):
            nl = old_text.find("\n", old_end)
            if nl < 0:
                old_end = old_len
                new_end = new_len
            else:
                delta = (nl + 1) - old_end
                old_end += delta
                new_end += delta

    return start, old_end, new_end


def _with_diff_notice(body: str, notice: str, limit: int | None) -> str:
    """Keep the notice inside the same character budget as the diff."""
    if limit is None:
        return body + notice
    if limit < len(notice):
        return "…" if limit > 0 else ""
    return body[: limit - len(notice)] + notice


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


def _overlaps_tail(lines: list[str], tail: tuple[str, int] | None) -> bool:
    """Check whether a preview edge might just have shifted beyond the other cut."""
    if not lines or tail is None:
        return False
    text, pos = tail
    candidates = set(lines)
    while pos < len(text):
        nl = text.find("\n", pos)
        end = len(text) if nl < 0 else nl + 1
        if text[pos:end] in candidates:
            return True
        pos = end
    return False


def _hunk_lines(
    old: list[str], new: list[str], *, old_base: int, new_base: int, context: int,
    old_tail: tuple[str, int] | None, new_tail: tuple[str, int] | None,
) -> Iterator[str]:
    if max(len(old), len(new)) > MAX_DIFF_WINDOW_LINES + 2 * context:
        # Unwindowed callers still get a linear-time replacement for very large edits.
        prefix, suffix = _common_line_affixes(old, new)
        old_stop, new_stop = len(old) - suffix, len(new) - suffix
        yield (
            f"@@ -{_format_range_unified(old_base, old_base + len(old))} "
            f"+{_format_range_unified(new_base, new_base + len(new))} @@\n"
        )
        for idx, line in enumerate(old):
            if idx < prefix:
                yield " " + line
            elif idx < old_stop:
                yield "-" + line
        for idx in range(prefix, new_stop):
            yield "+" + new[idx]
        for idx in range(old_stop, len(old)):
            yield " " + old[idx]
        return

    matcher = difflib.SequenceMatcher(None, old, new, autojunk=True)
    for group in matcher.get_grouped_opcodes(context):
        tag, a, b, c, d = group[-1]
        if tag != "equal" and (
            (b == len(old) and _overlaps_tail(new[c:d], old_tail))
            or (d == len(new) and _overlaps_tail(old[a:b], new_tail))
        ):
            # Suppress only the uncertain terminal edit, keeping earlier anchored ones.
            group.pop()
            if not any(op[0] != "equal" for op in group):
                continue
            _, a, b, c, d = group[-1]
            group[-1] = ("equal", a, min(b, a + context), c, min(d, c + context))
        first, last = group[0], group[-1]
        old_range = _format_range_unified(old_base + first[1], old_base + last[2])
        new_range = _format_range_unified(new_base + first[3], new_base + last[4])
        yield f"@@ -{old_range} +{new_range} @@\n"
        for tag, a, b, c, d in group:
            if tag == "equal":
                for idx in range(a, b):
                    yield " " + old[idx]
            if tag in {"replace", "delete"}:
                for idx in range(a, b):
                    yield "-" + old[idx]
            if tag in {"replace", "insert"}:
                for idx in range(c, d):
                    yield "+" + new[idx]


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
    if not spans or (max_chars is not None and max_chars <= 0):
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
    old_base = prev_start = line_delta = 0
    total_old = total_new = shown_old = shown_new = 0
    for win_start, win_end, win_spans in merged_windows:
        old_window = text[win_start:win_end]
        parts: list[str] = []
        cursor = win_start
        for start, end, replacement in win_spans:
            parts.extend((text[cursor:start], replacement))
            cursor = end
        parts.append(text[cursor:win_end])
        new_window = "".join(parts)
        if old_window == new_window:
            continue

        start, old_end, new_end = _changed_line_bounds(old_window, new_window)
        old_count = _count_span_lines(old_window, start, old_end)
        new_count = _count_span_lines(new_window, start, new_end)
        left = start
        for _ in range(context):
            if left == 0:
                break
            left = old_window.rfind("\n", 0, left - 1) + 1

        if max_span_lines is not None and max(old_count, new_count) > max_span_lines:
            size = max(1, min(window_lines or 400, max_span_lines, MAX_DIFF_WINDOW_LINES))
            old_cut, n_old = _advance_lines(old_window, start, old_end, size)
            new_cut, n_new = _advance_lines(new_window, start, new_end, size)
            total_old += old_count
            total_new += new_count
            shown_old += n_old
            shown_new += n_new
        else:
            old_cut, _ = _advance_lines(old_window, old_end, len(old_window), context)
            new_cut, _ = _advance_lines(new_window, new_end, len(new_window), context)

        old_base += text.count("\n", prev_start, win_start + left)
        prev_start = win_start + left
        chunks = _hunk_lines(
            old_window[left:old_cut].splitlines(keepends=True),
            new_window[left:new_cut].splitlines(keepends=True),
            old_base=old_base, new_base=old_base + line_delta, context=context,
            old_tail=(old_window, old_cut) if old_cut < old_end else None,
            new_tail=(new_window, new_cut) if new_cut < new_end else None,
        )
        for chunk in chunks:
            if not out:
                header = f"--- {fromfile}\n+++ {tofile}\n"
                out.append(header)
                chars = len(header)
            if max_chars is not None and chars + len(chunk) > max_chars:
                out.append(chunk[: max(0, max_chars - chars)])
                return _with_diff_notice("".join(out), truncated_suffix, max_chars)
            out.append(chunk)
            chars += len(chunk)
        # A later window starts after the entire edit, including lines outside its preview.
        line_delta += new_count - old_count

    body = "".join(out)
    if total_old or total_new:
        notice = (
            f"... [diff 已截断: 变更范围 {total_old} -> {total_new} 行，"
            f"仅展示前 {shown_old}/{shown_new} 行窗口]"
        )
        if body and not body.endswith("\n"):
            notice = "\n" + notice
        return _with_diff_notice(body, notice, max_chars)
    return body
