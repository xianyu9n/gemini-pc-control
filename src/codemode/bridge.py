"""Host-side IPC bridge routing guest ``ws.*`` calls through Sandbox and UndoStore.

Security invariants enforced on every RPC call:
1. All paths are resolved relative to ``workspace_root`` and verified with both
   ``deps.sandbox.check_read/check_write`` AND containment within ``workspace_root``.
2. Write methods require ``access_mode == "read_write"``.
3. L3 critical write targets (``is_critical_write_target``) are rejected
   immediately with ``PermissionError`` — scripts NEVER block waiting for PIN.
4. Every real write snapshots the file in ``deps.undo`` before atomic replace.
5. Per-run read/write/size quotas trip a circuit breaker on runaway scripts.
"""

from __future__ import annotations

import asyncio
import difflib
import fnmatch
import hashlib
import os
import re
import stat as stat_mod
import time
from collections import deque
from collections.abc import Callable
from functools import lru_cache
from pathlib import Path, PurePosixPath  # noqa: F401
from typing import TYPE_CHECKING, Any, Literal

from ..mcp_server.proc import (
    attach_cleanup_job,
    close_subprocess_transport,
    decode_console,
    hidden_subprocess_kwargs,
    read_stream_head_bounded,
    sanitized_subprocess_env,
    terminate_process_tree,
)
from ..mcp_server.tools_fs import (
    _READ_CHUNK_BYTES,
    _REGEX_PREFILTER_BYPASS_RE,
    _SEARCH_DEADLINE_LINE_STRIDE,
    MAX_SEARCH_FILE_BYTES,
    MAX_SEARCH_FILES,
    MAX_SEARCH_QUERY_CHARS,
    MAX_SEARCH_SECONDS,
    MAX_SEARCH_TOTAL_BYTES,
    SKIP_DIRS,
    SafeRegexPattern,
    _atomic_write_text,
    _count_chunk_line_breaks,
    _decode_text,
    _default_newline,
    _detect_newline,
    _encode_normalized_text,
    _is_reparse_or_symlink,
    _next_line_break_end,
    _read_bytes_with_stat,
    _validate_staged_write,
    _written_sha256,
    compile_safe_regex,
    list_directory,
)
from ..security.sandbox import SecurityError, is_critical_write_target, is_within
from .checks import run_check
from .patches import _format_range_unified, replace_hunks_with_spans, unified_diff_from_spans
from .scratch import DEFAULT_TTL, ScratchSession
from .transaction import WRITE_LOCK, WriteJournal
from .validator import ALLOWED_MODULES, ALLOWED_PATHLIB_NAMES

if TYPE_CHECKING:
    from ..mcp_server.common import ToolDeps

AccessMode = Literal["read_only", "read_write"]

DEFAULT_MAX_READ_OPS = 500
DEFAULT_MAX_WRITE_FILES = 50
DEFAULT_MAX_WRITE_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_READ_BYTES = 2 * 1024 * 1024
DEFAULT_GIT_TIMEOUT_SEC = 10.0
MAX_GIT_DIFF_CHARS = 256 * 1024
MAX_DRY_RUN_DIFF_CHARS = MAX_GIT_DIFF_CHARS
_SMALL_DRY_RUN_DIFF_CHARS = 64 * 1024
_SMALL_DRY_RUN_DIFF_LINES = 2_000
_MAX_DRY_RUN_SPAN_LINES = 2_000
_TRUNCATED_DRY_RUN_WINDOW_LINES = 400
_DRY_RUN_DIFF_TRUNCATED_SUFFIX = "\n... [dry-run diff 已截断]"
MAX_GIT_DIFF_BYTES = MAX_GIT_DIFF_CHARS * 2
MAX_GIT_STATUS_BYTES = 512 * 1024
MAX_GIT_CONFIG_BYTES = 256 * 1024
MAX_GIT_STDERR_BYTES = 64 * 1024
_NUL_CHECK_BYTES = 1_000_000
_UTF8_BOM = b"\xef\xbb\xbf"


def _truncate_dry_run_diff(diff_text: str) -> str:
    if len(diff_text) > MAX_DRY_RUN_DIFF_CHARS:
        return diff_text[:MAX_DRY_RUN_DIFF_CHARS] + _DRY_RUN_DIFF_TRUNCATED_SUFFIX
    return diff_text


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


def _format_new_file_dry_run_diff(new_text: str, *, fromfile: str, tofile: str) -> str:
    total_lines = _count_span_lines(new_text, 0, len(new_text))
    header = f"--- {fromfile}\n+++ {tofile}\n@@ -0,0 +{_format_range_unified(0, total_lines)} @@\n"
    out = [header]
    chars = len(header)
    pos = 0
    text_len = len(new_text)
    truncated = False
    while pos < text_len:
        nl = new_text.find("\n", pos)
        line_end = text_len if nl < 0 else nl + 1
        chunk = "+" + new_text[pos:line_end]
        if chars + len(chunk) > MAX_DRY_RUN_DIFF_CHARS:
            remaining = MAX_DRY_RUN_DIFF_CHARS - chars
            if remaining > 0:
                out.append(chunk[:remaining])
            truncated = True
            break
        out.append(chunk)
        chars += len(chunk)
        pos = line_end
    result = "".join(out)
    if truncated:
        return result + _DRY_RUN_DIFF_TRUNCATED_SUFFIX
    return result


def _format_windowed_dry_run_diff(
    old_text: str,
    new_text: str,
    *,
    start: int,
    old_end: int,
    new_end: int,
    old_changed_lines: int,
    new_changed_lines: int,
    fromfile: str,
    tofile: str,
    context: int = 3,
) -> str:
    ctx_start = start
    for _ in range(context):
        if ctx_start == 0:
            break
        ctx_start = old_text.rfind("\n", 0, ctx_start - 1) + 1

    base_line = old_text.count("\n", 0, ctx_start)
    old_win_end, preview_old_lines = _advance_lines(old_text, start, old_end, _TRUNCATED_DRY_RUN_WINDOW_LINES)
    new_win_end, preview_new_lines = _advance_lines(new_text, start, new_end, _TRUNCATED_DRY_RUN_WINDOW_LINES)

    old_lines = old_text[ctx_start:old_win_end].splitlines(keepends=True)
    new_lines = new_text[ctx_start:new_win_end].splitlines(keepends=True)

    out: list[str] = []
    started = False
    matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    for group in matcher.get_grouped_opcodes(context):
        # Unequal tails abutting a cut are ambiguous: a shifted line can be
        # just outside the other window. Only show edits with known right context.
        tag, _, i2, _, j2 = group[-1]
        if tag != "equal" and (
            (old_win_end < old_end and i2 == len(old_lines))
            or (new_win_end < new_end and j2 == len(new_lines))
        ):
            group.pop()
            if not group or all(op[0] == "equal" for op in group):
                continue
            _, i1, i2, j1, j2 = group[-1]
            group[-1] = ("equal", i1, min(i2, i1 + context), j1, min(j2, j1 + context))
        if not started:
            out.append(f"--- {fromfile}\n")
            out.append(f"+++ {tofile}\n")
            started = True
        first, last = group[0], group[-1]
        file1_range = _format_range_unified(base_line + first[1], base_line + last[2])
        file2_range = _format_range_unified(base_line + first[3], base_line + last[4])
        out.append(f"@@ -{file1_range} +{file2_range} @@\n")
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                out.extend(" " + line for line in old_lines[i1:i2])
            if tag in {"replace", "delete"}:
                out.extend("-" + line for line in old_lines[i1:i2])
            if tag in {"replace", "insert"}:
                out.extend("+" + line for line in new_lines[j1:j2])

    diff_body = "".join(out)
    if len(diff_body) > MAX_DRY_RUN_DIFF_CHARS:
        diff_body = diff_body[:MAX_DRY_RUN_DIFF_CHARS]
    if diff_body and not diff_body.endswith("\n"):
        diff_body += "\n"
    summary = (
        f"... [dry-run diff 已截断: 变更范围 {old_changed_lines} -> {new_changed_lines} 行，"
        f"仅展示前 {preview_old_lines}/{preview_new_lines} 行窗口]"
    )
    return diff_body + summary


def _build_write_text_dry_run_diff(old_text: str, new_text: str, *, rel_path: str) -> str:
    if old_text == new_text:
        return ""

    fromfile = f"a/{rel_path}"
    tofile = f"b/{rel_path}"

    if (
        len(old_text) <= _SMALL_DRY_RUN_DIFF_CHARS
        and len(new_text) <= _SMALL_DRY_RUN_DIFF_CHARS
        and old_text.count("\n") <= _SMALL_DRY_RUN_DIFF_LINES
        and new_text.count("\n") <= _SMALL_DRY_RUN_DIFF_LINES
    ):
        diff_text = "".join(
            difflib.unified_diff(
                old_text.splitlines(keepends=True),
                new_text.splitlines(keepends=True),
                fromfile=fromfile,
                tofile=tofile,
            )
        )
        return _truncate_dry_run_diff(diff_text)

    if not old_text:
        return _format_new_file_dry_run_diff(new_text, fromfile=fromfile, tofile=tofile)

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

    old_changed_lines = _count_span_lines(old_text, start, old_end)
    new_changed_lines = _count_span_lines(new_text, start, new_end)

    if old_changed_lines <= _MAX_DRY_RUN_SPAN_LINES and new_changed_lines <= _MAX_DRY_RUN_SPAN_LINES:
        diff_text = unified_diff_from_spans(
            old_text,
            [(start, old_end, new_text[start:new_end])],
            fromfile=fromfile,
            tofile=tofile,
        )
        return _truncate_dry_run_diff(diff_text)

    return _format_windowed_dry_run_diff(
        old_text,
        new_text,
        start=start,
        old_end=old_end,
        new_end=new_end,
        old_changed_lines=old_changed_lines,
        new_changed_lines=new_changed_lines,
        fromfile=fromfile,
        tofile=tofile,
    )


def _read_sliced_text(target: Path, start_line: int, end_line: int | None) -> str:
    """Stream 64 KiB chunks to read an inclusive 1-based line slice with early stop."""
    bytes_seen = 0
    line_breaks_seen = 0
    prev_ended_cr = False
    slice_chunks: list[bytes] = []
    collecting = start_line == 1
    invalid_range = end_line is not None and end_line < start_line

    with target.open("rb") as handle:
        while True:
            chunk = handle.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            if bytes_seen < _NUL_CHECK_BYTES:
                if b"\x00" in chunk[: _NUL_CHECK_BYTES - bytes_seen]:
                    raise ValueError("检测到 NUL 字节，文件为二进制格式，无法作为文本读取")
            bytes_seen += len(chunk)

            if not collecting:
                chunk_breaks, next_ended_cr = _count_chunk_line_breaks(chunk, prev_ended_cr)
                if line_breaks_seen + chunk_breaks < start_line - 1:
                    line_breaks_seen += chunk_breaks
                    prev_ended_cr = next_ended_cr
                    continue

            chunk_len = len(chunk)
            pos = 1 if (prev_ended_cr and chunk[0] == 0x0A) else 0

            if not collecting:
                has_cr = b"\r" in chunk
                while pos < chunk_len:
                    next_pos = _next_line_break_end(chunk, pos, has_cr)
                    if next_pos == -1:
                        pos = chunk_len
                        break
                    line_breaks_seen += 1
                    pos = next_pos
                    if line_breaks_seen == start_line - 1:
                        collecting = True
                        break
                if not collecting:
                    prev_ended_cr = chunk[-1] == 0x0D
                    continue
            else:
                has_cr = b"\r" in chunk if end_line is not None else False

            if invalid_range:
                if pos < chunk_len:
                    if start_line > 1 or bytes_seen > len(_UTF8_BOM):
                        raise ValueError("end_line 必须大于等于 start_line")
                    slice_chunks.append(chunk[pos:])
                    if not _UTF8_BOM.startswith(b"".join(slice_chunks)):
                        raise ValueError("end_line 必须大于等于 start_line")
                prev_ended_cr = chunk[-1] == 0x0D
                continue

            if end_line is None:
                if pos < chunk_len:
                    slice_chunks.append(chunk[pos:])
                prev_ended_cr = chunk[-1] == 0x0D
                continue

            slice_start = pos
            while pos < chunk_len and line_breaks_seen < end_line:
                next_pos = _next_line_break_end(chunk, pos, has_cr)
                if next_pos == -1:
                    pos = chunk_len
                    break
                line_breaks_seen += 1
                pos = next_pos

            if pos > slice_start:
                slice_chunks.append(chunk[slice_start:pos])

            if line_breaks_seen == end_line:
                break
            prev_ended_cr = chunk[-1] == 0x0D

    slice_bytes = b"".join(slice_chunks)
    if not slice_bytes or (start_line == 1 and bytes_seen == len(_UTF8_BOM) and slice_bytes == _UTF8_BOM):
        return ""
    if invalid_range:
        raise ValueError("end_line 必须大于等于 start_line")

    if slice_bytes.endswith(b"\r\n"):
        slice_bytes = slice_bytes[:-2]
    elif slice_bytes.endswith((b"\n", b"\r")):
        slice_bytes = slice_bytes[:-1]

    encodings = ("utf-8-sig", "utf-8", "gbk") if start_line == 1 else ("utf-8", "gbk")
    text = _decode_text(slice_bytes, encodings)
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text


def _normalize_rel(target: Path, root: Path) -> str:
    try:
        rel = target.relative_to(root).as_posix()
        return rel or "."
    except ValueError:
        return target.as_posix()


def _normalize_glob_pattern(pattern: str) -> str:
    return pattern.replace("\\", "/").strip()


_GLOB_WILDCARD_CHARS = frozenset("*?[")
_POSIX_SET_OPS_RE = re.compile(r"([&~|])")


def _match_always_true(_rel: str) -> bool:
    return True


def _compile_fnmatch_regex(pat: str, case_insensitive: bool) -> re.Pattern[str]:
    flags = re.IGNORECASE if case_insensitive else 0
    return re.compile(fnmatch.translate(pat), flags)


def _translate_posix_segment(seg: str) -> str:
    """Translate a single POSIX path segment (no '/') into a regex fragment."""
    if seg and all(ch == "*" for ch in seg):
        return "[^/]+"
    star = object()
    res: list[Any] = []
    i, n = 0, len(seg)
    while i < n:
        c = seg[i]
        i += 1
        if c == "*":
            if not res or res[-1] is not star:
                res.append(star)
        elif c == "?":
            res.append("[^/]")
        elif c == "[":
            j = i
            if j < n and seg[j] == "!":
                j += 1
            if j < n and seg[j] == "]":
                j += 1
            while j < n and seg[j] != "]":
                j += 1
            if j >= n:
                res.append(r"\[")
            else:
                stuff = seg[i:j]
                if "-" not in stuff:
                    stuff = stuff.replace("\\", r"\\")
                else:
                    chunks: list[str] = []
                    k = i + 2 if seg[i] == "!" else i + 1
                    while True:
                        k = seg.find("-", k, j)
                        if k < 0:
                            break
                        chunks.append(seg[i:k])
                        i = k + 1
                        k = k + 3
                    chunk = seg[i:j]
                    if chunk:
                        chunks.append(chunk)
                    else:
                        chunks[-1] += "-"
                    for k in range(len(chunks) - 1, 0, -1):
                        if chunks[k - 1][-1] > chunks[k][0]:
                            chunks[k - 1] = chunks[k - 1][:-1] + chunks[k][1:]
                            del chunks[k]
                    stuff = "-".join(
                        s.replace("\\", r"\\").replace("-", r"\-")
                        for s in chunks
                    )
                stuff = _POSIX_SET_OPS_RE.sub(r"\\\1", stuff)
                i = j + 1
                if not stuff:
                    res.append("(?!)")
                elif stuff == "!":
                    res.append("[^/]")
                elif stuff[0] == "!":
                    inner = stuff[1:]
                    if inner[0] in ("]", "-"):
                        res.append(f"(?!/)[^{inner}]")
                    else:
                        res.append(f"[^/{inner}]")
                else:
                    if stuff[0] in ("^", "["):
                        stuff = "\\" + stuff
                    char_cls = f"[{stuff}]"
                    if re.compile(char_cls).match("/") is not None:
                        res.append(f"(?!/){char_cls}")
                    else:
                        res.append(char_cls)
        else:
            res.append(re.escape(c))

    out: list[str] = []
    idx, total = 0, len(res)
    while idx < total and res[idx] is not star:
        out.append(res[idx])
        idx += 1
    while idx < total:
        idx += 1
        if idx == total:
            out.append("[^/]*")
            break
        fixed_parts: list[str] = []
        while idx < total and res[idx] is not star:
            fixed_parts.append(res[idx])
            idx += 1
        fixed = "".join(fixed_parts)
        if idx == total:
            out.append("[^/]*")
            out.append(fixed)
        else:
            out.append(f"(?>[^/]*?{fixed})")
    return "".join(out)


def _format_fnmatch_branch(pat: str, case_insensitive: bool) -> str:
    expr = fnmatch.translate(pat)
    return f"(?i:{expr})" if case_insensitive else expr


def _build_posix_segment_branch(pat: str) -> str | None:
    segments = [seg for seg in pat.split("/") if seg and seg != "."]
    if not segments:
        return None
    body = "/".join(_translate_posix_segment(seg) for seg in segments)
    return rf"(?s:(?:^|.*/){body})\Z"


@lru_cache(maxsize=256)
def _compile_glob_matcher(pat: str, case_insensitive: bool) -> Callable[[str], bool]:
    if not pat:
        return _match_always_true
    if pat.startswith("/"):
        fn_match = _compile_fnmatch_regex(pat[1:], case_insensitive).match

        def _match_anchored(rel: str) -> bool:
            return fn_match(rel) is not None

        return _match_anchored
    if "/" not in pat:
        fn_match = _compile_fnmatch_regex(pat, case_insensitive).match
        if pat.startswith("*"):
            def _match_leading_star(rel: str) -> bool:
                return fn_match(rel) is not None

            return _match_leading_star
        if "*" in pat:
            def _match_single_star(rel: str) -> bool:
                slash = rel.rfind("/")
                name = rel[slash + 1 :] if slash != -1 else rel
                return fn_match(name) is not None or fn_match(rel) is not None

            return _match_single_star

        def _match_single_name(rel: str) -> bool:
            slash = rel.rfind("/")
            return fn_match(rel[slash + 1 :] if slash != -1 else rel) is not None

        return _match_single_name
    if pat.startswith("**/"):
        rest = pat[3:]
        if "/" not in rest:
            rest_match = _compile_fnmatch_regex(rest, case_insensitive).match
            if rest.startswith("*"):
                def _match_globstar_leading_star(rel: str) -> bool:
                    return rest_match(rel) is not None

                return _match_globstar_leading_star
            if "*" in rest:
                full_match = _compile_fnmatch_regex(pat, case_insensitive).match

                def _match_globstar_single_star(rel: str) -> bool:
                    slash = rel.rfind("/")
                    name = rel[slash + 1 :] if slash != -1 else rel
                    return rest_match(name) is not None or full_match(rel) is not None

                return _match_globstar_single_star

            def _match_globstar_single_name(rel: str) -> bool:
                slash = rel.rfind("/")
                return rest_match(rel[slash + 1 :] if slash != -1 else rel) is not None

            return _match_globstar_single_name

    branches = [_format_fnmatch_branch(pat, case_insensitive)]
    if pat.startswith("**/"):
        branches.append(_format_fnmatch_branch(pat[3:], case_insensitive))
    posix_branch = _build_posix_segment_branch(pat)
    if posix_branch is not None:
        branches.append(posix_branch)
    combined_match = re.compile("|".join(branches)).match

    def _match_multi(rel: str) -> bool:
        return combined_match(rel) is not None

    return _match_multi


def _matches_glob(rel_posix: str, pattern: str, *, normalized: bool = False) -> bool:
    pat = pattern if normalized else _normalize_glob_pattern(pattern)
    return _compile_glob_matcher(pat, os.name == "nt")(rel_posix)


class WorkspaceBridge:
    """Dispatches guest ``ws.*`` JSON-RPC calls with sandbox, undo, and quota guards."""

    def __init__(
        self,
        deps: ToolDeps,
        workspace_root: Path,
        *,
        access_mode: AccessMode = "read_only",
        dry_run: bool = False,
        atomic: bool = False,
        lease_id: str | None = None,
        client_id: str | None = None,
        subject: str | None = None,
        max_read_ops: int = DEFAULT_MAX_READ_OPS,
        max_write_files: int = DEFAULT_MAX_WRITE_FILES,
        max_write_bytes: int = DEFAULT_MAX_WRITE_BYTES,
        max_read_bytes: int = DEFAULT_MAX_READ_BYTES,
    ) -> None:
        self.deps = deps
        self.workspace_root = Path(workspace_root).resolve()
        self.access_mode: AccessMode = access_mode
        self.dry_run = bool(dry_run)
        self.lease_id = lease_id
        self.client_id = client_id
        self.scratch = ScratchSession(deps.approvals, os.path.normcase(str(self.workspace_root)), client_id, subject)
        self.journal = (
            WriteJournal(deps.sandbox, deps.undo, self.workspace_root)
            if atomic and access_mode == "read_write" and not dry_run else None
        )
        self.aborted = False
        self.checks: list[dict[str, Any]] = []
        self.max_read_ops = max(1, int(max_read_ops))
        self.max_write_files = max(1, int(max_write_files))
        self.max_write_bytes = max(1024, int(max_write_bytes))
        self.max_read_bytes = max(1024, int(max_read_bytes))

        self.read_ops: int = 0
        self.write_ops: int = 0
        self.modified_files: list[str] = []
        self._modified_set: set[str] = set()
        self.undo_ids: list[str] = []
        self.denied_ops: list[dict[str, Any]] = []
        self.dry_run_diffs: list[dict[str, Any]] = []

    @property
    def ops_count(self) -> dict[str, int]:
        return {
            "read": self.read_ops,
            "write": self.write_ops,
            "total": self.read_ops + self.write_ops,
        }

    # -- Guard helpers -----------------------------------------------------
    def _deny(self, method: str, path: str | None, reason: str) -> PermissionError:
        self.denied_ops.append({
            "method": method,
            "path": path,
            "reason": reason,
        })
        return PermissionError(reason)

    def _consume_read_quota(self, method: str, path: str | None = None) -> None:
        if self.read_ops >= self.max_read_ops:
            raise self._deny(method, path, f"超出单次运行读操作配额 ({self.max_read_ops})")
        self.read_ops += 1

    def _check_write_permission_and_quota(
        self,
        method: str,
        raw_path: str,
        rel_path: str,
        byte_len: int,
        *,
        effective_dry_run: bool,
    ) -> None:
        if byte_len > self.max_write_bytes:
            raise self._deny(
                method,
                raw_path,
                f"单文件写入大小 ({byte_len} B) 超过配额上限 ({self.max_write_bytes} B)",
            )
        if not effective_dry_run:
            projected_files = len(self._modified_set | {rel_path})
            if projected_files > self.max_write_files:
                raise self._deny(
                    method,
                    raw_path,
                    f"超出单次运行可写入文件数配额 ({self.max_write_files})",
                )

    def _resolve_in_workspace(self, method: str, raw_path: str, *, for_write: bool) -> Path:
        raw = str(raw_path or ".").strip()
        if not raw or raw == ".":
            candidate = str(self.workspace_root)
        else:
            # Preserve raw string for unsafe prefix/UNC/NUL checks when absolute or special.
            norm_slash = raw.replace("/", "\\")
            if (
                "\x00" in raw
                or norm_slash.startswith("\\\\")
                or norm_slash.startswith("~")
                or os.path.isabs(raw)
                or (len(raw) >= 2 and raw[1] == ":")
            ):
                candidate = raw
            else:
                candidate = str(self.workspace_root / raw)

        try:
            resolved = (
                self.deps.sandbox.check_write(candidate)
                if for_write
                else self.deps.sandbox.check_read(candidate)
            )
        except SecurityError as exc:
            raise self._deny(method, raw_path, str(exc)) from exc

        if not is_within(resolved, self.workspace_root):
            raise self._deny(method, raw_path, f"路径超出当前 workspace_root 范围: {raw_path}")

        if for_write:
            critical_reason = is_critical_write_target(resolved)
            if critical_reason is not None:
                raise self._deny(method, raw_path, f"Code Mode 禁止写入高危目标: {critical_reason}")

        return resolved

    def _assert_write_mode(self, method: str, raw_path: str) -> None:
        if self.access_mode != "read_write":
            raise self._deny(
                method,
                raw_path,
                "当前为 read_only 模式，禁止调用写入方法（请使用 access_mode='read_write'）",
            )

    def _record_modification(self, rel_path: str, undo_id: str | None) -> None:
        self.write_ops += 1
        if rel_path not in self._modified_set:
            self._modified_set.add(rel_path)
            self.modified_files.append(rel_path)
        if undo_id:
            self.undo_ids.append(undo_id)

    # -- RPC Dispatcher ----------------------------------------------------
    async def dispatch(self, method: str, params: dict[str, Any]) -> Any:
        try:
            return await self._dispatch(method, params)
        except Exception:
            if self.journal is not None and (
                method in {"ws.apply_patch", "ws.write_text", "ws.save_state", "ws.run_check"} or self.denied_ops
            ):
                self.aborted = True
            raise

    async def _dispatch(self, method: str, params: dict[str, Any]) -> Any:
        if method == "ws.help":
            self._consume_read_quota(method)
            return self._help(params.get("topic", ""))
        if method == "ws.load_state":
            self._consume_read_quota(method)
            return self.scratch.load(params.get("key"))
        if method in ("ws.run_check", "ws.save_state"):
            self._assert_write_mode(method, "")
            if self.dry_run:
                raise self._deny(method, None, "not available in dry_run")
            self._consume_read_quota(method)
            if method == "ws.save_state":
                return self.scratch.save(params.get("key"), params.get("obj"), params.get("ttl_sec", DEFAULT_TTL))
            if len(self.checks) >= 4:
                raise self._deny(method, None, "at most four checks per run")
            try:
                result = await run_check(
                    self.deps, self.workspace_root, params.get("name"), params.get("targets"),
                    lease_id=self.lease_id, client=self.client_id,
                )
            except PermissionError as exc:
                raise self._deny(method, None, str(exc)) from exc
            self.checks.append({
                "name": params["name"], "exit_code": result["exit_code"], "timed_out": result["timed_out"],
            })
            return result
        if method == "ws.list_dir":
            return await asyncio.to_thread(self._op_list_dir, params)
        if method == "ws.glob":
            return await asyncio.to_thread(self._op_glob, params)
        if method == "ws.read_text":
            return await asyncio.to_thread(self._op_read_text, params)
        if method == "ws.grep":
            return await asyncio.to_thread(self._op_grep, params)
        if method == "ws.git_status":
            return await self._op_git_status()
        if method == "ws.git_diff":
            return await self._op_git_diff(params)
        if method == "ws.write_text":
            return await asyncio.to_thread(self._write, method, params)
        if method == "ws.apply_patch":
            return await asyncio.to_thread(self._write, method, params)
        raise ValueError(f"Unsupported workspace RPC method: {method}")

    def _write(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        effective_dry_run = self.dry_run or bool(params.get("dry_run", False))
        if effective_dry_run:
            with WRITE_LOCK:
                if self.journal and (self.aborted or self.journal.closed):
                    raise PermissionError("transaction already aborted or closed")
            if method == "ws.write_text":
                return self._op_write_text(params)
            return self._op_apply_patch(params)
        with WRITE_LOCK:
            if self.journal and (self.aborted or self.journal.closed):
                raise PermissionError("transaction already aborted or closed")
            if method == "ws.write_text":
                return self._op_write_text(params)
            return self._op_apply_patch(params)

    def _persist(
        self,
        target: Path,
        before: bytes | None,
        text: str,
        newline: str,
        *,
        preimage_stat: os.stat_result | None = None,
    ) -> str | None:
        if self.journal is not None:
            return self.journal.write(target, before, text, newline, preimage_stat=preimage_stat)
        payload = _encode_normalized_text(text, newline)
        after_hash = _written_sha256(payload, newline)
        before_sha = hashlib.sha256(before).hexdigest() if before is not None else None
        with self.deps.undo.staged_write(
            target,
            tool="run_workspace_script",
            sha256_after=after_hash,
            preimage_bytes=before,
            preimage_sha256=before_sha,
            preimage_stat=preimage_stat,
        ) as entry:
            if entry is not None and (
                entry.existed != (before is not None)
                or (before_sha is not None and entry.sha256_before != before_sha)
            ):
                raise RuntimeError("concurrent edit; refusing to overwrite")
            _atomic_write_text(
                target, payload, newline=newline,
                before_replace=lambda: _validate_staged_write(self.deps, target, entry, before_sha=before_sha),
            )
        return entry.id if entry is not None else None

    def _help(self, topic: Any) -> dict[str, str]:
        stdlib = "/".join(sorted(m for m in ALLOWED_MODULES if m != "pathlib"))
        pathlib_names = ", ".join(sorted(ALLOWED_PATHLIB_NAMES))
        sandbox_rules = (
            f"Allowed stdlib: {stdlib}, plus `from pathlib import {pathlib_names}`; "
            "forbidden: os/sys/subprocess/socket/open/eval/exec. "
            "Writes to .ps1/.bat/.exe/.git/hooks/.vscode/tasks.json or outside workspace are rejected; "
            "read_only mode rejects all write calls."
        )
        methods = {
            "help": "ws.help(topic='') -> API signatures, 'sandbox' rules, or one method",
            "sandbox": sandbox_rules,
            "list_dir": "ws.list_dir(path='.', max_depth=3, max_entries=200)",
            "glob": "ws.glob(pattern, root='.', max_results=500) — leading / anchors pattern to root",
            "read_text": "ws.read_text(path, start_line=None, end_line=None, max_bytes=None)",
            "grep": "ws.grep(pattern, path='.', is_regex=False, max_results=200, file_glob=None) — leading / anchors file_glob to path",
            "git_status": "ws.git_status()",
            "git_diff": "ws.git_diff(path=None, staged=False)",
            "load_state": "ws.load_state(key) -> scoped JSON or None; expires or clears on restart",
            "emit": "ws.emit(key, value) -> output (16 KiB total)",
        }
        if self.access_mode == "read_write":
            methods.update({
                "write_text": "ws.write_text(path, content, overwrite=True, dry_run=False)",
                "apply_patch": (
                    "ws.apply_patch(path, old_text, new_text, dry_run=False) or "
                    "ws.apply_patch(path, hunks=[{'old_text':..., 'new_text':...}], ignore_whitespace=False); "
                    "unique disjoint matches in original; optional folding of spaces/tabs only"
                ),
            })
            if not self.dry_run:
                methods.update({
                    "run_check": (
                        "ws.run_check(name, targets=[relative UTF-8 Python files]); static ruff/mypy snapshots "
                        "on Windows only, no project config/plugins, pytest disabled; one explicit "
                        "workspace_script + dev_commands lease. Nonzero exit does not itself raise; "
                        "raise on a failed check to abort atomic writes."
                    ),
                    "save_state": (
                        "ws.save_state(key, obj, ttl_sec=600) -> staged JSON, 1 MiB per key, 16 MiB total; "
                        "published on success, TTL 1..3600 s; scoped to service/workspace/client/subject"
                    ),
                })
        if topic == "":
            return methods
        if not isinstance(topic, str) or topic.removeprefix("ws.") not in methods:
            raise ValueError("unknown or unavailable API method; call ws.help()")
        name = topic.removeprefix("ws.")
        return {name: methods[name]}

    # -- L0 Read-Only Operations -------------------------------------------
    def _op_list_dir(self, params: dict[str, Any]) -> dict[str, Any]:
        raw_path = str(params.get("path", "."))
        self._consume_read_quota("ws.list_dir", raw_path)
        target = self._resolve_in_workspace("ws.list_dir", raw_path, for_write=False)
        max_depth = int(params.get("max_depth", 3))
        max_entries = int(params.get("max_entries", 200))
        return list_directory(self.deps, str(target), max_depth=max_depth, max_entries=max_entries)

    def _glob_start(self, root: Path, pattern: str | None) -> Path | None:
        """Only an explicit leading slash excludes matches below other parents."""
        if not pattern or not pattern.startswith("/"):
            return root
        current = root
        for segment in pattern[1:].split("/")[:-1]:
            if any(ch in _GLOB_WILDCARD_CHARS for ch in segment):
                break
            if not segment or segment in (".", "..") or ":" in segment or "\x00" in segment:
                return None
            candidate = current / segment
            try:
                st = candidate.lstat()
                if not stat_mod.S_ISDIR(st.st_mode) or _is_reparse_or_symlink(candidate, st=st):
                    return None
                # Recover the on-disk name on Windows, including for mixed-case queries.
                actual = candidate.resolve(strict=True)
            except (OSError, RuntimeError):
                return None
            if (
                actual != candidate or actual.name in SKIP_DIRS
                or self.deps.sandbox.is_protected_resolved(actual)
            ):
                return None
            current = actual
        return current

    def _op_glob(self, params: dict[str, Any]) -> list[str]:
        pattern = _normalize_glob_pattern(str(params.get("pattern") or ""))
        if not pattern:
            raise ValueError("glob pattern 不能为空")
        raw_root = str(params.get("root", "."))
        self._consume_read_quota("ws.glob", raw_root)
        root = self._resolve_in_workspace("ws.glob", raw_root, for_write=False)
        if not root.exists() or not root.is_dir():
            raise ValueError(f"目录不存在或不是目录: {raw_root}")
        max_results = max(1, min(int(params.get("max_results", 500)), 1000))

        matches: list[str] = []
        root_rel = _normalize_rel(root, self.workspace_root)
        ws_root_prefix = "" if root_rel == "." else f"{root_rel}/"
        start = self._glob_start(root, pattern)
        if start is None:
            return matches
        matcher = _compile_glob_matcher(pattern, os.name == "nt")
        prefix = "" if start == root else start.relative_to(root).as_posix() + "/"
        queue = deque([(start, prefix, ws_root_prefix + prefix)])
        preferred = os.path.normcase(pattern) if "/" in pattern and not pattern.startswith("/") else ""
        scanned = 0
        while queue and len(matches) < max_results and scanned < MAX_SEARCH_FILES:
            current, root_prefix, ws_prefix = queue.popleft()
            try:
                with os.scandir(current) as it:
                    items = sorted(it, key=lambda entry: entry.name.lower())
            except OSError:
                continue
            for item in items:
                if len(matches) >= max_results or scanned >= MAX_SEARCH_FILES:
                    break
                try:
                    if item.is_symlink():
                        continue
                    if item.is_dir(follow_symlinks=False):
                        if item.name in SKIP_DIRS:
                            continue
                        st = item.stat(follow_symlinks=False)
                        if _is_reparse_or_symlink(item.path, st=st) or self.deps.sandbox.is_protected_resolved(item.path):
                            continue
                        child = f"{root_prefix}{item.name}/"
                        node = (Path(item.path), child, f"{ws_prefix}{item.name}/")
                        # Prioritize the literal prefix within the file budget without
                        # excluding other directories that could contain suffix matches.
                        if preferred and preferred.startswith(os.path.normcase(child)):
                            queue.appendleft(node)
                        else:
                            queue.append(node)
                    else:
                        scanned += 1
                        rel = f"{root_prefix}{item.name}"
                        if not matcher(rel):
                            continue
                        st = item.stat(follow_symlinks=False)
                        if (
                            _is_reparse_or_symlink(item.path, st=st)
                            or self.deps.sandbox.is_protected_resolved(item.path)
                            or stat_mod.S_ISDIR(st.st_mode)
                        ):
                            continue
                        matches.append(f"{ws_prefix}{item.name}")
                except OSError:
                    continue
        return matches

    def _op_read_text(self, params: dict[str, Any]) -> str:
        raw_path = str(params.get("path") or "")
        self._consume_read_quota("ws.read_text", raw_path)
        target = self._resolve_in_workspace("ws.read_text", raw_path, for_write=False)
        if not target.exists():
            raise FileNotFoundError(f"文件不存在: {raw_path}")
        if not target.is_file():
            raise ValueError(f"不是文件: {raw_path}")

        limit_bytes = self.max_read_bytes
        if params.get("max_bytes") is not None:
            limit_bytes = max(1024, min(int(params["max_bytes"]), self.max_read_bytes))
        size = target.stat().st_size
        if size > limit_bytes:
            raise ValueError(f"文件过大 ({size} 字节)，超过读取上限 ({limit_bytes} 字节)")

        start_line = params.get("start_line")
        end_line = params.get("end_line")
        if start_line is None and end_line is None:
            raw = target.read_bytes()
            if b"\x00" in raw[:_NUL_CHECK_BYTES]:
                raise ValueError("检测到 NUL 字节，文件为二进制格式，无法作为文本读取")
            text = _decode_text(raw)
            if "\r" in text:
                text = text.replace("\r\n", "\n").replace("\r", "\n")
            return text

        start = max(1, int(start_line)) if start_line is not None else 1
        end = int(end_line) if end_line is not None else None
        return _read_sliced_text(target, start, end)

    def _op_grep(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        pattern = str(params.get("pattern") or "")
        if not pattern:
            raise ValueError("grep pattern 不能为空")
        if len(pattern) > MAX_SEARCH_QUERY_CHARS:
            raise ValueError(f"grep pattern 超过长度上限 ({MAX_SEARCH_QUERY_CHARS})")
        raw_path = str(params.get("path", "."))
        self._consume_read_quota("ws.grep", raw_path)
        root = self._resolve_in_workspace("ws.grep", raw_path, for_write=False)
        if not root.exists():
            raise FileNotFoundError(f"路径不存在: {raw_path}")

        is_regex = bool(params.get("is_regex", False))
        max_results = max(1, min(int(params.get("max_results", 200)), 500))
        raw_glob = params.get("file_glob")
        file_glob = (_normalize_glob_pattern(str(raw_glob)) or None) if raw_glob else None
        glob_matcher = _compile_glob_matcher(file_glob, os.name == "nt") if file_glob else None

        needle = ""
        regex: SafeRegexPattern | None = None
        prefilter_regex: SafeRegexPattern | None = None
        has_dollar_anchor = False
        if is_regex:
            regex = compile_safe_regex(pattern)
            if not _REGEX_PREFILTER_BYPASS_RE.search(pattern):
                prefilter_regex = compile_safe_regex(pattern, multiline=True)
            has_dollar_anchor = "$" in pattern
        else:
            needle = pattern.lower()

        has_line_break_query = not is_regex and ("\n" in needle or "\r" in needle)

        matches: list[dict[str, Any]] = []
        deadline = time.monotonic() + MAX_SEARCH_SECONDS
        scanned_files = 0
        scanned_bytes = 0

        def _scan_file(
            file_path: Path,
            *,
            st: os.stat_result | None = None,
            ws_rel: str | None = None,
            glob_checked: bool = False,
        ) -> None:
            nonlocal scanned_files, scanned_bytes
            if len(matches) >= max_results or time.monotonic() >= deadline:
                return
            if ws_rel is None:
                ws_rel = _normalize_rel(file_path, self.workspace_root)
            if not glob_checked and glob_matcher is not None:
                name = file_path.name if file_glob and file_glob.startswith("/") else ws_rel
                if not glob_matcher(name):
                    return
            if st is None:
                try:
                    st = file_path.stat()
                except OSError:
                    return
            if st.st_size > MAX_SEARCH_FILE_BYTES:
                return
            if scanned_bytes >= MAX_SEARCH_TOTAL_BYTES:
                return
            try:
                with file_path.open("rb") as handle:
                    head = handle.read(_READ_CHUNK_BYTES)
                    scanned_bytes += len(head)
                    if b"\x00" in head:
                        return
                    if len(head) == _READ_CHUNK_BYTES:
                        remaining_est = max(0, st.st_size - len(head))
                        if scanned_bytes + remaining_est > MAX_SEARCH_TOTAL_BYTES:
                            return
                        tail = handle.read(MAX_SEARCH_FILE_BYTES - len(head))
                        scanned_bytes += len(tail)
                        raw = head + tail
                        del tail
                    else:
                        raw = head
                    del head
            except OSError:
                return
            scanned_files += 1
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = raw.decode("gbk", errors="ignore")
            finally:
                del raw
            if not text:
                return

            has_bare_cr = "\r" in text and text.count("\r") != text.count("\r\n")

            if regex is None:
                if has_line_break_query:
                    return
                lower_text = text.lower()
                pos = lower_text.find(needle)
                if pos == -1:
                    return
                if len(lower_text) == len(text) and not has_bare_cr:
                    text_len = len(text)
                    line_no = 1
                    scan_pos = 0
                    next_deadline_line = _SEARCH_DEADLINE_LINE_STRIDE
                    while pos != -1:
                        line_no += text.count("\n", scan_pos, pos)
                        if line_no >= next_deadline_line:
                            if time.monotonic() >= deadline:
                                return
                            next_deadline_line = (
                                (line_no // _SEARCH_DEADLINE_LINE_STRIDE) + 1
                            ) * _SEARCH_DEADLINE_LINE_STRIDE
                        nl_before = text.rfind("\n", scan_pos, pos)
                        line_start = scan_pos if nl_before == -1 else nl_before + 1
                        line_end = text.find("\n", pos)
                        raw_end = (
                            line_end - 1
                            if line_end != -1 and line_end > line_start and text[line_end - 1] == "\r"
                            else (text_len if line_end == -1 else line_end)
                        )
                        matches.append({
                            "path": ws_rel,
                            "line": line_no,
                            "text": text[line_start:raw_end][:300],
                        })
                        if len(matches) >= max_results or line_end == -1:
                            return
                        scan_pos = line_end + 1
                        line_no += 1
                        pos = lower_text.find(needle, scan_pos)
                    return
            elif (
                prefilter_regex is not None
                and not (has_dollar_anchor and "\r" in text)
                and not has_bare_cr
            ):
                text_len = len(text)
                line_no = 1
                scan_pos = 0
                skip_until = 0
                next_deadline_line = _SEARCH_DEADLINE_LINE_STRIDE
                for m in prefilter_regex.finditer(text):
                    start = m.start()
                    end = m.end()
                    if start < skip_until:
                        continue
                    if start == text_len and end == text_len and text[-1] == "\n":
                        return
                    line_no += text.count("\n", scan_pos, start)
                    if line_no >= next_deadline_line:
                        if time.monotonic() >= deadline:
                            return
                        next_deadline_line = (
                            (line_no // _SEARCH_DEADLINE_LINE_STRIDE) + 1
                        ) * _SEARCH_DEADLINE_LINE_STRIDE
                    nl_before = text.rfind("\n", scan_pos, start)
                    line_start = scan_pos if nl_before == -1 else nl_before + 1
                    line_end = text.find("\n", start)
                    raw_end = (
                        line_end - 1
                        if line_end != -1 and line_end > line_start and text[line_end - 1] == "\r"
                        else (text_len if line_end == -1 else line_end)
                    )
                    if end <= raw_end:
                        matches.append({
                            "path": ws_rel,
                            "line": line_no,
                            "text": text[line_start:raw_end][:300],
                        })
                        if len(matches) >= max_results or line_end == -1:
                            return
                        scan_pos = line_end + 1
                        skip_until = scan_pos
                        line_no += 1
                    else:
                        cur_start = line_start
                        cur_end = line_end
                        cur_line_no = line_no
                        while True:
                            if cur_line_no >= next_deadline_line:
                                if time.monotonic() >= deadline:
                                    return
                                next_deadline_line = (
                                    (cur_line_no // _SEARCH_DEADLINE_LINE_STRIDE) + 1
                                ) * _SEARCH_DEADLINE_LINE_STRIDE
                            cur_raw_end = (
                                cur_end - 1
                                if cur_end != -1 and cur_end > cur_start and text[cur_end - 1] == "\r"
                                else (text_len if cur_end == -1 else cur_end)
                            )
                            raw_line = text[cur_start:cur_raw_end]
                            if regex.search(raw_line) is not None:
                                matches.append({
                                    "path": ws_rel,
                                    "line": cur_line_no,
                                    "text": raw_line[:300],
                                })
                                if len(matches) >= max_results:
                                    return
                                skip_until = text_len + 1 if cur_end == -1 else cur_end + 1
                            if cur_end == -1 or cur_end + 1 > end:
                                scan_pos = cur_start
                                line_no = cur_line_no
                                break
                            next_start = cur_end + 1
                            scan_pos = next_start
                            line_no = cur_line_no + 1
                            if next_start == end:
                                break
                            cur_start = next_start
                            cur_line_no += 1
                            cur_end = text.find("\n", cur_start)
                return

            for idx, line in enumerate(text.splitlines(), start=1):
                if (idx & (_SEARCH_DEADLINE_LINE_STRIDE - 1)) == 0 and time.monotonic() >= deadline:
                    return
                hit = bool(regex.search(line)) if regex is not None else (needle in line.lower())
                if hit:
                    matches.append({
                        "path": ws_rel,
                        "line": idx,
                        "text": line[:300],
                    })
                    if len(matches) >= max_results:
                        return

        if root.is_file():
            _scan_file(root)
            return matches

        root_rel = _normalize_rel(root, self.workspace_root)
        root_prefix = "" if root_rel == "." else f"{root_rel}/"
        start = self._glob_start(root, file_glob)
        if start is None:
            return matches
        start_prefix = "" if start == self.workspace_root else start.relative_to(self.workspace_root).as_posix() + "/"
        match_offset = len(root_prefix) if file_glob and file_glob.startswith("/") else 0
        queue = deque([(start, start_prefix)])
        while (
            queue
            and len(matches) < max_results
            and scanned_files < MAX_SEARCH_FILES
            and scanned_bytes < MAX_SEARCH_TOTAL_BYTES
        ):
            if time.monotonic() >= deadline:
                break
            current, rel_prefix = queue.popleft()
            try:
                with os.scandir(current) as it:
                    items = sorted(it, key=lambda entry: entry.name.lower())
            except OSError:
                continue
            for item in items:
                if (
                    len(matches) >= max_results
                    or scanned_files >= MAX_SEARCH_FILES
                    or scanned_bytes >= MAX_SEARCH_TOTAL_BYTES
                    or time.monotonic() >= deadline
                ):
                    break
                try:
                    if item.is_symlink():
                        continue
                    ws_rel = f"{rel_prefix}{item.name}"
                    if item.is_dir(follow_symlinks=False):
                        if item.name in SKIP_DIRS:
                            continue
                        st = item.stat(follow_symlinks=False)
                        if _is_reparse_or_symlink(item.path, st=st) or self.deps.sandbox.is_protected_resolved(item.path):
                            continue
                        queue.append((Path(item.path), f"{ws_rel}/"))
                    else:
                        if glob_matcher is not None and not glob_matcher(ws_rel[match_offset:]):
                            continue
                        st = item.stat(follow_symlinks=False)
                        if _is_reparse_or_symlink(item.path, st=st) or self.deps.sandbox.is_protected_resolved(item.path):
                            continue
                        if not stat_mod.S_ISREG(st.st_mode):
                            continue
                        _scan_file(Path(item.path), st=st, ws_rel=ws_rel, glob_checked=True)
                except OSError:
                    continue
        return matches

    async def _run_bounded_git_proc(
        self,
        argv: list[str],
        *,
        env: dict[str, str],
        max_stdout_bytes: int,
        max_stderr_bytes: int,
        timeout_message: str,
    ) -> tuple[int, bytes, bool, bytes, bool]:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            cwd=str(self.workspace_root),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            **hidden_subprocess_kwargs(),
        )
        job = attach_cleanup_job(proc.pid)

        async def _collect() -> tuple[bytes, bool, bytes, bool]:
            (out_b, out_t), (err_b, err_t) = await asyncio.gather(
                read_stream_head_bounded(proc.stdout, max_stdout_bytes),
                read_stream_head_bounded(proc.stderr, max_stderr_bytes),
            )
            await proc.wait()
            return out_b, out_t, err_b, err_t

        try:
            stdout_b, stdout_truncated, stderr_b, stderr_truncated = await asyncio.wait_for(
                _collect(),
                timeout=DEFAULT_GIT_TIMEOUT_SEC,
            )
        except asyncio.TimeoutError:
            if job is not None:
                job.terminate(1)
                job.close()
                job = None
            await terminate_process_tree(proc)
            raise TimeoutError(timeout_message) from None
        finally:
            if job is not None:
                job.close()
            close_subprocess_transport(proc)
        return proc.returncode or 0, stdout_b, stdout_truncated, stderr_b, stderr_truncated

    async def _git_readonly_config_overrides(self, env: dict[str, str]) -> list[str]:
        """Enumerate local/included filter.* and diff.* keys and build -c neutralization flags."""
        rc, stdout_b, stdout_truncated, stderr_b, stderr_truncated = await self._run_bounded_git_proc(
            [
                "git",
                "--no-pager",
                "config",
                "--includes",
                "--name-only",
                "--get-regexp",
                r"^(filter|diff)\.",
            ],
            env=env,
            max_stdout_bytes=MAX_GIT_CONFIG_BYTES,
            max_stderr_bytes=MAX_GIT_STDERR_BYTES,
            timeout_message="git config 枚举超时",
        )
        if rc == 1:
            return []
        if rc != 0:
            err = decode_console(stderr_b, truncated=stderr_truncated).strip()
            raise RuntimeError(err or f"git config 枚举失败 (exit={rc})")
        if stdout_truncated:
            raise RuntimeError("git config 枚举输出过长，无法安全禁用全部 filter/diff 配置")

        overrides: list[str] = []
        seen_keys: set[str] = set()
        filter_drivers: list[str] = []
        seen_drivers: set[str] = set()

        for raw_line in decode_console(stdout_b).splitlines():
            key = raw_line.strip()
            if not key:
                continue
            first_dot = key.find(".")
            last_dot = key.rfind(".")
            if first_dot <= 0 or last_dot <= first_dot:
                continue
            section = key[:first_dot].lower()
            driver = key[first_dot + 1 : last_dot]
            leaf = key[last_dot + 1 :].lower()

            if section == "filter":
                if leaf in {"clean", "smudge", "process"}:
                    if key not in seen_keys:
                        seen_keys.add(key)
                        overrides.extend(["-c", f"{key}="])
                    if driver not in seen_drivers:
                        seen_drivers.add(driver)
                        filter_drivers.append(driver)
                elif leaf == "required":
                    if driver not in seen_drivers:
                        seen_drivers.add(driver)
                        filter_drivers.append(driver)
            elif section == "diff":
                if leaf in {"command", "textconv"} and key not in seen_keys:
                    seen_keys.add(key)
                    overrides.extend(["-c", f"{key}="])

        for driver in filter_drivers:
            overrides.extend(["-c", f"filter.{driver}.required=false"])
        return overrides

    async def _run_git_readonly(
        self,
        args: list[str],
        *,
        max_stdout_bytes: int = MAX_GIT_STATUS_BYTES,
        max_stderr_bytes: int = MAX_GIT_STDERR_BYTES,
    ) -> tuple[int, str, str, bool]:
        env = sanitized_subprocess_env()
        for var in list(env):
            if var.upper() in {
                "GIT_CONFIG_PARAMETERS",
                "GIT_CONFIG_COUNT",
                "GIT_EXTERNAL_DIFF",
                "GIT_PAGER",
                "GIT_SSH",
                "GIT_SSH_COMMAND",
            }:
                env.pop(var, None)
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        env["GIT_CONFIG_GLOBAL"] = os.devnull
        env["GIT_TERMINAL_PROMPT"] = "0"
        dynamic_overrides = await self._git_readonly_config_overrides(env)
        rc, stdout_b, stdout_truncated, stderr_b, stderr_truncated = await self._run_bounded_git_proc(
            [
                "git",
                "--no-pager",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "diff.external=",
                "-c",
                "core.pager=cat",
                "-c",
                "core.sshCommand=",
                "-c",
                f"core.hooksPath={os.devnull}",
                "-c",
                f"core.attributesFile={os.devnull}",
                "-c",
                "protocol.ext.allow=never",
                *dynamic_overrides,
                *args,
            ],
            env=env,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
            timeout_message="git 只读命令执行超时",
        )
        return (
            rc,
            decode_console(stdout_b, truncated=stdout_truncated),
            decode_console(stderr_b, truncated=stderr_truncated),
            stdout_truncated,
        )

    async def _op_git_status(self) -> dict[str, Any]:
        self._consume_read_quota("ws.git_status", ".")
        rc, out, err, truncated = await self._run_git_readonly(
            ["status", "--porcelain=v1", "-b"],
            max_stdout_bytes=MAX_GIT_STATUS_BYTES,
            max_stderr_bytes=MAX_GIT_STDERR_BYTES,
        )
        if rc != 0:
            raise RuntimeError(err.strip() or f"git status 失败 (exit={rc})")
        if truncated:
            last_nl = out.rfind("\n")
            out = out[: last_nl + 1] if last_nl != -1 else ""
        lines = out.splitlines()
        branch = ""
        entries: list[dict[str, str]] = []
        for line in lines:
            if line.startswith("## "):
                branch = line[3:].strip()
            elif len(line) >= 4:
                entries.append({"status": line[:2], "path": line[3:]})
        return {
            "branch": branch,
            "clean": len(entries) == 0 and not truncated,
            "entries": entries,
            "raw": out,
            "truncated": truncated,
        }

    async def _op_git_diff(self, params: dict[str, Any]) -> str:
        raw_path = params.get("path")
        self._consume_read_quota("ws.git_diff", str(raw_path) if raw_path else ".")
        args = ["diff", "--no-ext-diff", "--no-textconv"]
        if bool(params.get("staged", False)):
            args.append("--cached")
        if raw_path:
            target = self._resolve_in_workspace("ws.git_diff", str(raw_path), for_write=False)
            args.extend(["--", _normalize_rel(target, self.workspace_root)])
        rc, out, err, truncated = await self._run_git_readonly(
            args,
            max_stdout_bytes=MAX_GIT_DIFF_BYTES,
            max_stderr_bytes=MAX_GIT_STDERR_BYTES,
        )
        if rc != 0:
            raise RuntimeError(err.strip() or f"git diff 失败 (exit={rc})")
        if truncated or len(out) > MAX_GIT_DIFF_CHARS:
            return out[:MAX_GIT_DIFF_CHARS] + "\n... [git diff 已截断]"
        return out

    # -- L1 Reversible Write Operations ------------------------------------
    def _op_write_text(self, params: dict[str, Any]) -> dict[str, Any]:
        raw_path = str(params.get("path") or "")
        content = params.get("content")
        if not isinstance(content, str):
            raise ValueError("write_text 的 content 必须是字符串")
        overwrite = bool(params.get("overwrite", True))
        call_dry_run = bool(params.get("dry_run", False))
        effective_dry_run = self.dry_run or call_dry_run

        self._assert_write_mode("ws.write_text", raw_path)
        target = self._resolve_in_workspace("ws.write_text", raw_path, for_write=True)
        rel_path = _normalize_rel(target, self.workspace_root)

        encoded = content.encode("utf-8")
        self._check_write_permission_and_quota(
            "ws.write_text",
            raw_path,
            rel_path,
            len(encoded),
            effective_dry_run=effective_dry_run,
        )

        existed = target.exists()
        if existed and target.is_dir():
            raise ValueError(f"目标是目录，不能写入: {raw_path}")
        if existed and not overwrite:
            raise FileExistsError(f"目标已存在且 overwrite=False: {raw_path}")

        newline = _default_newline(target)
        raw_old: bytes | None = None
        preimage_stat: os.stat_result | None = None
        if existed:
            if self.journal and target.stat().st_size > self.max_read_bytes:
                raise ValueError("atomic preimage exceeds read budget")
            raw_old, preimage_stat = _read_bytes_with_stat(target)
            if b"\x00" not in raw_old[:1_000_000]:
                newline = _detect_newline(raw_old, target)

        norm_new = content.replace("\r\n", "\n").replace("\r", "\n") if "\r" in content else content

        if effective_dry_run:
            old_text = ""
            if raw_old is not None and b"\x00" not in raw_old[:_NUL_CHECK_BYTES]:
                old_text = _decode_text(raw_old).replace("\r\n", "\n").replace("\r", "\n")
            diff_text = _build_write_text_dry_run_diff(old_text, norm_new, rel_path=rel_path)
            self.dry_run_diffs.append({"path": rel_path, "created": not existed, "diff": diff_text})
            return {
                "path": rel_path,
                "dry_run": True,
                "created": not existed,
                "diff": diff_text,
            }

        undo_id = self._persist(target, raw_old, norm_new, newline, preimage_stat=preimage_stat)
        self._record_modification(rel_path, undo_id)
        return {
            "path": rel_path,
            "dry_run": False,
            "created": not existed,
            "bytes": target.stat().st_size,
            "undo_id": undo_id,
        }

    def _op_apply_patch(self, params: dict[str, Any]) -> dict[str, Any]:
        raw_path = str(params.get("path") or "")
        call_dry_run = bool(params.get("dry_run", False))
        effective_dry_run = self.dry_run or call_dry_run

        self._assert_write_mode("ws.apply_patch", raw_path)
        target = self._resolve_in_workspace("ws.apply_patch", raw_path, for_write=True)
        rel_path = _normalize_rel(target, self.workspace_root)

        if not target.exists():
            raise FileNotFoundError(f"文件不存在: {raw_path}")
        if not target.is_file():
            raise ValueError(f"不是文件: {raw_path}")
        if target.stat().st_size > self.max_read_bytes:
            raise ValueError(f"文件过大，超过 apply_patch 上限 ({self.max_read_bytes} 字节)")

        raw_old, preimage_stat = _read_bytes_with_stat(target)
        if b"\x00" in raw_old[:1_000_000]:
            raise ValueError("检测到二进制文件，不能使用 apply_patch")
        newline = _detect_newline(raw_old, target)
        current_text = _decode_text(raw_old).replace("\r\n", "\n").replace("\r", "\n")

        updated_text, spans = replace_hunks_with_spans(current_text, params)
        self._check_write_permission_and_quota(
            "ws.apply_patch",
            raw_path,
            rel_path,
            len(updated_text.encode("utf-8")),
            effective_dry_run=effective_dry_run,
        )

        diff_text = unified_diff_from_spans(
            current_text,
            spans,
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
        )

        if effective_dry_run:
            self.dry_run_diffs.append({"path": rel_path, "created": False, "diff": diff_text})
            return {
                "path": rel_path,
                "dry_run": True,
                "diff": diff_text,
            }

        undo_id = self._persist(target, raw_old, updated_text, newline, preimage_stat=preimage_stat)
        self._record_modification(rel_path, undo_id)
        return {
            "path": rel_path,
            "dry_run": False,
            "bytes": target.stat().st_size,
            "diff": diff_text,
            "undo_id": undo_id,
        }
