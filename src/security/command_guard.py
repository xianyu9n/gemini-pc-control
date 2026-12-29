"""Destructive-command interception and SSRF validation.

Design rules:
* Destructive patterns are matched lexically (after normalizing wrappers,
  quotes, paths and flags) so normal development commands (Format-Table,
  git log --format=%H, Get-ChildItem -Recurse) are never blocked while
  bypass attempts (cmd /c, absolute paths, reordered flags, PowerShell aliases
  and flag abbreviations, C:\\* wildcards) are reliably caught.
* URLs are validated by literal IP + DNS resolution against private /
  link-local / loopback / NAT64 ranges before download and before every
  redirect hop.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from .sandbox import SecurityError
from .shell_tokens import strip_exe_name, tokenize_segment, unwrap_command_tokens

# ---------------------------------------------------------------------------
# Command guard
# ---------------------------------------------------------------------------
_FALLBACK_SEGMENT_SPLIT = re.compile(r"[;\r\n(){}]+|(?<![<>])&(?![>])|(?<!>)\|")
_MAX_NESTED_DEPTH = 4
_PARAM_EXPANSION_BREAK_CHARS = frozenset({";", "&", "|", "\r", "\n", "(", ")", "{", "`"})

_DISK_CMD_BLOCKERS = {
    "format-volume": "格式化磁盘（PowerShell 磁盘命令）",
    "clear-disk": "格式化磁盘（PowerShell 磁盘命令）",
    "initialize-disk": "格式化磁盘（PowerShell 磁盘命令）",
    "diskpart": "磁盘分区工具（diskpart）",
    "shutdown": "系统电源命令",
    "stop-computer": "系统电源命令",
    "restart-computer": "系统电源命令",
    "bcdedit": "启动配置修改（bcdedit）",
    "sdelete": "磁盘擦除工具",
}

_PWSH_REMOVE_CMDS = frozenset({"remove-item", "ri", "rm", "del", "rd", "rmdir", "erase"})
_PWSH_PATH_PARAM_NAMES = ("-path", "-literalpath", "-pspath")
_PWSH_PATH_PARAM_ALIASES = frozenset({"-lp"})
_HOME_ROOT_PREFIXES = ("~", "$home", "${home}", "$env:userprofile", "%userprofile%")
_PWSH_TRUE_SWITCH_VALUES = frozenset({"$true", "true", "1"})
_REG_HIVES = frozenset({
    "hklm", "hkcu", "hkcr", "hku", "hkcc",
    "hkey_local_machine", "hkey_current_user", "hkey_classes_root",
    "hkey_users", "hkey_current_config",
})


def _strip_exe_name(token: str) -> str:
    return strip_exe_name(token)


def _tokenize_segment(segment: str, *, posix: bool = True) -> list[str]:
    return tokenize_segment(segment, posix=posix).tokens


def _unwrap_tokens(tokens: list[str], *, is_pwsh: bool = False) -> list[str]:
    """Strip common shell wrapper prefixes and inline env assignments to inspect the real command."""
    return unwrap_command_tokens(tokens, is_pwsh=is_pwsh).tokens


def _resolve_relative_parts(rel_path: str) -> list[str]:
    """Resolve ``.`` and ``..`` segments (clamping at root) and strip a trailing ``*`` wildcard."""
    parts: list[str] = []
    for seg in rel_path.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    if parts and parts[-1] == "*":
        parts.pop()
    return parts


def _strip_pwsh_path_param_prefix(token: str) -> str:
    """Strip a leading PowerShell colon-delimited path parameter prefix (e.g. ``-Path:`` or ``-LP:``)."""
    t = token.strip()
    if not t.startswith("-") or t.startswith("--") or ":" not in t:
        return t
    prefix, value = t.split(":", 1)
    low = prefix.lower()
    if len(low) >= 2 and (
        low in _PWSH_PATH_PARAM_ALIASES
        or any(name.startswith(low) for name in _PWSH_PATH_PARAM_NAMES)
    ):
        return value.strip()
    return t


def _is_root_target(token: str) -> bool:
    t = _strip_pwsh_path_param_prefix(token).strip().strip('"').strip("'")
    if not t:
        return False
    norm = re.sub(r"/+", "/", t.replace("\\", "/"))
    low = norm.lower()

    # Home directory expansions: ~, ~/*, $HOME/*, ${HOME}/*, %USERPROFILE%\*, $env:USERPROFILE\*
    for prefix in _HOME_ROOT_PREFIXES:
        if low == prefix:
            return True
        if low.startswith(prefix + "/"):
            return len(_resolve_relative_parts(low[len(prefix) + 1 :])) == 0

    # Windows drive roots: C:, C:\, C:\*, C:\., C:/./, C:\tmp\..
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
        if len(norm) == 2:
            return True
        if norm[2] == "/":
            return len(_resolve_relative_parts(norm[3:])) == 0
        return False

    # POSIX roots (/, //, /., /./*, /.., /tmp/..) and MSYS drive roots (/c, /c/, /c/., /c/*)
    if norm.startswith("/"):
        parts = _resolve_relative_parts(norm[1:])
        if not parts:
            return True
        if len(parts) == 1 and len(parts[0]) == 1 and parts[0].isalpha():
            return True
        return False

    return False


def _strip_pwsh_true_switch(token: str) -> str | None:
    """Strip truthy PowerShell switch suffixes (:$true, :true, :1); return None for falsy values."""
    low = token.lower()
    if ":" not in low:
        return low
    flag, val = low.split(":", 1)
    if val in _PWSH_TRUE_SWITCH_VALUES:
        return flag
    return None


def _is_recursive_flag(token: str) -> bool:
    low = _strip_pwsh_true_switch(token)
    if low is None:
        return False
    if low in {"/s", "--recursive"}:
        return True
    if low.startswith("-") and not low.startswith("--") and len(low) >= 2:
        # PowerShell abbreviation (-r, -rec, -recurse) or POSIX combined short flags (-rf, -r)
        if "-recurse".startswith(low):
            return True
        if "r" in low[1:] and low[1:].isalpha():
            return True
    return False


def _is_force_flag(token: str) -> bool:
    low = _strip_pwsh_true_switch(token)
    if low is None:
        return False
    if low in {"/f", "/q", "--force"}:
        return True
    if low.startswith("-") and not low.startswith("--") and len(low) >= 2:
        if "-force".startswith(low) and len(low) >= 3:
            return True
        if "f" in low[1:] and low[1:].isalpha():
            return True
    return False


def _extract_reg_hive(key_token: str) -> str:
    key_path = key_token.strip().strip('"').strip("'").replace("\\", "/")
    if key_path.startswith("//"):
        rest = key_path.lstrip("/")
        key_path = rest.split("/", 1)[1] if "/" in rest else ""
    return key_path.split("/", 1)[0].lower()


def _check_unwrapped_tokens(tokens: list[str], raw_segment: str) -> None:
    if not tokens:
        return
    cmd = _strip_exe_name(tokens[0])
    args = tokens[1:]

    # Direct single-command destructive blockers
    if cmd in _DISK_CMD_BLOCKERS:
        raise SecurityError("已拦截高危命令: " + _DISK_CMD_BLOCKERS[cmd] + " -> " + raw_segment[:120])

    # format C: / format.com C: / format /Q C:
    if cmd == "format":
        for arg in args:
            cleaned = arg.strip().strip('"').strip("'")
            if re.match(r"^[a-zA-Z]:", cleaned):
                raise SecurityError("已拦截高危命令: 格式化磁盘（format " + cleaned + "）")

    # reg delete HKLM/HKCU/HKEY_LOCAL_MACHINE/\\host\HKLM/...
    if cmd == "reg" and len(args) >= 2 and args[0].lower() == "delete":
        hive = _extract_reg_hive(args[1])
        if hive in _REG_HIVES:
            raise SecurityError("已拦截高危命令: 破坏性注册表删除 -> " + raw_segment[:120])

    # vssadmin delete shadows
    if cmd == "vssadmin" and len(args) >= 2 and args[0].lower() == "delete" and args[1].lower() == "shadows":
        raise SecurityError("已拦截高危命令: 删除卷影副本（vssadmin）")

    # cipher /w
    if cmd == "cipher" and any(a.lower().startswith("/w") for a in args):
        raise SecurityError("已拦截高危命令: 磁盘擦除工具（cipher /w）")

    # Destructive root deletion: rm / rd / rmdir / del / erase / Remove-Item / ri
    if cmd in _PWSH_REMOVE_CMDS:
        has_recurse = any(_is_recursive_flag(a) for a in args)
        has_root = any(_is_root_target(a) for a in args)
        # Skip flag values only if a flag explicitly takes a path: check every arg token for root target
        if cmd == "rm":
            if has_recurse and has_root:
                raise SecurityError("已拦截高危命令: 毁灭性删除（rm 根目录或主目录）")
        elif cmd in {"rd", "rmdir"}:
            if has_recurse and has_root:
                raise SecurityError("已拦截高危命令: 毁灭性删除（rd/rmdir 根目录）")
        elif cmd in {"del", "erase"}:
            if has_root:
                raise SecurityError("已拦截高危命令: 毁灭性删除（del/erase 盘符根目录）")
        elif cmd in {"remove-item", "ri"}:
            if has_recurse and has_root:
                raise SecurityError("已拦截高危命令: 毁灭性删除（Remove-Item 根目录 -Recurse）")


def _check_segment_tokens(
    tokens: list[str],
    raw_segment: str,
    *,
    is_pwsh: bool = False,
    depth: int = 0,
    raw_tokens: Sequence[str] | None = None,
) -> None:
    unwrapped = unwrap_command_tokens(tokens, is_pwsh=is_pwsh, raw_tokens=raw_tokens)
    if unwrapped.unverifiable_encoded:
        raise SecurityError("已拦截高危命令: 无法解码 PowerShell 编码命令（-EncodedCommand）")
    _check_unwrapped_tokens(unwrapped.tokens, raw_segment)
    if unwrapped.ambiguous:
        # Defense in depth: even when a wrapper receives an unrecognized flag,
        # inspect the remaining tokens after flag-like prefixes for destructive commands.
        scan = 0
        while scan < len(unwrapped.tokens) and unwrapped.tokens[scan].startswith("-"):
            scan += 1
        if scan < len(unwrapped.tokens):
            fallback = unwrap_command_tokens(unwrapped.tokens[scan:], is_pwsh=is_pwsh)
            if fallback.unverifiable_encoded:
                raise SecurityError("已拦截高危命令: 无法解码 PowerShell 编码命令（-EncodedCommand）")
            _check_unwrapped_tokens(fallback.tokens, raw_segment)
            for nested in fallback.nested_commands:
                _check_command_recursive(nested, shell=None, depth=depth + 1)
    for nested in unwrapped.nested_commands:
        _check_command_recursive(nested, shell=None, depth=depth + 1)


def _find_simple_param_expansion_end(command: str, brace_idx: int) -> int | None:
    """Return closing ``}`` index for simple ``${VAR}`` expansions so ``rm -rf ${HOME}`` stays intact."""
    n = len(command)
    j = brace_idx + 1
    while j < n:
        ch = command[j]
        if ch == "}":
            return j
        if ch in _PARAM_EXPANSION_BREAK_CHARS or ch in ("'", '"'):
            return None
        j += 1
    return None


def _split_command_segments(command: str, *, is_pwsh: bool) -> tuple[list[str], int] | None:
    """Split a command on unquoted separators and grouping delimiters while respecting quotes.

    Returns ``(segments, max_group_depth)`` or ``None`` on unbalanced quotes / unclosed here-strings.
    """
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_ansi_single = False
    in_double = False
    here_quote: str | None = None
    group_depth = 0
    max_group_depth = 0
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if here_quote is not None:
            if ch in ("\r", "\n"):
                buf.append(ch)
                i += 1
                while i < n and command[i] in ("\r", "\n"):
                    buf.append(command[i])
                    i += 1
                if i + 1 < n and command[i] == here_quote and command[i + 1] == "@":
                    buf.append(here_quote)
                    buf.append("@")
                    i += 2
                    here_quote = None
                continue
            buf.append(ch)
            i += 1
            continue

        if not in_single and not in_double:
            if is_pwsh and ch == "@" and i + 2 < n and command[i + 1] in ("'", '"'):
                j = i + 2
                while j < n and command[j] in (" ", "\t"):
                    j += 1
                if j < n and command[j] in ("\r", "\n"):
                    here_quote = command[i + 1]
                    buf.append(command[i : j + 1])
                    i = j + 1
                    continue
            if not is_pwsh and ch == "$" and i + 1 < n and command[i + 1] == "'":
                in_single = True
                in_ansi_single = True
                buf.append("$'")
                i += 2
                continue
            if ch == "'":
                in_single = True
                in_ansi_single = False
                buf.append(ch)
                i += 1
                continue
            if ch == '"':
                in_double = True
                buf.append(ch)
                i += 1
                continue
            if not is_pwsh and ch == "\\" and i + 1 < n:
                buf.append(ch)
                buf.append(command[i + 1])
                i += 2
                continue
            if is_pwsh and ch == "`" and i + 1 < n:
                buf.append(ch)
                buf.append(command[i + 1])
                i += 2
                continue
            if ch == "$" and i + 1 < n and command[i + 1] == "{":
                end_brace = _find_simple_param_expansion_end(command, i + 1)
                if end_brace is not None:
                    buf.append(command[i : end_brace + 1])
                    i = end_brace + 1
                    continue
            if ch == "&":
                prev_ch = command[i - 1] if i > 0 else ""
                next_ch = command[i + 1] if i + 1 < n else ""
                if prev_ch in (">", "<") or (not is_pwsh and next_ch == ">"):
                    buf.append(ch)
                    i += 1
                    continue
            if ch == "|" and not is_pwsh and i > 0 and command[i - 1] == ">":
                buf.append(ch)
                i += 1
                continue
            if ch == "{" and i + 1 < n and command[i + 1] == "}":
                buf.append("{}")
                i += 2
                continue
            if ch in (";", "&", "|", "\r", "\n", "(", ")", "{", "}"):
                if ch in ("(", "{"):
                    group_depth += 1
                    if group_depth > max_group_depth:
                        max_group_depth = group_depth
                elif ch in (")", "}"):
                    group_depth = max(0, group_depth - 1)
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf.clear()
                i += 1
                continue
            buf.append(ch)
            i += 1
            continue

        if in_single:
            if in_ansi_single and ch == "\\" and i + 1 < n:
                buf.append(ch)
                buf.append(command[i + 1])
                i += 2
                continue
            if is_pwsh and ch == "'" and i + 1 < n and command[i + 1] == "'":
                buf.append("''")
                i += 2
                continue
            if ch == "'":
                in_single = False
                in_ansi_single = False
            buf.append(ch)
            i += 1
            continue

        # in_double
        if not is_pwsh and ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue
        if is_pwsh and ch == "`" and i + 1 < n:
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue
        if is_pwsh and ch == '"' and i + 1 < n and command[i + 1] == '"':
            buf.append('""')
            i += 2
            continue
        if ch == '"':
            in_double = False
        buf.append(ch)
        i += 1

    if in_single or in_double or here_quote is not None:
        return None
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments, max_group_depth


def _scan_balanced_paren(command: str, start: int, *, is_pwsh: bool) -> tuple[str, int]:
    """Extract inner command text for ``$(...)`` or ``@(...)`` starting after ``(``."""
    depth = 1
    in_single = False
    in_ansi_single = False
    in_double = False
    here_quote: str | None = None
    i = start
    n = len(command)

    while i < n:
        ch = command[i]
        if here_quote is not None:
            if ch in ("\r", "\n"):
                i += 1
                while i < n and command[i] in ("\r", "\n"):
                    i += 1
                if i + 1 < n and command[i] == here_quote and command[i + 1] == "@":
                    i += 2
                    here_quote = None
                continue
            i += 1
            continue

        if not in_single and not in_double:
            if is_pwsh and ch == "@" and i + 2 < n and command[i + 1] in ("'", '"'):
                j = i + 2
                while j < n and command[j] in (" ", "\t"):
                    j += 1
                if j < n and command[j] in ("\r", "\n"):
                    here_quote = command[i + 1]
                    i = j + 1
                    continue
            if not is_pwsh and ch == "$" and i + 1 < n and command[i + 1] == "'":
                in_single = True
                in_ansi_single = True
                i += 2
                continue
            if ch == "'":
                in_single = True
                in_ansi_single = False
                i += 1
                continue
            if ch == '"':
                in_double = True
                i += 1
                continue
            if not is_pwsh and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if is_pwsh and ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return command[start:i], i + 1
            i += 1
            continue

        if in_single:
            if in_ansi_single and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if is_pwsh and ch == "'" and i + 1 < n and command[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                in_single = False
                in_ansi_single = False
            i += 1
            continue

        # in_double
        if not is_pwsh and ch == "\\" and i + 1 < n:
            i += 2
            continue
        if is_pwsh and ch == "`" and i + 1 < n:
            i += 2
            continue
        if is_pwsh and ch == '"' and i + 1 < n and command[i + 1] == '"':
            i += 2
            continue
        if ch == '"':
            in_double = False
        i += 1

    # Unclosed substitution: return trailing text so blocked tokens still fail closed.
    return command[start:], n


def _scan_backtick_substitution(command: str, start: int, *, inside_double: bool) -> tuple[str, int]:
    """Extract inner command text for POSIX `` `...` `` command substitutions."""
    buf: list[str] = []
    i = start
    n = len(command)
    unescape_targets = ("\\", "$", "`", '"') if inside_double else ("\\", "$", "`")

    while i < n:
        ch = command[i]
        if ch == "\\" and i + 1 < n:
            nxt = command[i + 1]
            if nxt in unescape_targets:
                buf.append(nxt)
            else:
                buf.append(ch)
                buf.append(nxt)
            i += 2
            continue
        if ch == "`":
            return "".join(buf), i + 1
        buf.append(ch)
        i += 1

    # Unclosed backtick: return trailing text so blocked tokens still fail closed.
    return "".join(buf), n


def _extract_command_substitutions(command: str, *, is_pwsh: bool) -> list[str]:
    """Extract unescaped ``$(...)``, ``@(...)``, and backtick substitutions outside single quotes."""
    extracted: list[str] = []
    in_single = False
    in_ansi_single = False
    in_double = False
    here_quote: str | None = None
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if here_quote is not None:
            if ch in ("\r", "\n"):
                i += 1
                while i < n and command[i] in ("\r", "\n"):
                    i += 1
                if i + 1 < n and command[i] == here_quote and command[i + 1] == "@":
                    i += 2
                    here_quote = None
                continue
            if here_quote == '"':
                if is_pwsh and ch == "`" and i + 1 < n:
                    i += 2
                    continue
                if ch == "$" and i + 1 < n and command[i + 1] == "(":
                    inner, i = _scan_balanced_paren(command, i + 2, is_pwsh=is_pwsh)
                    if inner.strip():
                        extracted.append(inner)
                    continue
            i += 1
            continue

        if not in_single and not in_double:
            if is_pwsh and ch == "@" and i + 2 < n and command[i + 1] in ("'", '"'):
                j = i + 2
                while j < n and command[j] in (" ", "\t"):
                    j += 1
                if j < n and command[j] in ("\r", "\n"):
                    here_quote = command[i + 1]
                    i = j + 1
                    continue
            if not is_pwsh and ch == "$" and i + 1 < n and command[i + 1] == "'":
                in_single = True
                in_ansi_single = True
                i += 2
                continue
            if ch == "'":
                in_single = True
                in_ansi_single = False
                i += 1
                continue
            if ch == '"':
                in_double = True
                i += 1
                continue
            if not is_pwsh and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if is_pwsh and ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch in ("$", "@") and i + 1 < n and command[i + 1] == "(":
                inner, i = _scan_balanced_paren(command, i + 2, is_pwsh=is_pwsh)
                if inner.strip():
                    extracted.append(inner)
                continue
            if not is_pwsh and ch == "`":
                inner, i = _scan_backtick_substitution(command, i + 1, inside_double=False)
                if inner.strip():
                    extracted.append(inner)
                continue
            i += 1
            continue

        if in_single:
            if in_ansi_single and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if is_pwsh and ch == "'" and i + 1 < n and command[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                in_single = False
                in_ansi_single = False
            i += 1
            continue

        # in_double: both bash and pwsh expand $(...) here; bash also expands `...`
        if not is_pwsh and ch == "\\" and i + 1 < n:
            i += 2
            continue
        if is_pwsh and ch == "`" and i + 1 < n:
            i += 2
            continue
        if is_pwsh and ch == '"' and i + 1 < n and command[i + 1] == '"':
            i += 2
            continue
        if ch == '"':
            in_double = False
            i += 1
            continue
        if ch == "$" and i + 1 < n and command[i + 1] == "(":
            inner, i = _scan_balanced_paren(command, i + 2, is_pwsh=is_pwsh)
            if inner.strip():
                extracted.append(inner)
            continue
        if not is_pwsh and ch == "`":
            inner, i = _scan_backtick_substitution(command, i + 1, inside_double=True)
            if inner.strip():
                extracted.append(inner)
            continue
        i += 1

    return extracted


def _segments(command: str, *, is_pwsh: bool = False) -> list[str]:
    split_res = _split_command_segments(command, is_pwsh=is_pwsh)
    if split_res is None:
        return [segment.strip() for segment in _FALLBACK_SEGMENT_SPLIT.split(command) if segment.strip()]
    return split_res[0]


def _check_command_recursive(command: str, *, shell: str | None = None, depth: int = 0) -> None:
    if depth > _MAX_NESTED_DEPTH:
        raise SecurityError("已拦截高危命令: 嵌套命令层级过深")
    is_pwsh = (shell or "").strip().lower() in {"pwsh", "powershell"}

    for inner in _extract_command_substitutions(command, is_pwsh=is_pwsh):
        _check_command_recursive(inner, shell=shell, depth=depth + 1)

    split_res = _split_command_segments(command, is_pwsh=is_pwsh)
    if split_res is None:
        segments = [segment.strip() for segment in _FALLBACK_SEGMENT_SPLIT.split(command) if segment.strip()]
    else:
        segments, max_group_depth = split_res
        if depth + max_group_depth > _MAX_NESTED_DEPTH:
            raise SecurityError("已拦截高危命令: 嵌套命令层级过深")

    for segment in segments:
        if is_pwsh:
            views = [(tokenize_segment(segment, posix=False), True)]
        else:
            posix_res = tokenize_segment(segment, posix=True)
            views = [(posix_res, shell is None)]
            if shell is None or "\\" in segment:
                win_res = tokenize_segment(segment, posix=False)
                if win_res.tokens != posix_res.tokens:
                    views.append((win_res, shell is None))
        for tok_res, view_is_pwsh in views:
            _check_segment_tokens(
                tok_res.tokens,
                segment,
                is_pwsh=view_is_pwsh,
                depth=depth,
                raw_tokens=tok_res.raw_tokens,
            )


def check_command(command: str, shell: str | None = None) -> None:
    """Raise SecurityError when the command matches a destructive pattern."""
    text = (command or "").strip()
    if not text:
        raise SecurityError("命令不能为空")
    _check_command_recursive(text, shell=shell, depth=0)


# ---------------------------------------------------------------------------
# SSRF guard
# ---------------------------------------------------------------------------
_BLOCKED_NETWORKS: tuple[ipaddress._BaseNetwork, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),   # NAT64 well-known prefix (RFC 6052)
    ipaddress.ip_network("64:ff9b:1::/48"), # NAT64 local-use prefix (RFC 8215)
)

_LOCALHOST_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}


def is_blocked_ip(value: str) -> bool:
    """True for loopback / private / link-local / unspecified / multicast / reserved / NAT64 addresses."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if not address.is_global or address.is_multicast or address.is_unspecified:
        return True
    return any(address in network for network in _BLOCKED_NETWORKS)


def resolve_host(host: str) -> set[str]:
    """Resolve every A/AAAA record for a hostname (empty set on failure)."""
    addresses: set[str] = set()
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, OSError):
        return addresses
    for info in infos:
        addresses.add(str(info[4][0]))
    return addresses


@dataclass(frozen=True)
class UrlCheck:
    url: str
    host: str
    addresses: frozenset[str]


def validate_public_url(url: str) -> UrlCheck:
    """Validate scheme/host and reject private / loopback targets.

    DNS is resolved here, so callers must run this via asyncio.to_thread when
    inside an event loop.
    """
    text = (url or "").strip()
    if len(text) > 4096:
        raise SecurityError("URL 过长")
    parts = urlsplit(text)
    if parts.scheme not in {"http", "https"}:
        raise SecurityError("只允许 http/https 下载链接")
    try:
        port = parts.port
    except ValueError as exc:
        raise SecurityError("URL 端口无效") from exc
    if port not in (None, 80, 443):
        raise SecurityError("仅允许标准 HTTP/HTTPS 端口（80/443），已拒绝端口: " + str(port))
    if not parts.hostname:
        raise SecurityError("URL 缺少主机名")
    if parts.username or parts.password:
        raise SecurityError("URL 不允许包含用户名或密码")
    host = parts.hostname.lower().rstrip(".")
    if host in _LOCALHOST_NAMES:
        raise SecurityError("拒绝访问本机地址（SSRF 防护）: " + host)
    if is_blocked_ip(host):
        raise SecurityError("拒绝访问内网/保留地址（SSRF 防护）: " + host)
    addresses = resolve_host(host)
    if not addresses:
        # A literal public IP resolves to itself; anything else failing DNS is refused.
        try:
            ipaddress.ip_address(host)
        except ValueError as exc:
            raise SecurityError("域名无法解析，已拒绝下载: " + host) from exc
        addresses = {host}
    for address in addresses:
        if is_blocked_ip(address):
            raise SecurityError("域名解析到内网/保留地址（SSRF 防护）: " + host + " -> " + address)
    return UrlCheck(url=text, host=host, addresses=frozenset(addresses))
