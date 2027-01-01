"""Lexical command risk classifier for auto-allowing side-effect-free commands.

Design rules:
* Every command first passes check_command() (hard destructive blockers).
* A command is classified as "read_only" ONLY when every pipeline segment
  passes a strict lexical allowlist with zero redirections, subshells,
  scriptblocks, variable expansions, globs, or sensitive path targets.
  Anything ambiguous stays "high_risk" or "critical".
* "critical" detection splits across ALL shell separators (;, \\n, \\r, &, &&,
  |, ||, parens) so chained critical commands can never downgrade to high_risk.
"""

from __future__ import annotations

import errno
import os
import re
import shlex
from collections.abc import Sequence
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from .command_guard import check_command
from .sandbox import Sandbox, SecurityError, is_critical_write_target, translate_msys_path
from .shell_tokens import (
    ParsedCommand,
    UnwrapResult,
    has_pwsh_unicode_quotes,
    normalize_pwsh_delimiters,
    parse_command,
    split_command_segments,
    strip_exe_name,
    tokenize_segment,
    unwrap_command_tokens,
)

CommandRisk = Literal["read_only", "high_risk", "critical"]

_ALL_SEPARATOR_RE = re.compile(r"[;&|\r\n()]+")

_SENSITIVE_PATH_TOKENS = (
    ".env",
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".azure",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "oauth_store",
    "audit.jsonl",
    "ngrok.yml",
)

# Read-only allowlists
_FIND_FORBIDDEN_FLAGS = frozenset({
    "-exec", "-execdir", "-ok", "-okdir", "-delete",
    "-fls", "-fprint", "-fprint0", "-fprintf", "-follow",
    "-files0-from",
})
_FIND_CRITICAL_FLAGS = frozenset({
    "-exec", "-execdir", "-ok", "-okdir", "-delete",
    "-fls", "-fprint", "-fprint0", "-fprintf",
})
_FIND_FORBIDDEN_CASE_SENSITIVE_FLAGS = frozenset({"-L", "-H"})

_RG_FORBIDDEN_SHORT_FLAGS = "fL"
_RG_FORBIDDEN_LONG_FLAGS = ("--pre", "--pre-glob", "--file", "--ignore-file", "--follow")
_GREP_FORBIDDEN_SHORT_FLAGS = "fR"
_GREP_FORBIDDEN_LONG_FLAGS = ("--dereference-recursive", "--file", "--exclude-from")
_SORT_FORBIDDEN_SHORT_FLAGS = "oT"
_SORT_FORBIDDEN_LONG_FLAGS = (
    "--output",
    "--compress-program",
    "--files0-from",
    "--random-source",
    "--temporary-directory",
)
_FILE_FORBIDDEN_SHORT_FLAGS = "fmCL"
_FILE_FORBIDDEN_LONG_FLAGS = ("--files-from", "--magic-file", "--compile", "--dereference")
_TREE_FORBIDDEN_SHORT_FLAGS = "lo"
_TREE_FORBIDDEN_LONG_FLAGS = ("--fromfile",)
_DU_FORBIDDEN_SHORT_FLAGS = "LX"
_DU_FORBIDDEN_LONG_FLAGS = ("--dereference", "--files0-from", "--exclude-from")
_LS_FORBIDDEN_SHORT_FLAGS = "LH"
_LS_FORBIDDEN_LONG_FLAGS = (
    "--dereference",
    "--dereference-command-line",
    "--dereference-command-line-symlink-to-dir",
)
_WC_FORBIDDEN_LONG_FLAGS = ("--files0-from",)
_DATE_FORBIDDEN_SHORT_FLAGS = "fs"
_DATE_FORBIDDEN_LONG_FLAGS = ("--file", "--set")
_UNIQ_SHORT_BOOL_FLAGS = frozenset({"c", "d", "D", "i", "u", "z"})
_UNIQ_SHORT_VALUE_FLAGS = frozenset({"f", "s", "w"})
_UNIQ_LONG_BOOL_FLAGS = frozenset({
    "--count",
    "--repeated",
    "--ignore-case",
    "--unique",
    "--zero-terminated",
    "--help",
    "--version",
})
_UNIQ_LONG_OPTVAL_FLAGS = frozenset({"--all-repeated", "--group"})
_UNIQ_LONG_VALUE_FLAGS = frozenset({"--skip-fields", "--skip-chars", "--check-chars"})

_BASH_READONLY_CMDS = frozenset({
    "pwd", "ls", "ll", "dir", "tree", "cat", "head", "tail", "wc",
    "grep", "egrep", "fgrep", "rg", "which", "where", "type", "file",
    "stat", "du", "df", "uname", "whoami", "hostname", "date", "echo",
    "printf", "sort", "uniq", "cut", "tr", "basename", "dirname",
    "realpath", "readlink", "find",
})

# PowerShell read-only cmdlets: safe ONLY because _has_unsafe_syntax forbids {}, (), $, *, ?, []
_PWSH_READONLY_CMDS = frozenset({
    "get-location", "gl", "pwd",
    "get-childitem", "gci", "dir", "ls",
    "get-content", "gc", "cat", "type",
    "select-string", "sls",
    "get-item", "gi", "test-path",
    "measure-object", "measure",
    "get-process", "gps", "ps",
    "get-service", "gsv",
    "get-date",
    "select-object", "select",
    "sort-object", "sort",
    "format-table", "ft",
    "format-list", "fl",
    "out-string",
    "write-output",
})

_PWSH_BLOCKED_DRIVES = ("env:", "hklm:", "hkcu:", "hkcr:", "hku:", "hkcc:", "cert:", "wsman:", "variable:", "function:", "alias:")

_CRITICAL_BASH_CMDS = frozenset({
    "rm", "rmdir", "rd", "del", "erase", "shred", "sdelete",
    "shutdown", "format", "diskpart", "bcdedit", "vssadmin", "cipher",
    "format-volume", "clear-disk", "initialize-disk", "stop-computer", "restart-computer",
    "chmod", "chown", "chgrp", "icacls", "takeown", "attrib",
    "reg", "regedit", "sc", "net", "netsh", "schtasks", "taskkill", "kill", "pkill",
    "curl", "wget", "powershell", "pwsh", "cmd", "bash", "sh", "eval", "source",
    "winget", "choco", "scoop", "msiexec",
    "certutil", "bitsadmin", "mshta", "rundll32", "wmic", "regsvr32",
})

_CRITICAL_PWSH_CMDS = frozenset({
    "remove-item", "ri", "rm", "rmdir", "rd", "del", "erase", "clear-content", "clc", "sdelete",
    "shutdown", "format", "diskpart", "bcdedit", "vssadmin", "cipher",
    "format-volume", "clear-disk", "initialize-disk", "stop-computer", "restart-computer",
    "set-executionpolicy", "stop-process", "spps", "kill",
    "stop-service", "restart-service", "set-service", "new-service",
    "invoke-webrequest", "iwr", "invoke-restmethod", "irm", "start-bitstransfer",
    "invoke-expression", "iex", "remove-itemproperty", "set-itemproperty",
    "new-scheduledtask", "register-scheduledtask", "unregister-scheduledtask",
    "start-process", "saps", "start",
    "invoke-command", "icm", "start-job", "sajb", "start-threadjob",
    "new-object", "add-type", "register-objectevent",
    "invoke-wmimethod", "invoke-cimmethod",
})


def _strip_exe(token: str) -> str:
    return strip_exe_name(token)


def _has_unsafe_syntax(command: str, shell: str) -> bool:
    """Strict syntax guard for auto read-only mode.

    Rejects newlines, semicolons, redirections, subshells, scriptblocks,
    variable expansions, globs, and unbalanced quotes.
    """
    # Always reject control/expansion/block characters anywhere (even inside quotes for $ / ` / newlines)
    if any(ch in command for ch in ("\r", "\n", ";", "`", "$", "{", "}", "(", ")")):
        return True
    is_pwsh = shell == "pwsh"
    if is_pwsh:
        # Fail closed in read-only mode when PowerShell smart quotes are present.
        if has_pwsh_unicode_quotes(command):
            return True
        command = normalize_pwsh_delimiters(command, is_pwsh=True)
    in_single = False
    in_double = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "\\" and not is_pwsh and not in_single and i + 1 < n:
            # Bash treats backslash as escape outside single quotes; PowerShell does NOT.
            i += 2
            continue
        elif not in_single and not in_double:
            if ch in (">", "<", "*", "?", "[", "]"):
                return True
            if ch == "&":
                if i + 1 < n and command[i + 1] == "&":
                    i += 2
                    continue
                return True
        i += 1
    return in_single or in_double


def _split_pipeline_segments(command: str, *, is_pwsh: bool = False) -> list[str] | None:
    """Split by unquoted |, ||, && into segments."""
    if is_pwsh:
        command = normalize_pwsh_delimiters(command, is_pwsh=True)
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif ch == "\\" and not is_pwsh and not in_single and i + 1 < n:
            buf.append(ch)
            buf.append(command[i + 1])
            i += 2
            continue
        elif not in_single and not in_double:
            if ch == "|" or (ch == "&" and i + 1 < n and command[i + 1] == "&"):
                seg = "".join(buf).strip()
                if not seg:
                    return None
                segments.append(seg)
                buf.clear()
                if i + 1 < n and command[i + 1] == ch:
                    i += 2
                else:
                    i += 1
                continue
            buf.append(ch)
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if not tail:
        return None
    segments.append(tail)
    return segments


def _looks_like_path(token: str) -> bool:
    if not token:
        return False
    if any(sep in token for sep in ("/", "\\", "~", "..")):
        return True
    if len(token) >= 2 and token[1] == ":" and token[0].isalpha():
        return True
    return False


def _strip_wrapping_quotes(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        return token[1:-1]
    return token


_FLAG_PATH_INDICATORS = ("/", "\\", "~", "..")


def _extract_path_candidates(arg: str, *, shell: str = "git_bash") -> list[str] | None:
    """Extract path candidates from a token, or return ``None`` to fail closed.

    When a ``-``-prefixed flag token contains attached path indicators
    (``/``, ``\\``, ``~``, ``..``, or drive prefixes) that cannot be safely
    separated and verified by ``sandbox.check_read``, returns ``None``.
    """
    candidates: list[str] = []
    if arg in ("-", "--"):
        return candidates
    if arg.startswith("-"):
        # Inspect value portion of --flag=value, -f=value, or PowerShell -Param:value
        if "=" in arg:
            flag_part, val = arg.split("=", 1)
            if any(sep in flag_part for sep in _FLAG_PATH_INDICATORS) or ":" in flag_part:
                return None
            val = _strip_wrapping_quotes(val)
            if val:
                candidates.append(val)
            return candidates
        if ":" in arg:
            flag_part, val = arg.split(":", 1)
            if flag_part.startswith("--") or any(sep in flag_part for sep in _FLAG_PATH_INDICATORS):
                return None
            if not val:
                return candidates
            if shell != "pwsh":
                # In POSIX/git_bash, short flags with ':' and a trailing value
                # (e.g. -fC:/outside/file or -fC:secret.txt) are ambiguous or
                # carry attached Windows drive paths; fail closed.
                return None
            val = _strip_wrapping_quotes(val)
            if val:
                candidates.append(val)
            return candidates
        if any(sep in arg for sep in _FLAG_PATH_INDICATORS):
            # Attached path in short/long flag (e.g. -uo/outside/file, -f../secret, -f~/x)
            return None
        return candidates
    cleaned = _strip_wrapping_quotes(arg)
    if cleaned:
        candidates.append(cleaned)
    return candidates


def _args_safe_for_readonly(
    args: list[str],
    sandbox: Sandbox,
    *,
    cwd: Path | None = None,
    shell: str = "git_bash",
) -> bool:
    after_double_dash = False
    for arg in args:
        low = arg.lower()
        if any(tok in low for tok in _SENSITIVE_PATH_TOKENS):
            return False
        if any(drive in low for drive in _PWSH_BLOCKED_DRIVES):
            return False
        if "%" in arg:
            return False
        if shell == "pwsh" and "::" in arg:
            return False
        if not after_double_dash and arg == "--":
            after_double_dash = True
            continue
        if after_double_dash:
            cleaned = _strip_wrapping_quotes(arg)
            candidates: list[str] | None = [cleaned] if cleaned else []
        else:
            candidates = _extract_path_candidates(arg, shell=shell)
        if candidates is None:
            return False
        for candidate in candidates:
            if shell == "pwsh" and "::" in candidate:
                return False
            translated = translate_msys_path(candidate)
            if not translated:
                continue
            if _looks_like_path(translated) or (shell == "pwsh" and ":" in translated):
                check_target = translated
                if cwd is not None and not Path(translated).is_absolute() and not translated.startswith("~"):
                    check_target = str(cwd / translated)
                try:
                    sandbox.check_read(check_target)
                except (SecurityError, OSError):
                    return False
            elif cwd is not None:
                local_path = cwd / translated
                try:
                    os.lstat(local_path)
                except OSError as exc:
                    if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG, errno.EINVAL):
                        continue
                    return False
                except ValueError:
                    return False
                try:
                    sandbox.check_read(str(local_path))
                except (SecurityError, OSError):
                    return False
    return True


def _has_forbidden_flags(
    args: list[str],
    *,
    short_chars: str = "",
    long_flags: tuple[str, ...] = (),
) -> bool:
    """Return True if *args* (before ``--``) contain any forbidden short or long flags.

    Short flags are matched anywhere inside bundled short-flag clusters (e.g.
    ``o`` in ``-uo<path>`` or ``f`` in ``-if<path>``). Long flags are matched
    fail-closed against GNU long-option abbreviations (any ``--<prefix>``
    before ``=`` where a forbidden long option starts with that prefix).
    """
    for arg in args:
        if arg == "--":
            break
        if arg.startswith("--"):
            opt = arg.lower().split("=", 1)[0]
            if len(opt) >= 3 and any(flag.startswith(opt) for flag in long_flags):
                return True
        elif short_chars and arg.startswith("-") and len(arg) >= 2:
            if any(ch in arg[1:] for ch in short_chars):
                return True
    return False


def _parse_uniq_operands(args: list[str]) -> list[str] | None:
    """Conservatively parse GNU ``uniq`` options and return positional operands.

    Returns ``None`` on unknown, abbreviated, or malformed option structures so
    callers can fail closed.
    """
    operands: list[str] = []
    after_double_dash = False
    idx = 0
    n = len(args)
    while idx < n:
        tok = args[idx]
        if after_double_dash:
            operands.append(tok)
            idx += 1
            continue
        if tok == "--":
            after_double_dash = True
            idx += 1
            continue
        if tok == "-" or not tok.startswith("-"):
            operands.append(tok)
            idx += 1
            continue
        if tok.startswith("--"):
            if "=" in tok:
                opt, val = tok.split("=", 1)
                if not val:
                    return None
                if opt in _UNIQ_LONG_VALUE_FLAGS or opt in _UNIQ_LONG_OPTVAL_FLAGS:
                    idx += 1
                    continue
                return None
            if tok in _UNIQ_LONG_BOOL_FLAGS or tok in _UNIQ_LONG_OPTVAL_FLAGS:
                idx += 1
                continue
            if tok in _UNIQ_LONG_VALUE_FLAGS:
                if idx + 1 >= n:
                    return None
                idx += 2
                continue
            return None
        # Short option cluster (e.g. -c, -ci, -f 1, -f1, -cf1, -cf 1)
        pos = 1
        consumed_next = False
        while pos < len(tok):
            ch = tok[pos]
            if ch in _UNIQ_SHORT_BOOL_FLAGS:
                pos += 1
                continue
            if ch in _UNIQ_SHORT_VALUE_FLAGS:
                if pos + 1 < len(tok):
                    # Value is attached to the short option (rest of token)
                    break
                if idx + 1 >= n:
                    return None
                consumed_next = True
                break
            return None
        idx += 2 if consumed_next else 1
    return operands


def _is_uniq_readonly(args: list[str]) -> bool:
    """Allow ``uniq`` as read-only only when at most one positional operand is given."""
    operands = _parse_uniq_operands(args)
    return operands is not None and len(operands) <= 1


def _check_critical_write_target(
    raw: str,
    *,
    sandbox: Sandbox | None,
    cwd: Path | None,
) -> str | None:
    """Return a critical reason if writing to *raw* hits an L3-protected target."""
    cleaned = _strip_wrapping_quotes(raw).strip()
    if not cleaned or cleaned == "-":
        return None
    translated = translate_msys_path(cleaned)
    raw_path = Path(translated)
    reason = is_critical_write_target(raw_path)
    if reason is not None:
        return reason
    if "\\" in translated and os.name != "nt":
        reason = is_critical_write_target(Path(translated.replace("\\", "/")))
        if reason is not None:
            return reason
    expanded = os.path.expanduser(translated) if translated.startswith("~") else translated
    expanded_path = Path(expanded)
    candidate = expanded_path if expanded_path.is_absolute() else (cwd / expanded_path if cwd is not None else None)
    if candidate is not None:
        reason = is_critical_write_target(candidate)
        if reason is not None:
            return reason
        try:
            resolved = Path(os.path.realpath(str(candidate)))
        except OSError:
            return None
        reason = is_critical_write_target(resolved)
        if reason is not None:
            return reason
        if sandbox is not None:
            try:
                sandbox.check_write(str(candidate))
            except SecurityError:
                return f"写入受保护或越权目标路径 ({cleaned})，需要 PIN 确认"
    return None


def _uniq_critical_write_reason(
    args: list[str],
    *,
    sandbox: Sandbox | None,
    cwd: Path | None,
) -> str | None:
    """Return a critical reason when a file-writing ``uniq`` targets a critical path."""
    operands = _parse_uniq_operands(args)
    if operands is not None:
        if len(operands) < 2:
            return None
        for target in operands[1:]:
            reason = _check_critical_write_target(target, sandbox=sandbox, cwd=cwd)
            if reason is not None:
                return reason
        return None

    # Unparseable/obsolete options: inspect all non-option tokens (and all tokens after --)
    after_double_dash = False
    for tok in args:
        if not after_double_dash and tok == "--":
            after_double_dash = True
            continue
        if not after_double_dash and tok.startswith("-") and tok != "-":
            continue
        reason = _check_critical_write_target(tok, sandbox=sandbox, cwd=cwd)
        if reason is not None:
            return reason
    return None


def _extract_unquoted_redir_target(raw: str, *, is_pwsh: bool) -> tuple[bool, str]:
    """Return (found_output_redir, inline_target) for an unquoted ``>`` redirection in *raw*."""
    in_single = False
    in_double = False
    escaped = False
    n = len(raw)
    i = 0
    while i < n:
        ch = raw[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if not in_single and ((not is_pwsh and ch == "\\") or (is_pwsh and ch == "`")):
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if not in_single and not in_double and ch == ">":
            j = i + 1
            if j < n and raw[j] in (">", "|"):
                j += 1
            if j < n and raw[j] == "&":
                # fd duplication (e.g. 2>&1, >&2), not a file path target
                i = j + 1
                continue
            return True, raw[j:]
        i += 1
    return False, ""


def _redirection_critical_write_reason(
    tokens: Sequence[str],
    *,
    raw_tokens: Sequence[str] | None,
    is_pwsh: bool,
    cwd: Path | None,
) -> str | None:
    """Return a critical reason when a shell output redirection targets an L3-protected file."""
    n = len(tokens)
    for idx in range(n):
        raw = raw_tokens[idx] if raw_tokens is not None and idx < len(raw_tokens) else tokens[idx]
        if ">" not in raw:
            continue
        found, inline_target = _extract_unquoted_redir_target(raw, is_pwsh=is_pwsh)
        if not found:
            continue
        target = inline_target if inline_target else (tokens[idx + 1] if idx + 1 < n else "")
        if not target:
            continue
        reason = _check_critical_write_target(target, sandbox=None, cwd=cwd)
        if reason is not None:
            return reason
    return None


def _is_git_readonly(args: list[str]) -> bool:
    """Allow only git invocations that never read repository .git/config.

    Repository-inspecting subcommands (status, diff, log, show, blame, etc.)
    can execute untrusted .git/config hooks, filters, fsmonitor, or diff
    drivers when invoked directly via shell, so they remain high_risk. L0
    read-only Git inspection should use hardened ws.git_status()/ws.git_diff().
    """
    if not args:
        return True
    return args in (["--version"], ["-v"], ["version"])


_PIP_PKG_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")
_PIP_LIST_BOOL_FLAGS = frozenset({
    "--local",
    "-l",
    "--user",
    "--not-required",
    "--editable",
    "-e",
    "--exclude-editable",
    "--include-editable",
})
_PIP_LIST_FORMATS = frozenset({"columns", "freeze", "json"})
_PIP_FREEZE_BOOL_FLAGS = frozenset({
    "--local",
    "-l",
    "--user",
    "--all",
    "--exclude-editable",
})
_PIP_SHOW_BOOL_FLAGS = frozenset({"-f", "--files"})

_NODE_PKG_NAME_RE = re.compile(r"^(?:@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$")
_NODE_PKG_LIST_BOOL_FLAGS = frozenset({
    "--json",
    "--long",
    "-l",
    "--all",
    "-a",
    "--prod",
    "--dev",
    "--parseable",
    "-p",
})
_NON_NEG_INT_RE = re.compile(r"^[0-9]+$")


def _is_pip_readonly(args: list[str]) -> bool:
    if args in (["--version"], ["-V"]):
        return True
    if not args:
        return False
    sub = args[0].lower()
    rest = args[1:]
    if sub == "list":
        idx = 0
        n = len(rest)
        while idx < n:
            tok = rest[idx]
            if tok in _PIP_LIST_BOOL_FLAGS:
                idx += 1
                continue
            if tok == "--format":
                if idx + 1 >= n:
                    return False
                val = _strip_wrapping_quotes(rest[idx + 1])
                if val not in _PIP_LIST_FORMATS:
                    return False
                idx += 2
                continue
            if tok.startswith("--format="):
                val = _strip_wrapping_quotes(tok.split("=", 1)[1])
                if val not in _PIP_LIST_FORMATS:
                    return False
                idx += 1
                continue
            return False
        return True
    if sub == "freeze":
        return all(tok in _PIP_FREEZE_BOOL_FLAGS for tok in rest)
    if sub == "show":
        has_pkg = False
        for tok in rest:
            if tok in _PIP_SHOW_BOOL_FLAGS:
                continue
            cleaned = _strip_wrapping_quotes(tok)
            if cleaned.startswith("-") or ".." in cleaned or not _PIP_PKG_NAME_RE.fullmatch(cleaned):
                return False
            has_pkg = True
        return has_pkg
    return False


def _is_node_pkg_readonly(args: list[str]) -> bool:
    if args in (["-v"], ["--version"]):
        return True
    if not args:
        return False
    if args[0].lower() not in {"list", "ls"}:
        return False
    rest = args[1:]
    idx = 0
    n = len(rest)
    while idx < n:
        tok = rest[idx]
        if tok in _NODE_PKG_LIST_BOOL_FLAGS:
            idx += 1
            continue
        if tok == "--depth":
            if idx + 1 >= n:
                return False
            val = _strip_wrapping_quotes(rest[idx + 1])
            if not _NON_NEG_INT_RE.fullmatch(val):
                return False
            idx += 2
            continue
        if tok.startswith("--depth="):
            val = _strip_wrapping_quotes(tok.split("=", 1)[1])
            if not _NON_NEG_INT_RE.fullmatch(val):
                return False
            idx += 1
            continue
        if tok.startswith("-"):
            return False
        cleaned = _strip_wrapping_quotes(tok)
        if cleaned.startswith("-") or ".." in cleaned or not _NODE_PKG_NAME_RE.fullmatch(cleaned):
            return False
        idx += 1
    return True


def _is_dev_tool_readonly(cmd: str, args: list[str]) -> bool:
    if cmd in {"python", "python3", "py"}:
        return args in (["--version"], ["-V"])
    if cmd == "node":
        return args in (["-v"], ["--version"])
    if cmd in {"npm", "pnpm"}:
        # yarn is excluded: .yarnrc (yarn-path) and .yarnrc.yml (yarnPath/plugins)
        # can execute untrusted workspace JS even for -v/--version/list/ls.
        return _is_node_pkg_readonly(args)
    if cmd in {"pip", "pip3"}:
        return _is_pip_readonly(args)
    if cmd == "uv":
        return args in (["--version"], ["-V"])
    if cmd == "pytest":
        # --collect-only executes module top-level code & conftest.py -> NOT read_only!
        return args in (["--version"], ["-V"])
    return False


def _is_segment_readonly(tokens: list[str], shell: str, sandbox: Sandbox, *, cwd: Path | None = None) -> bool:
    if not tokens:
        return False
    cmd = _strip_exe(tokens[0])
    args = tokens[1:]
    if not _args_safe_for_readonly(args, sandbox, cwd=cwd, shell=shell):
        return False
    if cmd == "git":
        return _is_git_readonly(args)
    if _is_dev_tool_readonly(cmd, args):
        return True
    if shell == "pwsh":
        return cmd in _PWSH_READONLY_CMDS
    # git_bash
    if cmd == "sed" and shell == "git_bash":
        # Only a single numeric print range against one ordinary local file.
        # sed is a programming language, so never add it to the generic read list.
        if cwd is None or tokens[0] != "sed" or len(args) != 3 or args[0] != "-n":
            return False
        if not re.fullmatch(r"[1-9][0-9]{0,8}(?:,[1-9][0-9]{0,8})?p", args[1]):
            return False
        if not re.fullmatch(r"(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_.-]*", args[2]):
            return False
        try:
            target = sandbox.check_read(str(cwd / args[2]))
            return target.is_relative_to(cwd.resolve()) and target.is_file()
        except (SecurityError, OSError, ValueError):
            return False
    if cmd == "find":
        if any(
            a in _FIND_FORBIDDEN_CASE_SENSITIVE_FLAGS
            or a.lower().split("=", 1)[0] in _FIND_FORBIDDEN_FLAGS
            for a in args
        ):
            return False
        return True
    if cmd == "rg":
        if _has_forbidden_flags(
            args,
            short_chars=_RG_FORBIDDEN_SHORT_FLAGS,
            long_flags=_RG_FORBIDDEN_LONG_FLAGS,
        ):
            return False
        return True
    if cmd in {"grep", "egrep", "fgrep"}:
        if _has_forbidden_flags(
            args,
            short_chars=_GREP_FORBIDDEN_SHORT_FLAGS,
            long_flags=_GREP_FORBIDDEN_LONG_FLAGS,
        ):
            return False
        return True
    if cmd == "file":
        if _has_forbidden_flags(
            args,
            short_chars=_FILE_FORBIDDEN_SHORT_FLAGS,
            long_flags=_FILE_FORBIDDEN_LONG_FLAGS,
        ):
            return False
        return True
    if cmd == "tree":
        if _has_forbidden_flags(
            args,
            short_chars=_TREE_FORBIDDEN_SHORT_FLAGS,
            long_flags=_TREE_FORBIDDEN_LONG_FLAGS,
        ):
            return False
        return True
    if cmd == "du":
        if _has_forbidden_flags(
            args,
            short_chars=_DU_FORBIDDEN_SHORT_FLAGS,
            long_flags=_DU_FORBIDDEN_LONG_FLAGS,
        ):
            return False
        return True
    if cmd in {"ls", "ll", "dir"}:
        if _has_forbidden_flags(
            args,
            short_chars=_LS_FORBIDDEN_SHORT_FLAGS,
            long_flags=_LS_FORBIDDEN_LONG_FLAGS,
        ):
            return False
        return True
    if cmd == "wc":
        if _has_forbidden_flags(args, long_flags=_WC_FORBIDDEN_LONG_FLAGS):
            return False
        return True
    if cmd == "date":
        if _has_forbidden_flags(
            args,
            short_chars=_DATE_FORBIDDEN_SHORT_FLAGS,
            long_flags=_DATE_FORBIDDEN_LONG_FLAGS,
        ):
            return False
        return True
    if cmd == "sort":
        if _has_forbidden_flags(
            args,
            short_chars=_SORT_FORBIDDEN_SHORT_FLAGS,
            long_flags=_SORT_FORBIDDEN_LONG_FLAGS,
        ):
            return False
        return True
    if cmd == "printf":
        if _has_forbidden_flags(args, short_chars="v"):
            return False
        return True
    if cmd == "uniq":
        return _is_uniq_readonly(args)
    return cmd in _BASH_READONLY_CMDS


_LOOPBACK_HTTP_CMDS = frozenset({"curl", "invoke-webrequest", "iwr", "invoke-restmethod", "irm"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SAFE_HTTP_METHODS = frozenset({"get", "head", "options"})
_CURL_SAFE_SHORT_BOOL_FLAGS = frozenset({"s", "S", "i", "I", "v", "f", "k", "4", "6"})
_CURL_SAFE_LONG_BOOL_FLAGS = frozenset({
    "--silent", "--show-error", "--include", "--head", "--fail", "--insecure", "--ipv4", "--ipv6",
})
_CURL_SAFE_SHORT_VALUE_FLAGS = frozenset({"-m", "-A", "-w"})
_CURL_SAFE_LONG_VALUE_FLAGS = frozenset({
    "--max-time", "--connect-timeout", "--user-agent", "--write-out", "--retry", "--retry-delay",
})
_CURL_FORBIDDEN_HEADER_TOKENS = ("admin-token", "authorization", "cookie", "proxy-authorization")
_PWSH_HTTP_SAFE_SWITCHES = frozenset({
    "-usebasicparsing", "-skipcertificatecheck", "-skipheadervalidation",
})
_PWSH_HTTP_SAFE_VALUE_FLAGS = frozenset({
    "-timeoutsec", "-useragent", "-contenttype",
})
_TMP_DELETE_CMDS = frozenset({"rm", "del", "erase", "remove-item", "ri", "rmdir", "rd"})
_TMP_DELETE_UNSAFE_CHARS = ("*", "?", "[", "]", "$", "`", "%", "~")
_TMP_DELETE_SWITCHES = frozenset({
    "-f", "-v", "-i", "-r", "-R", "-rf", "-fr", "-rv", "-vr", "-fv", "-vf", "-rfv", "-frv",
    "--force", "--recursive", "--verbose", "--interactive",
    "-force", "-recurse", "-verbose", "-whatif", "-confirm",
    "/f", "/q", "/s",
})
_TMP_DELETE_VALUE_FLAGS = frozenset({"-erroraction", "-ea", "-warningaction", "-wa"})
_TMP_DELETE_PATH_FLAGS = frozenset({"-path", "-literalpath"})


def _split_critical_segments(command: str, *, is_pwsh: bool) -> list[str] | None:
    """Split a command into segments for critical checks while respecting quotes and here-strings.

    Returns ``None`` on unbalanced quotes or unclosed here-strings so callers can
    fail closed.
    """
    split_res = split_command_segments(command, is_pwsh=is_pwsh)
    return split_res[0] if split_res is not None else None


def _is_loopback_http_url(raw: str) -> bool:
    candidate = raw.strip().strip('"').strip("'")
    if not candidate or "@" in candidate or "\\" in candidate:
        return False
    if any(ch in candidate for ch in ("$", "`", "%")):
        return False
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() != "http":
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    host = (parsed.hostname or "").lower()
    return host in _LOOPBACK_HOSTS


def _is_safe_loopback_http(cmd: str, rest: list[str], *, is_pwsh: bool) -> bool:
    """Allow read-only loopback HTTP probes (127.0.0.1 / localhost) as high_risk instead of critical."""
    if cmd not in _LOOPBACK_HTTP_CMDS or not rest:
        return False
    urls: list[str] = []
    positional_only = False
    has_max_redirection_zero = False
    idx = 0
    n = len(rest)
    while idx < n:
        tok = rest[idx]
        if any(ch in tok for ch in ("$", "`", "%")):
            return False
        if positional_only:
            urls.append(tok)
            idx += 1
            continue
        if tok == "--":
            positional_only = True
            idx += 1
            continue

        low = tok.lower()
        if cmd == "curl":
            if tok == "-X" or low == "--request" or low.startswith("--request="):
                if "=" in low:
                    raw_method = tok.split("=", 1)[1]
                else:
                    if idx + 1 >= n:
                        return False
                    raw_method = rest[idx + 1]
                    if any(ch in raw_method for ch in ("$", "`", "%")):
                        return False
                    idx += 1
                method = raw_method.strip().strip('"').strip("'").lower()
                if method not in _SAFE_HTTP_METHODS:
                    return False
                idx += 1
                continue
            if tok == "-H" or low == "--header" or low.startswith("--header="):
                if "=" in low:
                    raw_hdr = tok.split("=", 1)[1]
                else:
                    if idx + 1 >= n:
                        return False
                    raw_hdr = rest[idx + 1]
                    if any(ch in raw_hdr for ch in ("$", "`", "%")):
                        return False
                    idx += 1
                hdr = raw_hdr.strip().strip('"').strip("'").lower()
                if not hdr or hdr.startswith("@") or any(bad in hdr for bad in _CURL_FORBIDDEN_HEADER_TOKENS):
                    return False
                idx += 1
                continue
            if tok in _CURL_SAFE_SHORT_VALUE_FLAGS or low in _CURL_SAFE_LONG_VALUE_FLAGS:
                if idx + 1 >= n:
                    return False
                val = rest[idx + 1]
                unsafe_chars = ("$", "`") if tok == "-w" or low == "--write-out" else ("$", "`", "%")
                if any(ch in val for ch in unsafe_chars):
                    return False
                cleaned_val = val.strip().strip('"').strip("'")
                if not cleaned_val:
                    return False
                if (tok == "-w" or low == "--write-out") and cleaned_val.startswith("@"):
                    return False
                idx += 2
                continue
            if low.startswith("--") and "=" in low:
                flag_low, raw_val = low.split("=", 1)
                if flag_low not in _CURL_SAFE_LONG_VALUE_FLAGS:
                    return False
                cleaned_val = raw_val.strip().strip('"').strip("'")
                if not cleaned_val:
                    return False
                if flag_low == "--write-out" and cleaned_val.startswith("@"):
                    return False
                idx += 1
                continue
            if low in _CURL_SAFE_LONG_BOOL_FLAGS:
                idx += 1
                continue
            if tok.startswith("-") and not tok.startswith("--") and len(tok) >= 2:
                if all(ch in _CURL_SAFE_SHORT_BOOL_FLAGS for ch in tok[1:]):
                    idx += 1
                    continue
                return False
            if tok.startswith("-"):
                return False
            urls.append(tok)
            idx += 1
            continue

        # PowerShell Invoke-WebRequest / Invoke-RestMethod (strict full-name allowlist)
        if low in _PWSH_HTTP_SAFE_SWITCHES:
            idx += 1
            continue
        if tok.startswith("-") and ":" in tok:
            flag_low = low.split(":", 1)[0]
            raw_val = tok.split(":", 1)[1]
            cleaned_val = raw_val.strip().strip('"').strip("'")
            if flag_low in ("-uri", "-url"):
                if not cleaned_val:
                    return False
                urls.append(raw_val)
                idx += 1
                continue
            if flag_low in ("-method", "-m"):
                if cleaned_val.lower() not in _SAFE_HTTP_METHODS:
                    return False
                idx += 1
                continue
            if flag_low == "-maximumredirection":
                if cleaned_val != "0":
                    return False
                has_max_redirection_zero = True
                idx += 1
                continue
            if flag_low in _PWSH_HTTP_SAFE_VALUE_FLAGS:
                if not cleaned_val or cleaned_val.startswith("-"):
                    return False
                idx += 1
                continue
            return False
        if low in ("-uri", "-url"):
            if idx + 1 >= n:
                return False
            raw_val = rest[idx + 1]
            if any(ch in raw_val for ch in ("$", "`", "%")):
                return False
            urls.append(raw_val)
            idx += 2
            continue
        if low in ("-method", "-m"):
            if idx + 1 >= n:
                return False
            raw_val = rest[idx + 1]
            if any(ch in raw_val for ch in ("$", "`", "%")):
                return False
            method = raw_val.strip().strip('"').strip("'").lower()
            if method not in _SAFE_HTTP_METHODS:
                return False
            idx += 2
            continue
        if low == "-maximumredirection":
            if idx + 1 >= n:
                return False
            raw_val = rest[idx + 1]
            if any(ch in raw_val for ch in ("$", "`", "%")):
                return False
            if raw_val.strip().strip('"').strip("'") != "0":
                return False
            has_max_redirection_zero = True
            idx += 2
            continue
        if low in _PWSH_HTTP_SAFE_VALUE_FLAGS:
            if idx + 1 >= n:
                return False
            raw_val = rest[idx + 1]
            if any(ch in raw_val for ch in ("$", "`", "%")):
                return False
            cleaned_val = raw_val.strip().strip('"').strip("'")
            if not cleaned_val or cleaned_val.startswith("-"):
                return False
            idx += 2
            continue
        if low.startswith("-"):
            return False
        urls.append(tok)
        idx += 1

    if not urls:
        return False
    if cmd != "curl" and not has_max_redirection_zero:
        return False
    return all(_is_loopback_http_url(u) for u in urls)


def _is_inside_tmp_dir(resolved: Path, sandbox: Sandbox) -> bool:
    parts_low = [p.lower() for p in resolved.parts]
    for i, part in enumerate(parts_low):
        # Strictly inside <workspace>/.../.ai/tmp/<target>
        if part == ".ai" and i + 1 < len(parts_low) and parts_low[i + 1] == "tmp" and i + 2 < len(parts_low):
            tmp_dir = Path(*resolved.parts[: i + 2])
            try:
                sandbox.check_write(str(tmp_dir))
                return True
            except SecurityError:
                return False
        # Strictly inside <workspace>/.../.tmp/<target>
        if part == ".tmp" and i + 1 < len(parts_low):
            tmp_dir = Path(*resolved.parts[: i + 1])
            try:
                sandbox.check_write(str(tmp_dir))
                return True
            except SecurityError:
                return False
    return False


def _is_safe_tmp_delete(cmd: str, rest: list[str], sandbox: Sandbox, *, cwd: Path | None) -> bool:
    """Allow deleting workspace-scoped .tmp files or entries inside .ai/tmp/ & .tmp/ as high_risk."""
    if cmd not in _TMP_DELETE_CMDS or not rest:
        return False
    has_recurse = False
    targets: list[str] = []
    idx = 0
    n = len(rest)
    while idx < n:
        tok = rest[idx]
        low = tok.lower()
        if low in _TMP_DELETE_VALUE_FLAGS:
            if idx + 1 >= n:
                return False
            idx += 2
            continue
        if low in _TMP_DELETE_PATH_FLAGS:
            if idx + 1 >= n:
                return False
            targets.append(rest[idx + 1])
            idx += 2
            continue
        if low in _TMP_DELETE_SWITCHES or (low.startswith("-") and "-recurse".startswith(low) and len(low) >= 2):
            if low in {"-r", "-rf", "-fr", "-rv", "-vr", "-rfv", "-frv", "--recursive", "-recurse", "/s"} or (
                low.startswith("-") and "-recurse".startswith(low) and len(low) >= 2
            ):
                has_recurse = True
            idx += 1
            continue
        if low.startswith("-") or (low.startswith("/") and len(low) == 2 and low[1].isalpha()):
            return False
        targets.append(tok)
        idx += 1

    if not targets:
        return False

    for raw in targets:
        cleaned = raw.strip().strip('"').strip("'")
        if not cleaned or any(ch in cleaned for ch in _TMP_DELETE_UNSAFE_CHARS):
            return False
        translated = translate_msys_path(cleaned)
        raw_path = Path(translated)
        if not raw_path.is_absolute():
            if cwd is None:
                return False
            raw_path = cwd / raw_path
        if raw_path.is_symlink():
            return False
        try:
            resolved = sandbox.check_write(str(raw_path))
        except SecurityError:
            return False

        if _is_inside_tmp_dir(resolved, sandbox):
            continue

        # Outside .ai/tmp/ or .tmp/: only non-recursive deletion of a single .tmp / .tmp_* file
        if has_recurse:
            return False
        if resolved.exists() and resolved.is_dir():
            return False
        name = resolved.name.lower()
        if not ((name.endswith(".tmp") and name != ".tmp") or (name.startswith(".tmp_") and len(name) > 5)):
            return False

    return True


_PWSH_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PYTHON_CMD_RE = re.compile(r"^(?:python(?:3(?:\.\d+)?)?|py)$")
_PYTHON_VALUE_FLAGS = frozenset({"-W", "-X", "--check-hash-based-pycs"})
_CRITICAL_PYTHON_MODULES = frozenset({
    "ensurepip",
    "easy_install",
    "http.server",
    "smtpd",
    "xmlrpc.server",
    "webbrowser",
    "ftplib",
    "telnetlib",
})
_GIT_CRITICAL_LONG_FLAGS = (
    "--config-env",
    "--exec-path",
    "--upload-pack",
    "--receive-pack",
    "--ext-diff",
)
_GIT_GLOBAL_VALUE_FLAGS = frozenset({
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--list-cmds",
})
_AWK_CMDS = frozenset({"awk", "gawk", "mawk", "nawk"})
_AWK_VALUE_FLAGS = frozenset({
    "-F", "-v", "-i", "-l", "-W",
    "--field-separator", "--assign", "--include", "--load",
})
_AWK_SCRIPT_FILE_FLAGS = frozenset({"-f", "-E", "--file", "--exec"})
_AWK_INLINE_FLAGS = frozenset({"-e", "--source"})
_PIP_GLOBAL_VALUE_FLAGS = frozenset({
    "--python", "--log", "--proxy", "--retries", "--timeout",
    "--exists-action", "--trusted-host", "--cert", "--client-cert",
    "--cache-dir", "--keyring-provider", "--use-feature", "--use-deprecated",
    "--config-settings",
})
_MAX_CRITICAL_NESTED_DEPTH = 4


def _is_safe_find_tmp_delete(rest: list[str], sandbox: Sandbox, *, cwd: Path | None) -> bool:
    """Allow ``find <tmp_roots...> ... -delete`` only when strictly scoped inside ``.ai/tmp/`` or ``.tmp/``."""
    has_delete = False
    for tok in rest:
        low = tok.lower()
        flag_name = low.split("=", 1)[0]
        if tok in _FIND_FORBIDDEN_CASE_SENSITIVE_FLAGS or flag_name in {"-follow", "-files0-from"}:
            return False
        if low == "-delete":
            has_delete = True
            continue
        if low in _FIND_CRITICAL_FLAGS:
            return False
    if not has_delete:
        return False

    # Collect explicit search root paths before the first predicate/expression token.
    roots: list[str] = []
    for tok in rest:
        if not tok:
            return False
        if tok == "--":
            continue
        if tok.startswith("-") or tok in {"(", ")", "!", ","}:
            break
        roots.append(tok)
    if not roots:
        return False

    for raw in roots:
        cleaned = raw.strip().strip('"').strip("'")
        if not cleaned or any(ch in cleaned for ch in _TMP_DELETE_UNSAFE_CHARS):
            return False
        translated = translate_msys_path(cleaned)
        raw_path = Path(translated)
        if not raw_path.is_absolute():
            if cwd is None:
                return False
            raw_path = cwd / raw_path
        if raw_path.is_symlink():
            return False
        try:
            resolved = sandbox.check_write(str(raw_path))
        except SecurityError:
            return False
        if not _is_inside_tmp_dir(resolved, sandbox):
            return False
    return True


def _has_git_critical_flag(args: list[str]) -> bool:
    """Return True if ``git`` args contain config or execution-override flags."""
    idx = 0
    n = len(args)
    seen_subcommand = False
    while idx < n:
        tok = args[idx]
        if tok == "--":
            break
        low = tok.lower()
        if any(low == flag or low.startswith(flag + "=") for flag in _GIT_CRITICAL_LONG_FLAGS):
            return True
        if not seen_subcommand:
            if tok == "-C" or low in _GIT_GLOBAL_VALUE_FLAGS:
                idx += 2
                continue
            if tok == "-c" or tok.startswith("-c"):
                return True
            if tok.startswith("-"):
                idx += 1
                continue
            seen_subcommand = True
        idx += 1
    return False


def _extract_python_module(args: list[str]) -> tuple[str, list[str]] | None:
    """Return ``(module_name, module_args)`` for ``python ... -m <module> ...`` invocations."""
    idx = 0
    n = len(args)
    while idx < n:
        tok = args[idx]
        if tok == "--":
            return None
        if tok == "-m":
            if idx + 1 >= n:
                return None
            return args[idx + 1].lower(), args[idx + 2 :]
        if tok.startswith("-m") and len(tok) > 2:
            return tok[2:].lower(), args[idx + 1 :]
        if tok in _PYTHON_VALUE_FLAGS:
            idx += 2
            continue
        if tok.startswith("--"):
            idx += 1
            continue
        if tok.startswith("-") and len(tok) >= 2:
            pos = 1
            while pos < len(tok):
                ch = tok[pos]
                if ch == "m":
                    attached = tok[pos + 1 :]
                    if attached:
                        return attached.lower(), args[idx + 1 :]
                    if idx + 1 >= n:
                        return None
                    return args[idx + 1].lower(), args[idx + 2 :]
                if ch in {"c", "W", "X"} or not ch.isalpha():
                    break
                pos += 1
            idx += 1
            continue
        return None
    return None


def _has_awk_inline_program(args: list[str]) -> bool:
    """Return True if ``awk``/``gawk``/``mawk``/``nawk`` executes an inline program."""
    has_script_file = False
    idx = 0
    n = len(args)
    while idx < n:
        tok = args[idx]
        low = tok.lower()
        if tok == "--":
            return not has_script_file and idx + 1 < n
        if tok in _AWK_INLINE_FLAGS or low.startswith("--source=") or (tok.startswith("-e") and len(tok) > 2):
            return True
        if tok in _AWK_SCRIPT_FILE_FLAGS:
            has_script_file = True
            idx += 2
            continue
        if low.startswith(("--file=", "--exec=")) or (tok.startswith(("-f", "-E")) and len(tok) > 2):
            has_script_file = True
            idx += 1
            continue
        if tok in _AWK_VALUE_FLAGS:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return not has_script_file
    return False


def _has_perl_inline_flag(args: list[str]) -> bool:
    for arg in args:
        if arg == "--":
            break
        if arg in {"-e", "-E"} or arg.startswith(("-e", "-E")):
            return True
        if arg.startswith("-") and not arg.startswith("--") and len(arg) >= 2:
            for ch in arg[1:]:
                if ch in ("e", "E"):
                    return True
                if ch in {"I", "M", "m", "f", "x"} or not ch.isalpha():
                    break
    return False


def _has_ruby_inline_flag(args: list[str]) -> bool:
    for arg in args:
        if arg == "--":
            break
        if arg == "-e" or arg.startswith("-e"):
            return True
        if arg.startswith("-") and not arg.startswith("--") and len(arg) >= 2:
            for ch in arg[1:]:
                if ch == "e":
                    return True
                if ch in {"I", "r", "C", "E", "F"} or not ch.isalpha():
                    break
    return False


def _has_php_inline_flag(args: list[str]) -> bool:
    for arg in args:
        if arg == "--":
            break
        if arg in {"-r", "-R", "-B", "-E", "-a"} or arg.startswith(("-r", "-R", "-B", "-E")):
            return True
        if arg.startswith("-") and not arg.startswith("--") and len(arg) >= 2:
            for ch in arg[1:]:
                if ch in ("r", "R", "B", "E", "a"):
                    return True
                if ch in {"c", "d", "f", "z"} or not ch.isalpha():
                    break
    return False


def _has_lua_inline_flag(args: list[str]) -> bool:
    for arg in args:
        if arg == "--":
            break
        if arg in {"-e", "-i"} or arg.startswith("-e"):
            return True
        if arg.startswith("-") and not arg.startswith("--") and len(arg) >= 2:
            for ch in arg[1:]:
                if ch in ("e", "i"):
                    return True
                if ch == "l" or not ch.isalpha():
                    break
    return False


def _has_python_inline_flag(args: list[str]) -> bool:
    for arg in args:
        if arg == "--":
            break
        if arg == "-c" or arg.startswith("-c"):
            return True
        if arg.startswith("-") and not arg.startswith("--") and len(arg) >= 2:
            for ch in arg[1:]:
                if ch == "c":
                    return True
                if ch in {"W", "X", "m"} or not ch.isalpha():
                    break
    return False


def _has_node_inline_flag(args: list[str]) -> bool:
    for arg in args:
        if arg == "--":
            break
        low = arg.lower()
        if low in {"-e", "-p", "--eval", "--print"}:
            return True
        if low.startswith(("--eval=", "--print=")):
            return True
        if arg.startswith(("-e", "-p")):
            return True
        if arg.startswith("-") and not arg.startswith("--") and len(arg) >= 2:
            for ch in arg[1:]:
                if ch in ("e", "p"):
                    return True
                if ch == "r" or not ch.isalpha():
                    break
    return False


def _pip_subcommand(args: list[str]) -> str | None:
    idx = 0
    n = len(args)
    while idx < n:
        tok = args[idx]
        low = tok.lower()
        if low == "--":
            idx += 1
            return args[idx].lower() if idx < n else None
        if low.startswith("--"):
            if "=" in low:
                idx += 1
                continue
            if low in _PIP_GLOBAL_VALUE_FLAGS:
                idx += 2
                continue
            idx += 1
            continue
        if low.startswith("-") and len(low) >= 2:
            idx += 1
            continue
        return low
    return None


def _is_critical_segment(
    tokens: list[str],
    *,
    is_pwsh: bool = False,
    sandbox: Sandbox | None = None,
    cwd: Path | None = None,
    _depth: int = 0,
    raw_tokens: Sequence[str] | None = None,
    unwrapped: UnwrapResult | None = None,
) -> str | None:
    if not tokens:
        return None
    if _depth > _MAX_CRITICAL_NESTED_DEPTH:
        return "嵌套命令层级过深，需要 PIN 确认"
    # For PowerShell hashtable key assignments (e.g. "Cmd = $p.CommandLine" or "Cmd = Stop-Process"),
    # strip the "<key> =" prefix and recursively inspect the right-hand side.
    if is_pwsh and len(tokens) >= 2 and tokens[1] == "=" and _PWSH_IDENT_RE.fullmatch(tokens[0]):
        return _is_critical_segment(
            tokens[2:],
            is_pwsh=is_pwsh,
            sandbox=sandbox,
            cwd=cwd,
            _depth=_depth + 1,
            raw_tokens=raw_tokens[2:] if raw_tokens is not None else None,
        )

    if unwrapped is None:
        unwrapped = unwrap_command_tokens(tokens, is_pwsh=is_pwsh, raw_tokens=raw_tokens)
    if unwrapped.ambiguous:
        return f"命令包装器参数无法安全解析 ({unwrapped.reason})，需要 PIN 确认"
    for wrapper in unwrapped.saw_wrappers:
        if wrapper in _CRITICAL_BASH_CMDS or wrapper in _CRITICAL_PWSH_CMDS:
            return f"极高危命令 ({wrapper})，需要 PIN 确认"

    for nested in unwrapped.nested_commands:
        nested_segments = _split_critical_segments(nested, is_pwsh=is_pwsh)
        if nested_segments is None:
            return "嵌套命令引号格式异常，需要 PIN 确认"
        for nested_seg in nested_segments:
            nested_tok = tokenize_segment(nested_seg, posix=(not is_pwsh))
            if nested_tok.malformed:
                return f"嵌套命令引号或转义格式异常 ({nested_tok.reason})，需要 PIN 确认"
            nested_reason = _is_critical_segment(
                nested_tok.tokens,
                is_pwsh=is_pwsh,
                sandbox=sandbox,
                cwd=cwd,
                _depth=_depth + 1,
                raw_tokens=nested_tok.raw_tokens,
            )
            if nested_reason is not None:
                return nested_reason

    if not unwrapped.tokens:
        return _redirection_critical_write_reason(tokens, raw_tokens=raw_tokens, is_pwsh=is_pwsh, cwd=cwd)
    redir_reason = _redirection_critical_write_reason(tokens, raw_tokens=raw_tokens, is_pwsh=is_pwsh, cwd=cwd)
    if redir_reason is not None:
        return redir_reason
    cmd = _strip_exe(unwrapped.tokens[0])
    rest = unwrapped.tokens[1:]
    if cmd in _LOOPBACK_HTTP_CMDS and _is_safe_loopback_http(cmd, rest, is_pwsh=is_pwsh):
        return None
    if sandbox is not None and cmd in _TMP_DELETE_CMDS and _is_safe_tmp_delete(cmd, rest, sandbox, cwd=cwd):
        return None
    if cmd in _CRITICAL_BASH_CMDS or cmd in _CRITICAL_PWSH_CMDS:
        return f"极高危命令 ({cmd})，需要 PIN 确认"
    if cmd == "find" and any(a.lower() in _FIND_CRITICAL_FLAGS for a in rest):
        if sandbox is not None and _is_safe_find_tmp_delete(rest, sandbox, cwd=cwd):
            return None
        return "高危 find 执行/删除/写文件操作，需要 PIN 确认"
    if cmd == "uniq":
        uniq_reason = _uniq_critical_write_reason(rest, sandbox=sandbox, cwd=cwd)
        if uniq_reason is not None:
            return uniq_reason
    if cmd == "git" and _has_git_critical_flag(rest):
        return "高危 git 配置/执行覆盖参数，需要 PIN 确认"
    if _PYTHON_CMD_RE.fullmatch(cmd):
        if _has_python_inline_flag(rest):
            return "内联 Python 代码执行 (python -c)，需要 PIN 确认"
        py_mod = _extract_python_module(rest)
        if py_mod is not None:
            mod_name, mod_args = py_mod
            if mod_name in {"pip", "pip3"} and _pip_subcommand(mod_args) in {"install", "uninstall"}:
                return "包安装/卸载命令 (python -m pip)，需要 PIN 确认"
            if mod_name in _CRITICAL_PYTHON_MODULES:
                return f"高危 Python 模块执行 (python -m {mod_name})，需要 PIN 确认"
    if cmd == "node" and _has_node_inline_flag(rest):
        return "内联 Node 代码执行 (node -e)，需要 PIN 确认"
    if cmd in _AWK_CMDS and _has_awk_inline_program(rest):
        return f"内联脚本执行 ({cmd})，需要 PIN 确认"
    if cmd == "perl" and _has_perl_inline_flag(rest):
        return "内联脚本执行 (perl -e)，需要 PIN 确认"
    if cmd == "ruby" and _has_ruby_inline_flag(rest):
        return "内联脚本执行 (ruby -e)，需要 PIN 确认"
    if cmd == "php" and _has_php_inline_flag(rest):
        return "内联脚本执行 (php -r)，需要 PIN 确认"
    if cmd == "lua" and _has_lua_inline_flag(rest):
        return "内联脚本执行 (lua -e)，需要 PIN 确认"
    if cmd in {"pip", "pip3"} and _pip_subcommand(rest) in {"install", "uninstall"}:
        return "包安装/卸载命令，需要 PIN 确认"
    if cmd in {"npm", "pnpm"} and any(a.lower() in {"-g", "--global"} for a in rest):
        return "全局包变更命令，需要 PIN 确认"
    return None


_CRITICAL_MARKERS = (
    "-encodedcommand",
    " -enc ",
    "| bash",
    "| sh",
    "| iex",
    "invoke-expression",
    "$(",
    "`",
)


def _strip_single_quoted_literals(command: str, *, shell: str) -> str | None:
    """Replace strictly literal single-quoted spans with ``''`` for marker scanning.

    Applies to ``pwsh`` (``'...'`` with ``''`` escaping and ``@'...'@``
    here-strings) and ``git_bash`` (POSIX ``'...'``, excluding ``$'...'`` ANSI-C
    strings). Double-quoted strings and ``@"..."@`` here-strings remain intact
    because shells expand ``$(...)`` / backticks inside them. Returns ``None``
    on unbalanced quotes/here-strings or unsupported shells so callers fail
    closed to raw substring scanning.
    """
    if shell not in {"pwsh", "git_bash"}:
        return None
    is_pwsh = shell == "pwsh"
    if is_pwsh:
        command = normalize_pwsh_delimiters(command, is_pwsh=True)
    out: list[str] = []
    in_single = False
    in_double = False
    here_quote: str | None = None
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if here_quote is not None:
            if ch in ("\r", "\n"):
                if here_quote == '"':
                    out.append(ch)
                i += 1
                while i < n and command[i] in ("\r", "\n"):
                    if here_quote == '"':
                        out.append(command[i])
                    i += 1
                if i + 1 < n and command[i] == here_quote and command[i + 1] == "@":
                    out.append('"@' if here_quote == '"' else "''")
                    i += 2
                    here_quote = None
                continue
            if here_quote == '"':
                out.append(ch)
            i += 1
            continue

        if not in_single and not in_double:
            if is_pwsh and ch == "@" and i + 2 < n and command[i + 1] in ("'", '"'):
                j = i + 2
                while j < n and command[j] in (" ", "\t"):
                    j += 1
                if j < n and command[j] in ("\r", "\n"):
                    here_quote = command[i + 1]
                    if here_quote == '"':
                        out.append(command[i : j + 1])
                    i = j + 1
                    continue
            # Bash ANSI-C string $'...' supports \' escapes: fail closed
            if not is_pwsh and ch == "$" and i + 1 < n and command[i + 1] == "'":
                return None
            if is_pwsh and ch == "`" and i + 1 < n:
                out.append(ch)
                out.append(command[i + 1])
                i += 2
                continue
            if not is_pwsh and ch == "\\" and i + 1 < n:
                out.append(ch)
                out.append(command[i + 1])
                i += 2
                continue
            if ch == "'":
                in_single = True
                i += 1
                continue
            if ch == '"':
                in_double = True
                out.append(ch)
                i += 1
                continue
            out.append(ch)
            i += 1
            continue

        if in_single:
            if is_pwsh and ch == "'" and i + 1 < n and command[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                in_single = False
                out.append("''")
            i += 1
            continue

        # in_double: preserve contents so $(...) / backticks / markers remain visible
        if is_pwsh and ch == "`" and i + 1 < n:
            out.append(ch)
            out.append(command[i + 1])
            i += 2
            continue
        if not is_pwsh and ch == "\\" and i + 1 < n:
            out.append(ch)
            out.append(command[i + 1])
            i += 2
            continue
        if is_pwsh and ch == '"' and i + 1 < n and command[i + 1] == '"':
            out.append('""')
            i += 2
            continue
        if ch == '"':
            in_double = False
        out.append(ch)
        i += 1

    if in_single or in_double or here_quote is not None:
        return None
    return "".join(out)


def classify_command(
    command: str,
    shell: str,
    sandbox: Sandbox,
    *,
    cwd: Path | None = None,
    parsed: ParsedCommand | None = None,
) -> tuple[CommandRisk, str]:
    """Return (risk, reason) for a shell command after check_command()."""
    text = (command or "").strip()
    if not text:
        raise SecurityError("命令不能为空")
    is_pwsh = shell == "pwsh"
    if parsed is not None and parsed.text == text and parsed.is_pwsh == is_pwsh:
        ctx = parsed
    else:
        ctx = parse_command(text, is_pwsh=is_pwsh)

    check_command(text, shell=shell, parsed=ctx)
    analysis_text = normalize_pwsh_delimiters(text, is_pwsh=is_pwsh)

    # 1. Strict read-only check
    if not _has_unsafe_syntax(text, shell):
        segments = _split_pipeline_segments(analysis_text, is_pwsh=is_pwsh)
        if segments:
            reuse_parsed = (
                not ctx.unbalanced
                and len(segments) == len(ctx.segments)
                and all(a == b for a, b in zip(segments, ctx.segments, strict=True))
            )
            all_readonly = True
            for idx, seg in enumerate(segments):
                if reuse_parsed and not is_pwsh:
                    tok_res = ctx.tokenize_segment_at(idx, posix=True)
                    if tok_res.malformed:
                        all_readonly = False
                        break
                    tokens = tok_res.tokens
                elif reuse_parsed and is_pwsh and '""' not in seg and "''" not in seg:
                    tok_res = ctx.tokenize_segment_at(idx, posix=False)
                    if tok_res.malformed:
                        all_readonly = False
                        break
                    tokens = list(tok_res.raw_tokens)
                else:
                    try:
                        tokens = shlex.split(seg, posix=(not is_pwsh))
                    except ValueError:
                        all_readonly = False
                        break
                if not _is_segment_readonly(tokens, shell, sandbox, cwd=cwd):
                    all_readonly = False
                    break
            if all_readonly:
                return "read_only", "无副作用只读命令自动放行"

    # 2. Critical (PIN-protected) check across ALL unquoted separators (;, \n, \r, &, |, (), {})
    raw_lowered = analysis_text.lower()
    if any(marker in raw_lowered for marker in _CRITICAL_MARKERS):
        marker_scan_text = _strip_single_quoted_literals(analysis_text, shell=shell)
        lowered = (marker_scan_text if marker_scan_text is not None else analysis_text).lower()
        if any(marker in lowered for marker in _CRITICAL_MARKERS):
            return "critical", "检测到远程脚本/编码执行或高危管道/子壳"

    if ctx.unbalanced:
        # Unbalanced quotes or unclosed here-string: fail closed to critical
        return "critical", "命令存在未闭合引号或转义，需要 PIN 确认"

    for idx, seg in enumerate(ctx.segments):
        tok_res = ctx.tokenize_segment_at(idx, posix=(not is_pwsh))
        if tok_res.malformed:
            return "critical", f"命令引号或转义格式异常 ({tok_res.reason})，需要 PIN 确认"
        reason = _is_critical_segment(
            tok_res.tokens,
            is_pwsh=is_pwsh,
            sandbox=sandbox,
            cwd=cwd,
            raw_tokens=tok_res.raw_tokens,
            unwrapped=ctx.unwrap_segment_at(idx, posix=(not is_pwsh), is_pwsh=is_pwsh),
        )
        if reason is not None:
            return "critical", reason
        if not is_pwsh and "\\" in seg:
            win_res = ctx.tokenize_segment_at(idx, posix=False)
            if not win_res.malformed:
                win_reason = _is_critical_segment(
                    win_res.tokens,
                    is_pwsh=False,
                    sandbox=sandbox,
                    cwd=cwd,
                    raw_tokens=win_res.raw_tokens,
                    unwrapped=ctx.unwrap_segment_at(idx, posix=False, is_pwsh=False),
                )
                if win_reason is not None:
                    return "critical", win_reason

    return "high_risk", "常规变更命令，需要对话内确认"
