"""Lexical command risk classifier for auto-allowing side-effect-free commands.

Design rules:
* Every command first passes check_command() (hard destructive blockers).
* A command is classified as "read_only" ONLY when every pipeline segment
  passes a strict lexical allowlist with zero redirections, subshells, or
  sensitive path targets. Anything ambiguous stays "high_risk" or "critical".
* "critical" commands require an additional owner PIN during in-chat approval.
"""

from __future__ import annotations

import re
import shlex
from typing import Literal

from .command_guard import check_command
from .sandbox import Sandbox, SecurityError

CommandRisk = Literal["read_only", "high_risk", "critical"]

# Syntax tokens that disqualify automatic read-only execution.
_UNSAFE_SYNTAX_RE = re.compile(
    r"(?:[\r\n;]|(?<!\|)\|(?!\|)|(?<!&)&\s*$|(?<!&)&\s+(?!&)|>>?|<<|[<>]\(|\$\(|`)"
)
# Pipe splitting outside quotes is handled carefully; simple split on || / && / |
_CHAIN_SPLIT_RE = re.compile(r"\s*(?:\|\||&&|\|)\s*")

_SENSITIVE_PATH_TOKENS = (
    ".env",
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    "oauth_store",
    "audit.jsonl",
)

# Read-only allowlists
_GIT_READ_SUBCOMMANDS = frozenset({
    "status",
    "diff",
    "log",
    "show",
    "rev-parse",
    "ls-files",
    "ls-tree",
    "blame",
    "describe",
    "shortlog",
    "reflog",
    "branch",
    "tag",
    "remote",
    "config",
    "version",
    "--version",
})
_GIT_FORBIDDEN_GLOBAL_FLAGS = frozenset({"-c", "--exec-path", "--upload-pack", "--receive-pack"})
_GIT_BRANCH_TAG_MUTATING = frozenset({"-d", "-D", "-m", "-M", "-f", "--delete", "--move", "--force", "-a", "-s", "--sign"})

_FIND_FORBIDDEN_FLAGS = frozenset({"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fls", "-fprint", "-fprint0", "-fprintf"})

_BASH_READONLY_CMDS = frozenset({
    "pwd", "ls", "ll", "dir", "tree", "cat", "head", "tail", "wc",
    "grep", "egrep", "fgrep", "rg", "which", "where", "type", "file",
    "stat", "du", "df", "uname", "whoami", "hostname", "date", "echo",
    "printf", "sort", "uniq", "cut", "tr", "basename", "dirname",
    "realpath", "readlink", "find",
})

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
    "where-object", "where",
    "sort-object", "sort",
    "format-table", "ft",
    "format-list", "fl",
    "out-string",
    "write-output",
})

_PWSH_BLOCKED_DRIVES = ("env:", "hklm:", "hkcu:", "hkcr:", "hku:", "hkcc:", "cert:", "wsman:")

_CRITICAL_BASH_CMDS = frozenset({
    "rm", "rmdir", "rd", "del", "erase", "shred", "sdelete",
    "chmod", "chown", "chgrp", "icacls", "takeown", "attrib",
    "reg", "sc", "net", "netsh", "schtasks", "taskkill", "kill", "pkill",
    "curl", "wget", "powershell", "pwsh", "cmd", "bash", "sh",
    "winget", "choco", "scoop", "msiexec",
})

_CRITICAL_PWSH_CMDS = frozenset({
    "remove-item", "ri", "rm", "rmdir", "rd", "del", "erase", "clear-content", "clc",
    "set-executionpolicy", "stop-process", "spps", "kill",
    "stop-service", "restart-service", "set-service", "new-service",
    "invoke-webrequest", "iwr", "invoke-restmethod", "irm", "start-bitstransfer",
    "invoke-expression", "iex", "remove-itemproperty", "set-itemproperty",
    "new-scheduledtask", "register-scheduledtask", "unregister-scheduledtask",
})


def _strip_exe(token: str) -> str:
    name = token.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return name


def _has_unsafe_syntax(command: str) -> bool:
    if any(ch in command for ch in ("\r", "\n", ";", "`", "$(", "<<", "<(", ">(")):
        return True
    # Check unquoted > or < or single &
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
        elif ch == "\\" and not in_single and i + 1 < n:
            i += 2
            continue
        elif not in_single and not in_double:
            if ch in (">", "<"):
                return True
            if ch == "&":
                if i + 1 < n and command[i + 1] == "&":
                    i += 2
                    continue
                return True
        i += 1
    return in_single or in_double


def _split_pipeline_segments(command: str) -> list[str] | None:
    """Split by unquoted |, ||, && into segments."""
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
        elif ch == "\\" and not in_single and i + 1 < n:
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
    if not token or token.startswith("-"):
        return False
    if any(sep in token for sep in ("/", "\\", "~", "..")):
        return True
    if len(token) >= 2 and token[1] == ":" and token[0].isalpha():
        return True
    return False


def _args_safe_for_readonly(args: list[str], sandbox: Sandbox) -> bool:
    for arg in args:
        low = arg.lower()
        if any(tok in low for tok in _SENSITIVE_PATH_TOKENS):
            return False
        if any(drive in low for drive in _PWSH_BLOCKED_DRIVES):
            return False
        if _looks_like_path(arg):
            try:
                sandbox.check_read(arg)
            except SecurityError:
                return False
    return True


def _is_git_readonly(args: list[str]) -> bool:
    if not args:
        return True
    idx = 0
    while idx < len(args):
        tok = args[idx]
        low = tok.lower()
        if low in _GIT_FORBIDDEN_GLOBAL_FLAGS or low.startswith("-c=") or low.startswith("--exec-path="):
            return False
        if tok == "-C":
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        sub = low
        if sub not in _GIT_READ_SUBCOMMANDS:
            return False
        rest = args[idx + 1 :]
        if sub in {"branch", "tag"}:
            if any(r in _GIT_BRANCH_TAG_MUTATING for r in rest):
                return False
            # Positional args on branch/tag create branches/tags; allow only flags or --list
            positionals = [r for r in rest if not r.startswith("-")]
            if positionals and "--list" not in rest and "-l" not in rest:
                return False
        elif sub == "remote":
            if any(r.lower() in {"add", "remove", "rm", "rename", "set-url", "prune", "update"} for r in rest):
                return False
        elif sub == "config":
            if not any(r in {"--get", "--get-all", "--list", "-l"} for r in rest):
                return False
        return True
    return "--version" in args


def _is_dev_tool_readonly(cmd: str, args: list[str]) -> bool:
    if cmd in {"python", "python3", "py"}:
        return args in (["--version"], ["-V"])
    if cmd == "node":
        return args in (["-v"], ["--version"])
    if cmd in {"npm", "pnpm", "yarn"}:
        return bool(args) and args[0].lower() in {"-v", "--version", "list", "ls", "info", "outdated", "view"}
    if cmd in {"pip", "pip3", "uv"}:
        return bool(args) and args[0].lower() in {"--version", "-V", "list", "show", "freeze"}
    if cmd == "pytest":
        return "--collect-only" in args or args in (["--version"], ["-V"])
    return False


def _is_segment_readonly(tokens: list[str], shell: str, sandbox: Sandbox) -> bool:
    if not tokens:
        return False
    cmd = _strip_exe(tokens[0])
    args = tokens[1:]
    if not _args_safe_for_readonly(args, sandbox):
        return False
    if cmd == "git":
        return _is_git_readonly(args)
    if _is_dev_tool_readonly(cmd, args):
        return True
    if shell == "pwsh":
        if cmd in _PWSH_READONLY_CMDS:
            return True
        return False
    # git_bash
    if cmd == "find":
        if any(a.lower() in _FIND_FORBIDDEN_FLAGS for a in args):
            return False
        return True
    return cmd in _BASH_READONLY_CMDS


def classify_command(command: str, shell: str, sandbox: Sandbox) -> tuple[CommandRisk, str]:
    """Return (risk, reason) for a shell command after check_command()."""
    check_command(command)
    text = command.strip()

    # 1. Strict read-only check
    if not _has_unsafe_syntax(text):
        segments = _split_pipeline_segments(text)
        if segments:
            all_readonly = True
            for seg in segments:
                try:
                    tokens = shlex.split(seg, posix=(shell != "pwsh"))
                except ValueError:
                    all_readonly = False
                    break
                if not _is_segment_readonly(tokens, shell, sandbox):
                    all_readonly = False
                    break
            if all_readonly:
                return "read_only", "无副作用只读命令自动放行"

    # 2. Critical (PIN-protected) check
    lowered = text.lower()
    if any(marker in lowered for marker in ("-encodedcommand", " -enc ", "| bash", "| sh", "| iex", "invoke-expression")):
        return "critical", "检测到远程脚本/编码执行或高危管道"

    segments = _split_pipeline_segments(text) or [text]
    for seg in segments:
        try:
            tokens = shlex.split(seg, posix=(shell != "pwsh"))
        except ValueError:
            tokens = seg.split()
        if not tokens:
            continue
        cmd = _strip_exe(tokens[0])
        if cmd in _CRITICAL_BASH_CMDS or cmd in _CRITICAL_PWSH_CMDS:
            return "critical", f"极高危命令 ({cmd})，需要 PIN 确认"
        if cmd in {"pip", "pip3"} and len(tokens) > 1 and tokens[1].lower() in {"install", "uninstall"}:
            return "critical", "包安装/卸载命令，需要 PIN 确认"
        if cmd in {"npm", "pnpm"} and any(a.lower() in {"-g", "--global"} for a in tokens[1:]):
            return "critical", "全局包变更命令，需要 PIN 确认"

    return "high_risk", "常规变更命令，需要对话内确认"
