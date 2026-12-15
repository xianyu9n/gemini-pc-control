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

import re
import shlex
from pathlib import Path
from typing import Literal

from .command_guard import check_command
from .sandbox import Sandbox, SecurityError, translate_msys_path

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
_GIT_FORBIDDEN_FLAG_PREFIXES = (
    "-c",
    "--config-env",
    "--exec-path",
    "--upload-pack",
    "--receive-pack",
    "--output",
    "--ext-diff",
    "--pager",
    "--git-dir",
    "--work-tree",
)
_GIT_BRANCH_TAG_MUTATING = frozenset({
    "-d", "-D", "-m", "-M", "-f", "--delete", "--move", "--force",
    "-a", "-s", "--sign", "-c", "-C", "--copy", "--create-reflog",
})
_GIT_CONFIG_ALLOWED_FLAGS = frozenset({"--get", "--get-all", "--list", "-l", "--show-origin", "--local", "--global"})
_GIT_CONFIG_FORBIDDEN_FLAGS = frozenset({
    "--add", "--replace-all", "--unset", "--unset-all", "--remove-section",
    "--rename-section", "--edit", "-e", "--file", "-f", "--blob",
})

_FIND_FORBIDDEN_FLAGS = frozenset({
    "-exec", "-execdir", "-ok", "-okdir", "-delete",
    "-fls", "-fprint", "-fprint0", "-fprintf",
})

_RG_FORBIDDEN_PREFIXES = ("--pre", "-f", "--file", "--ignore-file")
_SORT_FORBIDDEN_PREFIXES = ("-o", "--output", "--compress-program", "--files0-from")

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
    "chmod", "chown", "chgrp", "icacls", "takeown", "attrib",
    "reg", "regedit", "sc", "net", "netsh", "schtasks", "taskkill", "kill", "pkill",
    "curl", "wget", "powershell", "pwsh", "cmd", "bash", "sh",
    "winget", "choco", "scoop", "msiexec",
    "certutil", "bitsadmin", "mshta", "rundll32", "wmic", "regsvr32",
})

_CRITICAL_PWSH_CMDS = frozenset({
    "remove-item", "ri", "rm", "rmdir", "rd", "del", "erase", "clear-content", "clc",
    "set-executionpolicy", "stop-process", "spps", "kill",
    "stop-service", "restart-service", "set-service", "new-service",
    "invoke-webrequest", "iwr", "invoke-restmethod", "irm", "start-bitstransfer",
    "invoke-expression", "iex", "remove-itemproperty", "set-itemproperty",
    "new-scheduledtask", "register-scheduledtask", "unregister-scheduledtask",
    "start-process", "saps", "start",
})


def _strip_exe(token: str) -> str:
    cleaned = token.strip().strip('"').strip("'")
    name = cleaned.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    for ext in (".exe", ".com", ".bat", ".cmd"):
        if name.endswith(ext):
            name = name[: -len(ext)]
            break
    return name


def _has_unsafe_syntax(command: str, shell: str) -> bool:
    """Strict syntax guard for auto read-only mode.

    Rejects newlines, semicolons, redirections, subshells, scriptblocks,
    variable expansions, globs, and unbalanced quotes.
    """
    # Always reject control/expansion/block characters anywhere (even inside quotes for $ / ` / newlines)
    if any(ch in command for ch in ("\r", "\n", ";", "`", "$", "{", "}", "(", ")")):
        return True
    is_pwsh = shell == "pwsh"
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


def _extract_path_candidates(arg: str) -> list[str]:
    candidates: list[str] = []
    if arg.startswith("-"):
        # Inspect value portion of --flag=value or -f=value
        if "=" in arg:
            _, val = arg.split("=", 1)
            if val:
                candidates.append(val)
        return candidates
    candidates.append(arg)
    return candidates


def _args_safe_for_readonly(args: list[str], sandbox: Sandbox, *, cwd: Path | None = None) -> bool:
    for arg in args:
        low = arg.lower()
        if any(tok in low for tok in _SENSITIVE_PATH_TOKENS):
            return False
        if any(drive in low for drive in _PWSH_BLOCKED_DRIVES):
            return False
        if "%" in arg:
            return False
        for candidate in _extract_path_candidates(arg):
            translated = translate_msys_path(candidate)
            if _looks_like_path(translated):
                check_target = translated
                if cwd is not None and not Path(translated).is_absolute() and not translated.startswith("~"):
                    check_target = str(cwd / translated)
                try:
                    sandbox.check_read(check_target)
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
        # Note: -C (uppercase) is directory switch (already sandbox-checked via _args_safe_for_readonly);
        # -c (lowercase, including -ckey=val) is config injection and MUST be blocked.
        if tok == "-C":
            idx += 2
            continue
        if tok.startswith("-c") or any(low == p or low.startswith(p + "=") for p in _GIT_FORBIDDEN_FLAG_PREFIXES[1:]):
            return False
        if tok.startswith("-"):
            idx += 1
            continue
        sub = low
        if sub not in _GIT_READ_SUBCOMMANDS:
            return False
        rest = args[idx + 1 :]
        # Reject output/ext-diff flags on any git subcommand (e.g. git diff --output=file)
        for r in rest:
            rl = r.lower()
            if rl in {"--output", "--ext-diff", "--exec-path"} or rl.startswith("--output="):
                return False
        if sub in {"branch", "tag"}:
            if any(r in _GIT_BRANCH_TAG_MUTATING for r in rest):
                return False
            positionals = [r for r in rest if not r.startswith("-")]
            if positionals and "--list" not in rest and "-l" not in rest:
                return False
        elif sub == "remote":
            if any(r.lower() in {"add", "remove", "rm", "rename", "set-url", "prune", "update", "set-head", "set-branches"} for r in rest):
                return False
        elif sub == "config":
            if any(r.lower() in _GIT_CONFIG_FORBIDDEN_FLAGS or r.lower().startswith("--file=") for r in rest):
                return False
            if not any(r in {"--get", "--get-all", "--list", "-l"} for r in rest):
                return False
            # --get <key> takes at most 1 positional key; 2+ positionals write values!
            positionals = [r for r in rest if not r.startswith("-")]
            if ("--list" in rest or "-l" in rest) and positionals:
                return False
            if len(positionals) > 1:
                return False
        return True
    return "--version" in args


def _is_dev_tool_readonly(cmd: str, args: list[str]) -> bool:
    if cmd in {"python", "python3", "py"}:
        return args in (["--version"], ["-V"])
    if cmd == "node":
        return args in (["-v"], ["--version"])
    if cmd in {"npm", "pnpm", "yarn"}:
        return args in (["-v"], ["--version"]) or (
            bool(args) and args[0].lower() in {"list", "ls", "outdated"}
            and not any(a.startswith("--prefix") for a in args[1:])
        )
    if cmd in {"pip", "pip3", "uv"}:
        return bool(args) and args[0].lower() in {"--version", "-v", "list", "show", "freeze"}
    if cmd == "pytest":
        # --collect-only executes module top-level code & conftest.py -> NOT read_only!
        return args in (["--version"], ["-V"])
    return False


def _is_segment_readonly(tokens: list[str], shell: str, sandbox: Sandbox, *, cwd: Path | None = None) -> bool:
    if not tokens:
        return False
    cmd = _strip_exe(tokens[0])
    args = tokens[1:]
    if not _args_safe_for_readonly(args, sandbox, cwd=cwd):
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
        if any(a.lower() in _FIND_FORBIDDEN_FLAGS for a in args):
            return False
        return True
    if cmd == "rg":
        if any(a.lower() == p or a.lower().startswith(p + "=") for a in args for p in _RG_FORBIDDEN_PREFIXES):
            return False
        return True
    if cmd == "sort":
        if any(a.lower() == p or a.lower().startswith(p + "=") or (p == "-o" and a.startswith("-o")) for a in args for p in _SORT_FORBIDDEN_PREFIXES):
            return False
        return True
    if cmd == "printf":
        if any(a == "-v" or a.startswith("-v") for a in args):
            return False
        return True
    return cmd in _BASH_READONLY_CMDS


def _is_critical_segment(tokens: list[str]) -> str | None:
    if not tokens:
        return None
    # Unwrap simple wrappers like & or .
    idx = 0
    while idx < len(tokens) and tokens[idx] in {"&", ".", "call", "env", "sudo", "nohup"}:
        idx += 1
    if idx >= len(tokens):
        return None
    cmd = _strip_exe(tokens[idx])
    rest = tokens[idx + 1 :]
    if cmd in _CRITICAL_BASH_CMDS or cmd in _CRITICAL_PWSH_CMDS:
        return f"极高危命令 ({cmd})，需要 PIN 确认"
    if cmd in {"python", "python3", "py"} and any(a in {"-c", "-m"} and a == "-c" for a in rest):
        return "内联 Python 代码执行 (python -c)，需要 PIN 确认"
    if cmd == "node" and any(a in {"-e", "--eval", "-p", "--print"} for a in rest):
        return "内联 Node 代码执行 (node -e)，需要 PIN 确认"
    if cmd in {"pip", "pip3"} and rest and rest[0].lower() in {"install", "uninstall"}:
        return "包安装/卸载命令，需要 PIN 确认"
    if cmd in {"npm", "pnpm"} and any(a.lower() in {"-g", "--global"} for a in rest):
        return "全局包变更命令，需要 PIN 确认"
    return None


def classify_command(
    command: str,
    shell: str,
    sandbox: Sandbox,
    *,
    cwd: Path | None = None,
) -> tuple[CommandRisk, str]:
    """Return (risk, reason) for a shell command after check_command()."""
    check_command(command)
    text = command.strip()
    is_pwsh = shell == "pwsh"

    # 1. Strict read-only check
    if not _has_unsafe_syntax(text, shell):
        segments = _split_pipeline_segments(text, is_pwsh=is_pwsh)
        if segments:
            all_readonly = True
            for seg in segments:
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

    # 2. Critical (PIN-protected) check across ALL separators (;, \n, \r, &, |, parens)
    lowered = text.lower()
    if any(
        marker in lowered
        for marker in ("-encodedcommand", " -enc ", "| bash", "| sh", "| iex", "invoke-expression", "$(", "`")
    ):
        return "critical", "检测到远程脚本/编码执行或高危管道/子壳"

    for raw_seg in _ALL_SEPARATOR_RE.split(text):
        seg = raw_seg.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg, posix=(not is_pwsh))
        except ValueError:
            tokens = seg.split()
        reason = _is_critical_segment(tokens)
        if reason is not None:
            return "critical", reason

    return "high_risk", "常规变更命令，需要对话内确认"
