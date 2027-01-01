"""Shared shell-aware tokenization and execution-wrapper unwrapping.

Used by both ``command_guard.py`` (hard destructive blockers) and
``command_classifier.py`` (L3 PIN critical classification) so every command
reaches policy checks with its true executable and normalized flags.
"""

from __future__ import annotations

import base64
import binascii
import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass, field

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$", re.DOTALL)
_PWSH_ASSIGN_OPS = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "??="})
_PWSH_ASSIGN_OP_PATTERN = r"(?:\+=|-=|\*=|/=|%=|\?\?=|=)"
_PWSH_TYPE_PREFIX_PATTERN = r"(?:\[(?:[^\[\]]|\[[^\]]*\])+\])"
_PWSH_VAR_PATTERN = r"\$(?:\{[^}]+\}|[A-Za-z0-9_]+(?::[A-Za-z0-9_]+)?)(?:\.[A-Za-z_][A-Za-z0-9_]*|\[[^\]]*\])*"
_PWSH_TYPE_CONSTRAINT_RE = re.compile(rf"^{_PWSH_TYPE_PREFIX_PATTERN}+$")
_PWSH_VAR_LHS_RE = re.compile(rf"^{_PWSH_TYPE_PREFIX_PATTERN}*{_PWSH_VAR_PATTERN}$")
_PWSH_COMPACT_ASSIGN_RE = re.compile(
    rf"^{_PWSH_TYPE_PREFIX_PATTERN}*{_PWSH_VAR_PATTERN}{_PWSH_ASSIGN_OP_PATTERN}((?:(?!=).*)?)$",
    re.DOTALL,
)
_PWSH_ATTACHED_OP_RE = re.compile(rf"^{_PWSH_ASSIGN_OP_PATTERN}((?!=).+)$", re.DOTALL)
_NUMERIC_FLAG_RE = re.compile(r"^(?:[+-]\d+|--\d+)$")
_PWSH_HERESTRING_RE = re.compile(
    r"""@'[ \t]*\r?\n.*?\r?\n'@|@"[ \t]*\r?\n.*?\r?\n"@""",
    re.DOTALL,
)
_CMD_PRE_FLAGS = frozenset({
    "/q", "/d", "/a", "/u", "/s",
    "/e:on", "/e:off", "/v:on", "/v:off", "/f:on", "/f:off",
})
_CMD_EXEC_FLAGS = frozenset({"/c", "/k", "/r"})
_POSIX_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ash"})
_PWSH_SHELLS = frozenset({"pwsh", "powershell"})
_FIND_EXEC_FLAGS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
_FIND_EXEC_TERMINATORS = frozenset({";", "+", r"\;", r"\+"})
_LEADING_GROUPING_TOKENS = frozenset({"{", "}", "(", ")", "!"})
_POSIX_PREFIX_KEYWORDS = frozenset({
    "!", "if", "then", "elif", "else", "do", "while", "until", "coproc",
})
_REDIR_OP_ONLY_RE = re.compile(
    r"^(?:&>>?|(?:\d+)?(?:<<<|<<-|<<|>>|>\||>&|<&|<>|>|<))$"
)
_REDIR_ATTACHED_RE = re.compile(
    r"^(?P<op>&>>?|(?:\d+)?(?:<<<|<<-|<<|>>|>\||>&|<&|<>|>|<))(?P<target>.+)$",
    re.DOTALL,
)
_FALLBACK_SEGMENT_SPLIT = re.compile(r"[;\r\n(){}]+|(?<![<>])&(?![>])|(?<!>)\|")
_PARAM_EXPANSION_BREAK_CHARS = frozenset({";", "&", "|", "\r", "\n", "(", ")", "{", "`"})

PWSH_UNICODE_SINGLE_QUOTES = frozenset({"\u2018", "\u2019", "\u201a", "\u201b"})
PWSH_UNICODE_DOUBLE_QUOTES = frozenset({"\u201c", "\u201d", "\u201e"})
PWSH_UNICODE_DASHES = frozenset({"\u2013", "\u2014", "\u2015"})
_PWSH_UNICODE_DELIM_RE = re.compile(r"[\u2013-\u2015\u2018-\u201e]")
_PWSH_UNICODE_QUOTE_RE = re.compile(r"[\u2018-\u201e]")


def has_pwsh_unicode_quotes(text: str) -> bool:
    """Return True if ``text`` contains any PowerShell Unicode smart-quote delimiter."""
    return bool(_PWSH_UNICODE_QUOTE_RE.search(text))


def normalize_pwsh_leading_dash(token: str) -> str:
    """Normalize leading PowerShell Unicode dashes (U+2013-U+2015) on a flag token."""
    stripped = token.strip()
    if not stripped or stripped[0] not in PWSH_UNICODE_DASHES:
        return stripped
    idx = 0
    n = len(stripped)
    while idx < n and (stripped[idx] in PWSH_UNICODE_DASHES or stripped[idx] == "-"):
        idx += 1
    return ("-" * idx) + stripped[idx:]


def _pwsh_quote_kind(ch: str) -> str | None:
    if ch == "'" or ch in PWSH_UNICODE_SINGLE_QUOTES:
        return "'"
    if ch == '"' or ch in PWSH_UNICODE_DOUBLE_QUOTES:
        return '"'
    return None


def normalize_pwsh_delimiters(text: str, *, is_pwsh: bool = True) -> str:
    """Normalize PowerShell Unicode quote and unquoted dash delimiters to ASCII.

    Maps PowerShell Unicode single quotes (U+2018-U+201B) to ``'``, Unicode
    double quotes (U+201C-U+201E) to ``"``, and leading parameter dashes
    (U+2013-U+2015) to ``-``. Keep filenames and parameter values intact.
    All substitutions preserve character offsets.
    """
    if not is_pwsh or not text or _PWSH_UNICODE_DELIM_RE.search(text) is None:
        return text

    out: list[str] = []
    in_single = False
    in_double = False
    here_quote: str | None = None
    i = 0
    n = len(text)

    while i < n:
        ch = text[i]
        if here_quote is not None:
            if ch in ("\r", "\n"):
                out.append(ch)
                i += 1
                while i < n and text[i] in ("\r", "\n"):
                    out.append(text[i])
                    i += 1
                if i + 1 < n and _pwsh_quote_kind(text[i]) == here_quote and text[i + 1] == "@":
                    out.append(here_quote)
                    out.append("@")
                    i += 2
                    here_quote = None
                continue
            q_kind = _pwsh_quote_kind(ch)
            out.append(q_kind if q_kind is not None else ch)
            i += 1
            continue

        if not in_single and not in_double:
            if ch == "@" and i + 2 < n:
                q_kind = _pwsh_quote_kind(text[i + 1])
                if q_kind is not None:
                    j = i + 2
                    while j < n and text[j] in (" ", "\t"):
                        j += 1
                    if j < n and text[j] in ("\r", "\n"):
                        here_quote = q_kind
                        out.append("@")
                        out.append(q_kind)
                        out.append(text[i + 2 : j + 1])
                        i = j + 1
                        continue
            if ch == "`" and i + 1 < n:
                nxt = text[i + 1]
                nxt_q = _pwsh_quote_kind(nxt)
                out.append(ch)
                out.append(nxt_q if nxt_q is not None else nxt)
                i += 2
                continue
            q_kind = _pwsh_quote_kind(ch)
            if q_kind == "'":
                in_single = True
                out.append("'")
                i += 1
                continue
            if q_kind == '"':
                in_double = True
                out.append('"')
                i += 1
                continue
            if (ch in PWSH_UNICODE_DASHES or ch == "-") and (
                i == 0 or text[i - 1].isspace() or text[i - 1] in ";&|(){}"
            ):
                while i < n and (text[i] in PWSH_UNICODE_DASHES or text[i] == "-"):
                    out.append("-")
                    i += 1
                continue
            out.append(ch)
            i += 1
            continue

        if in_single:
            q_kind = _pwsh_quote_kind(ch)
            if q_kind == "'":
                if i + 1 < n and _pwsh_quote_kind(text[i + 1]) == "'":
                    out.append("''")
                    i += 2
                    continue
                in_single = False
                out.append("'")
                i += 1
                continue
            out.append(q_kind if q_kind is not None else ch)
            i += 1
            continue

        # in_double
        if ch == "`" and i + 1 < n:
            nxt = text[i + 1]
            nxt_q = _pwsh_quote_kind(nxt)
            out.append(ch)
            out.append(nxt_q if nxt_q is not None else nxt)
            i += 2
            continue
        q_kind = _pwsh_quote_kind(ch)
        if q_kind == '"':
            if i + 1 < n and _pwsh_quote_kind(text[i + 1]) == '"':
                out.append('""')
                i += 2
                continue
            in_double = False
            out.append('"')
            i += 1
            continue
        out.append(q_kind if q_kind is not None else ch)
        i += 1

    return "".join(out)


@dataclass(frozen=True)
class TokenizeResult:
    """Normalized tokens for a single shell segment."""

    tokens: list[str]
    malformed: bool = False
    reason: str = ""
    raw_tokens: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParsedCommand:
    """Immutable parsed representation of a shell command shared across the security pipeline."""

    text: str
    is_pwsh: bool
    substitutions: tuple[str, ...]
    segments: tuple[str, ...]
    max_group_depth: int
    unbalanced: bool = False
    _posix_cache: dict[int, TokenizeResult] = field(
        default_factory=dict, repr=False, compare=False, hash=False
    )
    _non_posix_cache: dict[int, TokenizeResult] = field(
        default_factory=dict, repr=False, compare=False, hash=False
    )
    _unwrap_cache: dict[tuple[int, bool, bool], UnwrapResult] = field(
        default_factory=dict, repr=False, compare=False, hash=False
    )

    def tokenize_segment_at(self, index: int, *, posix: bool) -> TokenizeResult:
        """Return the cached ``TokenizeResult`` for ``self.segments[index]`` in POSIX or non-POSIX mode."""
        cache = self._posix_cache if posix else self._non_posix_cache
        res = cache.get(index)
        if res is None:
            res = tokenize_segment(self.segments[index], posix=posix, is_pwsh=self.is_pwsh)
            cache[index] = res
        return res

    def unwrap_segment_at(self, index: int, *, posix: bool, is_pwsh: bool) -> UnwrapResult:
        """Return the cached ``UnwrapResult`` for ``self.segments[index]``."""
        key = (index, posix, is_pwsh)
        res = self._unwrap_cache.get(key)
        if res is None:
            tok_res = self.tokenize_segment_at(index, posix=posix)
            res = unwrap_command_tokens(tok_res.tokens, is_pwsh=is_pwsh, raw_tokens=tok_res.raw_tokens)
            self._unwrap_cache[key] = res
        return res


@dataclass(frozen=True)
class UnwrapResult:
    """Result of stripping inline env assignments and execution wrappers."""

    tokens: list[str]
    saw_wrappers: tuple[str, ...] = ()
    nested_commands: tuple[str, ...] = ()
    ambiguous: bool = False
    reason: str = ""
    unverifiable_encoded: bool = False


@dataclass(frozen=True)
class _WrapperSpec:
    bool_flags: frozenset[str] = frozenset()
    value_flags: frozenset[str] = frozenset()
    short_bool_chars: str = ""
    short_value_chars: str = ""
    allow_env_after: bool = False
    positional_prefix_count: int = 0
    allow_single_dash: bool = False
    allow_numeric_flag: bool = False
    nested_value_flags: frozenset[str] = frozenset()
    optional_eq_flags: frozenset[str] = frozenset()


_WRAPPER_SPECS: dict[str, _WrapperSpec] = {
    "&": _WrapperSpec(),
    ".": _WrapperSpec(),
    "call": _WrapperSpec(),
    "nohup": _WrapperSpec(),
    "builtin": _WrapperSpec(),
    "command": _WrapperSpec(
        bool_flags=frozenset({"-p", "-v", "-V"}),
        short_bool_chars="pvV",
    ),
    "exec": _WrapperSpec(
        bool_flags=frozenset({"-c", "-l"}),
        value_flags=frozenset({"-a"}),
        short_bool_chars="cl",
        short_value_chars="a",
    ),
    "env": _WrapperSpec(
        bool_flags=frozenset({"-i", "-0", "-v", "--ignore-environment", "--null", "--debug"}),
        value_flags=frozenset({
            "-u", "-C", "-S",
            "--unset", "--chdir", "--split-string",
            "--block-signal", "--default-signal", "--ignore-signal", "--argv0",
        }),
        short_bool_chars="i0v",
        short_value_chars="uCS",
        allow_env_after=True,
        allow_single_dash=True,
        nested_value_flags=frozenset({"-S", "--split-string"}),
    ),
    "sudo": _WrapperSpec(
        bool_flags=frozenset({
            "-A", "-b", "-E", "-H", "-i", "-k", "-K", "-l", "-n", "-P", "-S", "-s", "-v",
            "--askpass", "--background", "--preserve-env", "--set-home", "--login",
            "--reset-timestamp", "--remove-timestamp", "--list", "--non-interactive",
            "--preserve-groups", "--stdin", "--shell", "--validate",
        }),
        value_flags=frozenset({
            "-C", "-D", "-g", "-h", "-p", "-R", "-r", "-t", "-T", "-U", "-u",
            "--close-from", "--chdir", "--group", "--host", "--prompt", "--chroot",
            "--role", "--type", "--command-timeout", "--other-user", "--user",
        }),
        short_bool_chars="AbEHikKlnPSsv",
        short_value_chars="CDghpRrtTUu",
        allow_env_after=True,
        optional_eq_flags=frozenset({"--preserve-env"}),
    ),
    "time": _WrapperSpec(
        bool_flags=frozenset({
            "-p", "-v", "-a", "-q",
            "--portability", "--verbose", "--quiet", "--append",
        }),
        value_flags=frozenset({"-f", "-o", "--format", "--output"}),
        short_bool_chars="pvaq",
        short_value_chars="fo",
    ),
    "timeout": _WrapperSpec(
        bool_flags=frozenset({"-v", "--preserve-status", "--foreground", "--verbose"}),
        value_flags=frozenset({"-k", "-s", "--kill-after", "--signal"}),
        short_bool_chars="v",
        short_value_chars="ks",
        positional_prefix_count=1,
    ),
    "nice": _WrapperSpec(
        value_flags=frozenset({"-n", "--adjustment"}),
        short_value_chars="n",
        allow_numeric_flag=True,
    ),
    "ionice": _WrapperSpec(
        bool_flags=frozenset({"-t", "--ignore"}),
        value_flags=frozenset({"-c", "-n", "--class", "--classdata"}),
        short_bool_chars="t",
        short_value_chars="cn",
    ),
    "stdbuf": _WrapperSpec(
        value_flags=frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}),
        short_value_chars="ioe",
    ),
    "setsid": _WrapperSpec(
        bool_flags=frozenset({"-c", "-f", "-w", "--ctty", "--fork", "--wait"}),
        short_bool_chars="cfw",
    ),
    "xargs": _WrapperSpec(
        bool_flags=frozenset({
            "-0", "-o", "-p", "-r", "-t", "-x", "-i", "-e", "-l",
            "--null", "--open-tty", "--interactive", "--no-run-if-empty", "--verbose", "--exit",
        }),
        value_flags=frozenset({
            "-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s",
            "--arg-file", "--delimiter", "--eof", "--replace",
            "--max-lines", "--max-args", "--max-procs", "--max-chars", "--process-slot-var",
        }),
        short_bool_chars="0oprtx",
        short_value_chars="adEILnsP",
    ),
}


def strip_unescaped_quotes(token: str, *, is_pwsh: bool = False) -> str:
    """Strip outer and mid-word single/double quotes while preserving backslashes."""
    if is_pwsh:
        token = normalize_pwsh_delimiters(token, is_pwsh=True)
    out: list[str] = []
    in_single = False
    in_double = False
    for ch in token:
        if ch == "'" and not in_double:
            in_single = not in_single
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            continue
        out.append(ch)
    return "".join(out)


def strip_exe_name(token: str) -> str:
    """Normalize an executable or wrapper token to its lowercase basename without Windows extensions."""
    cleaned = strip_unescaped_quotes(token.strip())
    name = cleaned.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    for ext in (".exe", ".com", ".bat", ".cmd"):
        if name.endswith(ext):
            name = name[: -len(ext)]
            break
    return name


def is_env_assignment(token: str) -> bool:
    """Return True for inline POSIX environment variable assignments (``VAR=VALUE``)."""
    return bool(_ENV_ASSIGN_RE.match(token))


def _strip_outer_grouping(segment: str) -> str:
    """Strip outer matched grouping wrappers and leading stray grouping tokens without corrupting ${VAR} or {}."""
    text = segment.strip()
    while text:
        if len(text) >= 2 and (
            (text[0] == "(" and text[-1] == ")")
            or (text[0] == "{" and text[-1] == "}")
        ):
            text = text[1:-1].strip()
            continue
        if text[0] in ("(", ")", "{", "}"):
            text = text[1:].strip()
            continue
        if text[-1] == ")":
            text = text[:-1].strip()
            continue
        if text[-1] == "}" and (len(text) == 1 or text[-2] in (" ", "\t", ";")):
            text = text[:-1].strip()
            continue
        break
    return text


def _split_posix_raw_tokens(text: str) -> list[str]:
    """Split a POSIX shell segment on unquoted whitespace while preserving quotes and escapes."""
    raw_tokens: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                buf.append(ch)
                buf.append(text[i + 1])
                i += 2
                continue
            buf.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch.isspace():
            if buf:
                raw_tokens.append("".join(buf))
                buf.clear()
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(text[i + 1])
            i += 2
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        raw_tokens.append("".join(buf))
    return raw_tokens


def tokenize_segment(
    segment: str,
    *,
    posix: bool = True,
    is_pwsh: bool | None = None,
) -> TokenizeResult:
    """Tokenize a single shell segment, normalizing mid-word quotes and reporting malformed syntax."""
    resolved_pwsh = (not posix) if is_pwsh is None else is_pwsh
    if resolved_pwsh:
        segment = normalize_pwsh_delimiters(segment, is_pwsh=True)
    text = _strip_outer_grouping(segment)
    if not text:
        return TokenizeResult(tokens=[], malformed=False)

    if posix:
        try:
            tokens = shlex.split(text, posix=True)
            raw_tokens = _split_posix_raw_tokens(text)
            raw_tuple = tuple(raw_tokens) if len(raw_tokens) == len(tokens) else ()
            return TokenizeResult(tokens=tokens, malformed=False, raw_tokens=raw_tuple)
        except ValueError as exc:
            fallback = [strip_unescaped_quotes(tok, is_pwsh=resolved_pwsh) for tok in text.split()]
            fallback = [tok for tok in fallback if tok]
            return TokenizeResult(tokens=fallback, malformed=True, reason=str(exc))

    pwsh_text = _PWSH_HERESTRING_RE.sub("''", text)
    try:
        raw_tokens = shlex.split(pwsh_text, posix=False)
    except ValueError as exc:
        fallback = [strip_unescaped_quotes(tok, is_pwsh=resolved_pwsh) for tok in text.split()]
        fallback = [tok for tok in fallback if tok]
        return TokenizeResult(tokens=fallback, malformed=True, reason=str(exc))

    paired = [(raw, strip_unescaped_quotes(raw, is_pwsh=resolved_pwsh)) for raw in raw_tokens]
    paired = [(raw, norm) for raw, norm in paired if norm]
    return TokenizeResult(
        tokens=[norm for _, norm in paired],
        malformed=False,
        raw_tokens=tuple(raw for raw, _ in paired),
    )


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


def fallback_split_segments(command: str) -> list[str]:
    """Fail-closed raw regex segment splitter used when quotes or here-strings are unbalanced."""
    return [segment.strip() for segment in _FALLBACK_SEGMENT_SPLIT.split(command) if segment.strip()]


def split_command_segments(command: str, *, is_pwsh: bool) -> tuple[list[str], int] | None:
    """Split a command on unquoted separators and grouping delimiters while respecting quotes and here-strings.

    Returns ``(segments, max_group_depth)`` or ``None`` on unbalanced quotes / unclosed here-strings.
    """
    if is_pwsh:
        command = normalize_pwsh_delimiters(command, is_pwsh=True)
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
    if is_pwsh:
        command = normalize_pwsh_delimiters(command, is_pwsh=True)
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


def extract_command_substitutions(command: str, *, is_pwsh: bool) -> list[str]:
    """Extract unescaped ``$(...)``, ``@(...)``, and backtick substitutions outside single quotes."""
    if "$(" not in command and "@(" not in command and (is_pwsh or "`" not in command):
        return []
    if is_pwsh:
        command = normalize_pwsh_delimiters(command, is_pwsh=True)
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


def parse_command(
    command: str,
    *,
    shell: str | None = None,
    is_pwsh: bool | None = None,
) -> ParsedCommand:
    """Parse a shell command once into an immutable ``ParsedCommand`` with lazy per-segment token caches."""
    text = (command or "").strip()
    resolved_pwsh = (
        is_pwsh
        if is_pwsh is not None
        else (shell or "").strip().lower() in _PWSH_SHELLS
    )
    if not text:
        return ParsedCommand(
            text="",
            is_pwsh=resolved_pwsh,
            substitutions=(),
            segments=(),
            max_group_depth=0,
            unbalanced=False,
        )
    analysis_text = normalize_pwsh_delimiters(text, is_pwsh=resolved_pwsh)
    substitutions = tuple(extract_command_substitutions(analysis_text, is_pwsh=resolved_pwsh))
    split_res = split_command_segments(analysis_text, is_pwsh=resolved_pwsh)
    if split_res is None:
        return ParsedCommand(
            text=text,
            is_pwsh=resolved_pwsh,
            substitutions=substitutions,
            segments=tuple(fallback_split_segments(analysis_text)),
            max_group_depth=0,
            unbalanced=True,
        )
    segments, max_group_depth = split_res
    return ParsedCommand(
        text=text,
        is_pwsh=resolved_pwsh,
        substitutions=substitutions,
        segments=tuple(segments),
        max_group_depth=max_group_depth,
        unbalanced=False,
    )


def _classify_leading_redirection(token: str, raw_token: str | None) -> tuple[str, str]:
    """Classify whether a leading token is an unquoted POSIX I/O redirection.

    Returns ``(kind, reason)`` where ``kind`` is one of:
    - ``"none"``: not a redirection (including quoted or escaped ``<`` / ``>``)
    - ``"attached"``: valid single-token redirection (e.g. ``2>/dev/null``, ``2>&1``, ``<<<word``)
    - ``"separated"``: operator-only redirection requiring the next token as target (e.g. ``2>``)
    - ``"malformed"``: malformed redirection operator (fail closed)
    """
    src = raw_token if raw_token is not None else token
    if not src or src[0] in ("'", '"', "\\"):
        return "none", ""
    if _REDIR_OP_ONLY_RE.fullmatch(src):
        return "separated", ""
    match = _REDIR_ATTACHED_RE.fullmatch(src)
    if match is not None:
        target = match.group("target")
        if target[0] in ("<", ">", "&", "|"):
            return "malformed", f"malformed redirection token: {token}"
        return "attached", ""
    return "none", ""


def _extract_eval_nested(tokens: list[str]) -> str | None:
    """Extract the joined command string from ``eval [--] args...``."""
    args = tokens[1:]
    if args and args[0] == "--":
        args = args[1:]
    if not args:
        return None
    joined = " ".join(args).strip()
    return joined or None


def _extract_posix_shell_nested(tokens: list[str]) -> str | None:
    """Extract the inner command string from ``bash -c '...'`` / ``sh -lc '...'``."""
    idx = 1
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok == "--":
            return None
        if tok == "-c":
            return tokens[idx + 1] if idx + 1 < n else None
        if tok in {"-o", "+o"}:
            idx += 2
            continue
        if tok.startswith("-") and not tok.startswith("--") and len(tok) >= 2:
            flags = tok[1:]
            if "c" in flags and flags.isalpha():
                return tokens[idx + 1] if idx + 1 < n else None
            idx += 1
            continue
        if tok.startswith("--"):
            idx += 1
            continue
        return None
    return None


def _is_cmd_pre_flag(token: str) -> bool:
    low = token.lower()
    return low in _CMD_PRE_FLAGS or (low.startswith("/t:") and len(low) > 3)


def _is_pwsh_command_flag(low: str) -> bool:
    return len(low) >= 2 and "-command".startswith(low)


def _is_pwsh_encoded_command_flag(low: str) -> bool:
    return low == "-ec" or (len(low) >= 2 and "-encodedcommand".startswith(low))


def _decode_pwsh_encoded_command(payload: str) -> str | None:
    text = payload.strip()
    if not text:
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw or len(raw) % 2 != 0:
        return None
    try:
        decoded = raw.decode("utf-16le")
    except UnicodeDecodeError:
        return None
    if "\x00" in decoded:
        return None
    cleaned = decoded.lstrip("\ufeff").strip()
    return cleaned or None


def _extract_pwsh_nested(tokens: list[str]) -> tuple[str | None, bool]:
    """Extract inner command text from PowerShell ``-Command`` / ``-EncodedCommand``.

    Returns ``(nested_command, unverifiable_encoded)``. When ``-EncodedCommand``
    (or any valid abbreviation) is present with a missing or undecodable payload,
    ``unverifiable_encoded`` is ``True`` so callers can fail closed.
    """
    idx = 1
    n = len(tokens)
    while idx < n:
        low = normalize_pwsh_leading_dash(tokens[idx]).lower()
        if _is_pwsh_command_flag(low):
            if idx + 1 >= n:
                return None, False
            return " ".join(tokens[idx + 1 :]), False
        if _is_pwsh_encoded_command_flag(low):
            if idx + 1 >= n:
                return None, True
            decoded = _decode_pwsh_encoded_command(tokens[idx + 1])
            if decoded is None:
                return None, True
            return decoded, False
        if low in {"-executionpolicy", "-ep", "-windowstyle", "-w", "-workingdirectory", "-wd"}:
            idx += 2
            continue
        if low.startswith("-"):
            idx += 1
            continue
        return None, False
    return None, False


def _extract_find_nested(tokens: list[str]) -> tuple[list[str], bool, str]:
    """Extract nested command strings from ``find`` ``-exec``/``-execdir``/``-ok``/``-okdir`` clauses."""
    nested: list[str] = []
    idx = 1
    n = len(tokens)
    while idx < n:
        low = tokens[idx].lower()
        if low in _FIND_EXEC_FLAGS:
            start = idx + 1
            scan = start
            while scan < n and tokens[scan] not in _FIND_EXEC_TERMINATORS:
                scan += 1
            cmd_tokens = tokens[start:scan]
            if not cmd_tokens:
                return nested, True, f"missing command for find {tokens[idx]}"
            nested.append(shlex.join(cmd_tokens))
            idx = scan + 1 if scan < n else n
            continue
        idx += 1
    return nested, False, ""


def _consume_wrapper_options(
    wrapper: str,
    spec: _WrapperSpec,
    tokens: list[str],
    start_idx: int,
    nested_commands: list[str],
) -> tuple[int, bool, str]:
    """Advance past known flags for ``wrapper``. Returns ``(next_idx, ambiguous, reason)``."""
    idx = start_idx
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok == "--":
            idx += 1
            break
        if spec.allow_single_dash and tok == "-":
            idx += 1
            continue
        if spec.allow_numeric_flag and _NUMERIC_FLAG_RE.fullmatch(tok):
            idx += 1
            continue
        if tok.startswith("--"):
            if "=" in tok:
                flag, val = tok.split("=", 1)
                if flag in spec.value_flags or flag in spec.optional_eq_flags:
                    if flag in spec.nested_value_flags and val:
                        nested_commands.append(val)
                    idx += 1
                    continue
                return idx, True, f"unrecognized {wrapper} flag: {tok}"
            if tok in spec.bool_flags:
                idx += 1
                continue
            if tok in spec.value_flags:
                if idx + 1 >= n:
                    return idx, True, f"missing value for {wrapper} flag: {tok}"
                if tok in spec.nested_value_flags and tokens[idx + 1]:
                    nested_commands.append(tokens[idx + 1])
                idx += 2
                continue
            return idx, True, f"unrecognized {wrapper} flag: {tok}"

        if tok.startswith("-") and len(tok) >= 2:
            if tok in spec.bool_flags:
                idx += 1
                continue
            if tok in spec.value_flags:
                if idx + 1 >= n:
                    return idx, True, f"missing value for {wrapper} flag: {tok}"
                if tok in spec.nested_value_flags and tokens[idx + 1]:
                    nested_commands.append(tokens[idx + 1])
                idx += 2
                continue

            # Walk bundled short flags and/or attached short value flags (e.g. -iv, -uPATH, -n5, -I{})
            matched_short = False
            pos = 1
            while pos < len(tok):
                ch = tok[pos]
                if ch in spec.short_bool_chars:
                    pos += 1
                    continue
                if ch in spec.short_value_chars:
                    attached = tok[pos + 1 :]
                    short_flag = f"-{ch}"
                    if attached:
                        if short_flag in spec.nested_value_flags:
                            nested_commands.append(attached)
                        idx += 1
                    else:
                        if idx + 1 >= n:
                            return idx, True, f"missing value for {wrapper} flag: {tok}"
                        if short_flag in spec.nested_value_flags and tokens[idx + 1]:
                            nested_commands.append(tokens[idx + 1])
                        idx += 2
                    matched_short = True
                    break
                return idx, True, f"unrecognized {wrapper} flag: {tok}"
            if matched_short:
                continue
            idx += 1
            continue

        break

    if spec.positional_prefix_count > 0:
        idx = min(n, idx + spec.positional_prefix_count)

    return idx, False, ""


def _consume_pwsh_var_assignment(work: list[str], idx: int) -> int | None:
    """Strip one leading PowerShell variable assignment at ``work[idx]``.

    Handles spaced (``$x = cmd``, ``$x += cmd``), compact (``$x=cmd``, ``$x= cmd``,
    ``$x =cmd``), and type-constrained (``[string]$x = cmd``, ``[string] $x = cmd``)
    assignments. Mutates ``work`` in place when a compact right-hand token is split
    out and returns the next index to inspect, or ``None`` if ``work[idx]`` does not
    start a PowerShell variable assignment.
    """
    n = len(work)
    scan = idx
    while scan < n and _PWSH_TYPE_CONSTRAINT_RE.fullmatch(work[scan]):
        scan += 1
    if scan >= n:
        return None

    tok = work[scan]
    compact = _PWSH_COMPACT_ASSIGN_RE.fullmatch(tok)
    if compact is not None:
        rhs = compact.group(1)
        if rhs:
            work[scan] = rhs
            return scan
        return scan + 1

    if _PWSH_VAR_LHS_RE.fullmatch(tok) and scan + 1 < n:
        op_tok = work[scan + 1]
        if op_tok in _PWSH_ASSIGN_OPS:
            return scan + 2
        attached = _PWSH_ATTACHED_OP_RE.fullmatch(op_tok)
        if attached is not None:
            work[scan + 1] = attached.group(1)
            return scan + 1

    return None


def unwrap_command_tokens(
    tokens: list[str],
    *,
    allow_env_assignments: bool = True,
    raw_tokens: Sequence[str] | None = None,
    is_pwsh: bool = False,
) -> UnwrapResult:
    """Strip inline env/PowerShell assignments, control prefixes, redirections, and wrappers."""
    work = list(tokens)
    idx = 0
    n = len(work)
    raw_seq = raw_tokens if raw_tokens is not None and len(raw_tokens) == n else None
    saw_wrappers: list[str] = []
    nested_commands: list[str] = []

    while idx < n:
        if is_pwsh:
            next_idx = _consume_pwsh_var_assignment(work, idx)
            if next_idx is not None:
                idx = next_idx
                continue

        tok = work[idx]
        raw_tok = raw_seq[idx] if (raw_seq is not None and tok == tokens[idx]) else None

        if tok in _LEADING_GROUPING_TOKENS:
            idx += 1
            continue

        if allow_env_assignments and is_env_assignment(tok):
            idx += 1
            continue

        # Strip leading unquoted POSIX shell control keywords (!, if, then, elif, else, do, while, until, coproc)
        keyword_candidate = raw_tok if raw_tok is not None else tok
        if keyword_candidate in _POSIX_PREFIX_KEYWORDS:
            idx += 1
            continue

        # Strip leading unquoted POSIX I/O redirections (attached and two-token forms)
        redir_kind, redir_reason = _classify_leading_redirection(tok, raw_tok)
        if redir_kind == "attached":
            idx += 1
            continue
        if redir_kind == "malformed":
            return UnwrapResult(
                tokens=work[idx:],
                saw_wrappers=tuple(saw_wrappers),
                nested_commands=tuple(nested_commands),
                ambiguous=True,
                reason=redir_reason,
            )
        if redir_kind == "separated":
            if idx + 1 >= n or not work[idx + 1]:
                return UnwrapResult(
                    tokens=work[idx:],
                    saw_wrappers=tuple(saw_wrappers),
                    nested_commands=tuple(nested_commands),
                    ambiguous=True,
                    reason=f"missing redirection target for: {tok}",
                )
            next_raw = raw_seq[idx + 1] if (raw_seq is not None and work[idx + 1] == tokens[idx + 1]) else None
            next_redir_kind, _ = _classify_leading_redirection(work[idx + 1], next_raw)
            if next_redir_kind != "none":
                return UnwrapResult(
                    tokens=work[idx:],
                    saw_wrappers=tuple(saw_wrappers),
                    nested_commands=tuple(nested_commands),
                    ambiguous=True,
                    reason=f"malformed redirection target: {tok} {work[idx + 1]}",
                )
            idx += 2
            continue

        cmd = strip_exe_name(tok)

        # Handle Windows `cmd [/q /d /t:xx ...] /c|/k|/r ...`
        if cmd == "cmd":
            scan = idx + 1
            while scan < n and _is_cmd_pre_flag(work[scan]):
                scan += 1
            if scan < n and work[scan].lower() in _CMD_EXEC_FLAGS:
                saw_wrappers.append("cmd")
                idx = scan + 1
                if idx < n:
                    rest = work[idx:]
                    if len(rest) == 1 and any(ch in rest[0] for ch in (" ", "\t", ";", "&", "|", "\n", "\r")):
                        nested_commands.append(rest[0])
                continue
            break

        spec = _WRAPPER_SPECS.get(cmd)
        if spec is not None:
            saw_wrappers.append(cmd)
            next_idx, ambiguous, reason = _consume_wrapper_options(
                cmd, spec, work, idx + 1, nested_commands
            )
            if ambiguous:
                return UnwrapResult(
                    tokens=work[next_idx:],
                    saw_wrappers=tuple(saw_wrappers),
                    nested_commands=tuple(nested_commands),
                    ambiguous=True,
                    reason=reason,
                )
            idx = next_idx
            if spec.allow_env_after:
                while idx < n and is_env_assignment(work[idx]):
                    idx += 1
            continue

        # Capture nested command strings for eval and POSIX/PowerShell subshells without hiding the command itself
        if cmd == "eval":
            nested = _extract_eval_nested(work[idx:])
            if nested:
                nested_commands.append(nested)
        elif cmd in _POSIX_SHELLS:
            nested = _extract_posix_shell_nested(work[idx:])
            if nested:
                nested_commands.append(nested)
        elif cmd in _PWSH_SHELLS:
            nested, unverifiable_encoded = _extract_pwsh_nested(work[idx:])
            if unverifiable_encoded:
                return UnwrapResult(
                    tokens=work[idx:],
                    saw_wrappers=tuple(saw_wrappers),
                    nested_commands=tuple(nested_commands),
                    ambiguous=True,
                    reason="invalid PowerShell -EncodedCommand payload",
                    unverifiable_encoded=True,
                )
            if nested:
                nested_commands.append(nested)
        elif cmd == "find":
            find_nested, find_ambiguous, find_reason = _extract_find_nested(work[idx:])
            nested_commands.extend(find_nested)
            if find_ambiguous:
                return UnwrapResult(
                    tokens=work[idx:],
                    saw_wrappers=tuple(saw_wrappers),
                    nested_commands=tuple(nested_commands),
                    ambiguous=True,
                    reason=find_reason,
                )
        break

    return UnwrapResult(
        tokens=work[idx:],
        saw_wrappers=tuple(saw_wrappers),
        nested_commands=tuple(nested_commands),
        ambiguous=False,
        reason="",
    )
