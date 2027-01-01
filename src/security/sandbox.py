r"""Path normalisation, whitelist sandbox and hard-protected directories.

Every path argument of every tool goes through Sandbox.check_read / check_write.
The hard protections stay in force even when sandbox_mode is "full_disk":
secrets (~/.ssh, ~/.aws, ~/.gnupg, ~/.kube, cloud/browser/ngrok credentials),
this project's .env, the OAuth token store and the runtime data directory,
plus Windows / Program Files / ProgramData / startup folders and (by default)
the project's own source directory for writes.

Windows-specific hardening:
* Extended-length prefixes (\\?\, \\.\) and UNC paths (\\host\share) are
  explicitly rejected so they can neither bypass directory prefix checks nor
  trigger outbound SMB / Net-NTLMv2 leakage.
* NTFS Alternate Data Streams (e.g. file.txt:stream) are rejected.
* User-supplied paths NEVER expand environment variables (%VAR% / $VAR) so
  error messages cannot disclose process environment secrets.
"""

from __future__ import annotations

import os
import re
import stat as stat_mod
from pathlib import Path

from ..config import Settings, StateStore, project_root

_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat_mod, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


def is_reparse_or_symlink(path: Path | str, *, st: os.stat_result | None = None) -> bool:
    """True for POSIX symlinks AND Windows NTFS Junctions / mount points (Python 3.11 safe)."""
    try:
        info = st if st is not None else os.lstat(path)
    except OSError:
        return True
    if stat_mod.S_ISLNK(info.st_mode):
        return True
    attrs = getattr(info, "st_file_attributes", 0)
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


class SecurityError(Exception):
    """A rejected operation; the tool layer converts it into ToolError."""


#: Native executables, Windows scripts, and registry/shortcut files (always L3 critical).
CRITICAL_WRITE_SUFFIXES: frozenset[str] = frozenset({
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".psm1", ".psd1",
    ".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".hta", ".lnk",
    ".com", ".pif", ".cpl", ".msi", ".scr", ".reg", ".sys",
    ".sh", ".bash", ".jar", ".pyd", ".inf", ".scf", ".url",
})

#: Relative path markers / shell startup files whose modification is always L3 critical.
CRITICAL_WRITE_FILENAMES: frozenset[str] = frozenset({
    ".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile",
    ".gitattributes", ".gitmodules",
    ".yarnrc", ".yarnrc.yml",
    "authorized_keys", "tasks.json",
})

_MSYS_DRIVE_RE = re.compile(r"^/([a-zA-Z])(?:/(.*))?$")


def _strip_extended_prefix(text: str) -> str:
    """Strip \\\\?\\ prefix returned by Windows realpath for long paths; reject \\\\?\\UNC\\."""
    if text.startswith("\\\\?\\UNC\\") or text.startswith("//?/UNC/"):
        raise SecurityError("禁止访问 UNC 网络路径")
    if text.startswith("\\\\?\\") or text.startswith("//?/"):
        return text[4:]
    return text


def _norm(path: Path | str) -> str:
    return os.path.normcase(_strip_extended_prefix(str(path)))


def is_within(child: Path | str, parent: Path | str) -> bool:
    """Case-insensitive containment check that cannot be fooled by prefix names."""
    child_text = _norm(child).rstrip("\\/")
    parent_text = _norm(parent).rstrip("\\/")
    if not parent_text:
        return False
    return child_text == parent_text or child_text.startswith(parent_text + os.sep)


def _strip_trailing_dots_and_space(segment: str) -> str:
    """Strip trailing dots and whitespace that Windows Win32 APIs silently ignore."""
    end = len(segment)
    while end > 0 and (segment[end - 1] == "." or segment[end - 1].isspace()):
        end -= 1
    return segment[:end]


def _reject_unsafe_raw_path(raw: str) -> str:
    if "\x00" in raw:
        raise SecurityError("路径包含非法字符 (NUL)")
    text = raw.strip()
    if not text:
        raise SecurityError("路径不能为空")
    normalized_slashes = text.replace("/", "\\")
    if normalized_slashes.startswith("\\\\?\\") or normalized_slashes.startswith("\\\\.\\"):
        raise SecurityError("禁止使用 Windows 设备/扩展路径前缀 (\\\\?\\ 或 \\\\.\\)")
    if normalized_slashes.startswith("\\\\"):
        raise SecurityError("禁止访问 UNC 网络路径")
    # Reject NTFS Alternate Data Streams (any ':' other than Windows drive letter at index 1).
    colon_idx = text.find(":")
    if colon_idx != -1:
        if colon_idx != 1 or not text[0].isalpha() or ":" in text[2:]:
            raise SecurityError("路径包含非法的冒号/NTFS 数据流语法")
    # Reject path segments ending with dots or whitespace (Win32 silently strips them).
    raw_normalized = raw.lstrip().replace("/", "\\")
    for segment in raw_normalized.split("\\"):
        if not segment or segment in (".", ".."):
            continue
        if segment.endswith(".") or segment[-1].isspace():
            raise SecurityError("路径段禁止以点号或空白字符结尾")
    return text


def _expand_user_path(raw: str) -> Path:
    """Expand ~ only (NEVER os.path.expandvars on untrusted tool input)."""
    text = _reject_unsafe_raw_path(raw)
    expanded = os.path.expanduser(text)
    if not expanded:
        raise SecurityError("路径不能为空")
    return Path(expanded)


def _resolve(raw: str) -> Path:
    candidate = _expand_user_path(raw)
    resolved_str = _strip_extended_prefix(os.path.realpath(str(candidate)))
    return Path(resolved_str)


def _resolve_trusted_env_path(raw: str) -> Path | None:
    """Resolve a trusted internal system/secret path (may use env vars)."""
    expanded = os.path.expandvars(os.path.expanduser(raw.strip()))
    if not expanded or "%" in expanded:
        return None
    try:
        resolved_str = _strip_extended_prefix(os.path.realpath(expanded))
        return Path(resolved_str)
    except SecurityError:
        return None


def translate_msys_path(token: str) -> str:
    """On Windows, translate Git Bash POSIX drive paths (/c/Users/...) to C:\\Users\\..."""
    if os.name != "nt":
        return token
    match = _MSYS_DRIVE_RE.match(token)
    if not match:
        return token
    drive = match.group(1).upper()
    rest = (match.group(2) or "").replace("/", "\\")
    return f"{drive}:\\{rest}"


SECRET_DIRS = (
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.kube",
    "~/.docker",
    "~/.azure",
    "~/.config/gcloud",
    "~/.config/gh",
    "%APPDATA%/ngrok",
    "%LOCALAPPDATA%/Google/Chrome/User Data",
    "%LOCALAPPDATA%/Microsoft/Edge/User Data",
)

SECRET_FILES = (
    "~/.git-credentials",
    "~/.gitconfig",
    "~/.npmrc",
    "~/.pypirc",
    "~/.netrc",
)


def _secret_dirs() -> list[Path]:
    result: list[Path] = []
    for item in SECRET_DIRS:
        resolved = _resolve_trusted_env_path(item)
        if resolved is not None and resolved not in result:
            result.append(resolved)
    return result


def _secret_files() -> list[Path]:
    result: list[Path] = []
    for item in SECRET_FILES:
        resolved = _resolve_trusted_env_path(item)
        if resolved is not None and resolved not in result:
            result.append(resolved)
    return result


def _windows_write_dirs() -> list[Path]:
    candidates = [
        os.environ.get("SystemRoot", r"C:\Windows"),
        os.environ.get("ProgramFiles", r"C:\Program Files"),
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        os.environ.get("ProgramData", r"C:\ProgramData"),
    ]
    startup_roots = [
        (Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup")
        if os.environ.get("APPDATA")
        else None,
        (Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Microsoft/Windows/Start Menu/Programs/Startup"),
    ]
    paths: list[Path] = []
    for item in candidates:
        if item:
            resolved = _resolve_trusted_env_path(item)
            if resolved is not None:
                paths.append(resolved)
    for startup_item in startup_roots:
        if startup_item is not None:
            resolved = _resolve_trusted_env_path(str(startup_item))
            if resolved is not None:
                paths.append(resolved)
    return paths


def is_critical_write_target(path: Path) -> str | None:
    """Return a reason string when writing *path* must always require L3 PIN approval."""
    norm_name = _strip_trailing_dots_and_space(path.name)
    suffix = Path(norm_name).suffix.lower() if norm_name else ""
    if suffix in CRITICAL_WRITE_SUFFIXES:
        return f"写入可执行/系统脚本文件 ({suffix})，需要 PIN 确认"
    name_lower = norm_name.lower()
    if name_lower in CRITICAL_WRITE_FILENAMES:
        return f"写入高敏启动/任务配置文件 ({norm_name})，需要 PIN 确认"
    parts_lower = [_strip_trailing_dots_and_space(part).lower() for part in path.parts]
    if ".git" in parts_lower:
        return "写入 Git 仓库元数据目录 (.git)，需要 PIN 确认"
    for idx in range(len(parts_lower) - 1):
        if parts_lower[idx] == ".vscode" and parts_lower[idx + 1] == "tasks.json":
            return "写入 VS Code 自动任务配置 (.vscode/tasks.json)，需要 PIN 确认"
    return None


class Sandbox:
    """Per-request path guard built from Settings + the live runtime state."""

    def __init__(self, settings: Settings, state: StateStore, *, project_dir: Path | None = None) -> None:
        self.settings = settings
        self.state = state
        self.project_dir = Path(_strip_extended_prefix(os.path.realpath(str(project_dir or project_root()))))
        self._secret_dirs = _secret_dirs()
        self._secret_files = _secret_files()
        self._windows_dirs = _windows_write_dirs()
        self._env_file = self.project_dir / ".env"
        self._oauth_store = self.project_dir / "data" / "oauth_store.json"
        self._data_dir = self.project_dir / "data"
        self._settings_data_dir = Path(_strip_extended_prefix(os.path.realpath(str(self.settings.data_dir))))
        secret_dir_norms: list[str] = []
        for directory in (*self._secret_dirs, self._data_dir, self._settings_data_dir):
            norm_dir = _norm(directory).rstrip("\\/")
            if norm_dir and norm_dir not in secret_dir_norms:
                secret_dir_norms.append(norm_dir)
        self._secret_dir_exact: frozenset[str] = frozenset(secret_dir_norms)
        self._secret_dir_prefixes: tuple[str, ...] = tuple(d + os.sep for d in secret_dir_norms)
        self._secret_file_norms: frozenset[str] = frozenset(
            _norm(secret_file).rstrip("\\/") for secret_file in (*self._secret_files, self._oauth_store)
        )

    # -- public API --------------------------------------------------------
    def check_read(self, raw: str) -> Path:
        path = _resolve(raw)
        self._assert_not_secret(path)
        self._assert_not_data_secret(path)
        self._assert_in_workspaces(path, raw_input=raw)
        return path

    def check_write(self, raw: str) -> Path:
        path = _resolve(raw)
        self._assert_not_secret(path)
        self._assert_not_data_secret(path)
        self._assert_not_system(path)
        self._assert_in_workspaces(path, raw_input=raw)
        return path

    def is_in_workspaces(self, path: Path) -> bool:
        workspaces = [Path(item) for item in self.state.get("workspaces")]
        return any(is_within(path, workspace) for workspace in workspaces)

    # -- rules -------------------------------------------------------------
    def is_protected(self, raw: Path | str) -> bool:
        """True when *raw* points to a hard-protected secret/credential/data path."""
        try:
            if isinstance(raw, str):
                path = _resolve(raw)
            else:
                path = Path(_strip_extended_prefix(os.path.realpath(str(raw))))
        except SecurityError:
            return True
        return self._is_secret_path(path)

    def is_protected_resolved(self, path: Path | str) -> bool:
        """Fast-path protection check for canonical non-symlink paths descended from a check_read root."""
        try:
            return self._is_secret_path(path)
        except SecurityError:
            return True

    def _is_secret_path(self, path: Path | str) -> bool:
        norm_path = _norm(path).rstrip("\\/")
        if norm_path in self._secret_dir_exact or norm_path.startswith(self._secret_dir_prefixes):
            return True
        if norm_path in self._secret_file_norms:
            return True
        name_lower = os.path.basename(norm_path).lower()
        if name_lower.startswith(".env") and name_lower != ".env.example":
            return True
        return False

    def _assert_not_secret(self, path: Path) -> None:
        for directory in self._secret_dirs:
            if is_within(path, directory):
                raise SecurityError("禁止访问凭证目录: " + str(directory))
        norm_path = _norm(path)
        for secret_file in self._secret_files:
            if norm_path == _norm(secret_file):
                raise SecurityError("禁止访问敏感凭据文件: " + secret_file.name)
        name_lower = path.name.lower()
        if name_lower.startswith(".env") and name_lower != ".env.example":
            raise SecurityError("禁止访问 .env 配置文件")
        if is_within(path, self._data_dir) or is_within(path, self._settings_data_dir):
            raise SecurityError("禁止访问本项目 data/ 目录（含 OAuth 令牌与审计日志）")

    def _assert_not_data_secret(self, path: Path) -> None:
        if _norm(path) == _norm(self._oauth_store):  # covered by _assert_not_secret
            raise SecurityError("禁止访问 OAuth 令牌存储")

    def _assert_not_system(self, path: Path) -> None:
        for directory in self._windows_dirs:
            if is_within(path, directory):
                raise SecurityError("禁止写入系统/启动目录: " + str(directory))
        if not self.settings.allow_self_edit and is_within(path, self.project_dir):
            raise SecurityError("禁止修改本服务自身目录（如需开发自改，请在 .env 设置 ALLOW_SELF_EDIT=true）")

    def _assert_in_workspaces(self, path: Path, *, raw_input: str = "") -> None:
        if self.state.get("sandbox_mode") == "full_disk":
            return
        workspaces = [Path(item) for item in self.state.get("workspaces")]
        if not workspaces:
            raise SecurityError("未配置任何工作区目录（白名单模式）")
        if not any(is_within(path, workspace) for workspace in workspaces):
            display = raw_input.strip() or str(path)
            raise SecurityError(
                "路径不在工作区白名单内: " + display + "（可切换到 full_disk 或在面板添加工作区）"
            )
