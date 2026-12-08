"""Path normalisation, whitelist sandbox and hard-protected directories.

Every path argument of every tool goes through Sandbox.check_read / check_write.
The hard protections stay in force even when sandbox_mode is "full_disk":
secrets (~/.ssh, ~/.aws, ~/.gnupg, ~/.kube), this project's .env, the OAuth
token store and the runtime data directory (write), plus Windows / Program
Files / ProgramData / startup folders (write).
"""

from __future__ import annotations

import os
from pathlib import Path

from ..config import Settings, StateStore, home_dir, project_root


class SecurityError(Exception):
    """A rejected operation; the tool layer converts it into ToolError."""


def _norm(path: Path | str) -> str:
    return os.path.normcase(str(path))


def is_within(child: Path | str, parent: Path | str) -> bool:
    """Case-insensitive containment check that cannot be fooled by prefix names."""
    child_text = _norm(child).rstrip("\\/")
    parent_text = _norm(parent).rstrip("\\/")
    if not parent_text:
        return False
    return child_text == parent_text or child_text.startswith(parent_text + os.sep)


def _expand(raw: str) -> Path:
    if "\x00" in raw:
        raise SecurityError("路径包含非法字符 (NUL)")
    text = os.path.expandvars(os.path.expanduser(raw.strip()))
    if not text:
        raise SecurityError("路径不能为空")
    return Path(text)


def _resolve(raw: str) -> Path:
    return _expand(raw).resolve(strict=False)


SECRET_DIRS = ("~/.ssh", "~/.aws", "~/.gnupg", "~/.kube")


def _secret_dirs() -> list[Path]:
    return [_resolve(item) for item in SECRET_DIRS]


def _windows_write_dirs() -> list[Path]:
    candidates = [
        os.environ.get("SystemRoot", r"C:\Windows"),
        os.environ.get("ProgramFiles", r"C:\Program Files"),
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        os.environ.get("ProgramData", r"C:\ProgramData"),
    ]
    startup_roots = [
        (Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup") if os.environ.get("APPDATA") else None,
        (Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Microsoft/Windows/Start Menu/Programs/Startup"),
    ]
    paths: list[Path] = []
    for item in candidates:
        if item:
            paths.append(_resolve(item))
    for item in startup_roots:
        if item is not None:
            paths.append(_resolve(str(item)))
    return paths


class Sandbox:
    """Per-request path guard built from Settings + the live runtime state."""

    def __init__(self, settings: Settings, state: StateStore, *, project_dir: Path | None = None) -> None:
        self.settings = settings
        self.state = state
        self.project_dir = (project_dir or project_root()).resolve(strict=False)
        self._secret_dirs = _secret_dirs()
        self._windows_dirs = _windows_write_dirs()
        self._env_file = self.project_dir / ".env"
        self._oauth_store = self.project_dir / "data" / "oauth_store.json"
        self._data_dir = self.project_dir / "data"

    # -- public API --------------------------------------------------------
    def check_read(self, raw: str) -> Path:
        path = _resolve(raw)
        self._assert_not_secret(path)
        self._assert_not_data_secret(path)
        self._assert_in_workspaces(path)
        return path

    def check_write(self, raw: str) -> Path:
        path = _resolve(raw)
        self._assert_not_secret(path)
        self._assert_not_data_secret(path)
        self._assert_not_system(path)
        self._assert_in_workspaces(path)
        return path

    # -- rules -------------------------------------------------------------
    def is_protected(self, raw: Path | str) -> bool:
        """True when *raw* points to a hard-protected secret/credential/data path."""
        try:
            path = _resolve(str(raw)) if isinstance(raw, str) else raw.resolve(strict=False)
        except SecurityError:
            return True
        for directory in self._secret_dirs:
            if is_within(path, directory):
                return True
        name_lower = path.name.lower()
        if name_lower.startswith(".env") and name_lower != ".env.example":
            return True
        if is_within(path, self._data_dir) or is_within(path, self.settings.data_dir):
            return True
        if _norm(path) == _norm(self._oauth_store):
            return True
        return False

    def _assert_not_secret(self, path: Path) -> None:
        for directory in self._secret_dirs:
            if is_within(path, directory):
                raise SecurityError("禁止访问凭证目录: " + str(directory))
        name_lower = path.name.lower()
        if name_lower.startswith(".env") and name_lower != ".env.example":
            raise SecurityError("禁止访问 .env 配置文件")
        if is_within(path, self._data_dir) or is_within(path, self.settings.data_dir):
            raise SecurityError("禁止访问本项目 data/ 目录（含 OAuth 令牌与审计日志）")

    def _assert_not_data_secret(self, path: Path) -> None:
        if _norm(path) == _norm(self._oauth_store):  # covered by _assert_not_secret
            raise SecurityError("禁止访问 OAuth 令牌存储")

    def _assert_not_system(self, path: Path) -> None:
        for directory in self._windows_dirs:
            if is_within(path, directory):
                raise SecurityError("禁止写入系统/启动目录: " + str(directory))

    def _assert_in_workspaces(self, path: Path) -> None:
        if self.state.get("sandbox_mode") == "full_disk":
            return
        workspaces = [Path(item) for item in self.state.get("workspaces")]
        if not workspaces:
            raise SecurityError("未配置任何工作区目录（白名单模式）")
        if not any(is_within(path, workspace) for workspace in workspaces):
            raise SecurityError(
                "路径不在工作区白名单内: " + str(path) + "（可切换到 full_disk 或在面板添加工作区）"
            )
