"""Settings, runtime state and persistence for the local MCP control server.

Design notes
------------
* Settings is a plain Pydantic model (not pydantic-settings) so that the same
  code path works inside a PyInstaller bundle where no extra dependency is
  available. .env is still parsed by python-dotenv.
* Secrets are never echoed: they are wrapped in SecretStr.
* StateStore persists the hot-switchable fields (plus active ScopedLease
  records for zero-downtime hot reload) to state.json. Tunnel status lives in
  memory and is never written to disk.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal, Mapping
from urllib.parse import urlsplit

from dotenv import dotenv_values
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

logger = logging.getLogger(__name__)

ShellName = Literal["git_bash", "pwsh"]
SandboxMode = Literal["whitelist", "full_disk"]
ApprovalMode = Literal["gemini_chat"]
TunnelProvider = Literal["tailscale", "ngrok", "none"]

#: 18 controllable tools registered on the MCP server (order matches the spec table).
TOOL_NAMES: tuple[str, ...] = (
    "list_directory",
    "read_file",
    "write_file",
    "edit_file",
    "search_files",
    "read_binary_file",
    "write_binary_file",
    "download_url_to_workspace",
    "run_bash",
    "run_powershell",
    "run_command",
    "start_background_task",
    "get_task_status",
    "stop_background_task",
    "get_system_status",
    "take_screenshot",
    "run_workspace_script",
    "run_readonly_workspace_script",
    "run_linux_sandbox",
)

SHELL_NAMES: tuple[str, ...] = ("git_bash", "pwsh")

_PASSWORD_PLACEHOLDERS = {"", "change-me-to-strong-password", "change-me"}
_SECRET_PLACEHOLDERS = {"", "replace-with-64-hex-chars", "replace-with-random-secret"}
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}

ENV_FILENAME = ".env"
ENV_TEMPLATE_FILENAME = ".env.example"


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
def is_frozen() -> bool:
    """True when running from a PyInstaller executable."""
    return bool(getattr(sys, "frozen", False))


def project_root() -> Path:
    """Directory that owns data/, logs/ and .env.

    * frozen exe  -> directory of the executable
    * source run  -> repository root (parent of src/)
    """
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[1]


def resource_path(relative: str) -> Path:
    """Resolve a bundled resource, supporting PyInstaller's _MEIPASS."""
    root = getattr(sys, "_MEIPASS", None)
    if root is not None:
        candidate = Path(root) / relative
        if candidate.exists():
            return candidate
    return project_root() / relative


def default_data_dir() -> Path:
    return project_root() / "data"


def default_log_dir() -> Path:
    return project_root() / "logs"


def home_dir() -> Path:
    return Path(os.path.expanduser("~"))


# ---------------------------------------------------------------------------
# Secret / env-file bootstrap
# ---------------------------------------------------------------------------
def generate_password(length: int = 24) -> str:
    """URL-safe random password (~24 chars) for the Chinese approval page."""
    return secrets.token_urlsafe(length)[: max(16, length)]


def generate_signing_secret() -> str:
    """64 hex characters (256 bits) for token hashing."""
    return secrets.token_hex(32)


def generate_approval_pin() -> str:
    """6-digit random numeric PIN for critical in-chat approvals."""
    return f"{secrets.randbelow(900000) + 100000}"


def _set_env_value(text: str, key: str, value: str) -> str:
    """Replace KEY=... inside a dotenv template, keeping comments intact."""
    lines = text.splitlines()
    replaced = False
    out: list[str] = []
    for line in lines:
        if line.strip().startswith(key + "=") and not line.lstrip().startswith("#"):
            out.append(key + "=" + value)
            replaced = True
        else:
            out.append(line)
    if not replaced:
        out.append(key + "=" + value)
    return "\n".join(out) + "\n"


def ensure_env_file(env_path: Path | None = None, template_path: Path | None = None) -> bool:
    """Create .env from the template with generated secrets.

    Returns True when a new file was written. Existing files are never
    touched (the owner may already have configured the machine).
    """
    env_path = env_path or (project_root() / ENV_FILENAME)
    if template_path is None:
        # Bundled PyInstaller builds keep the template in _MEIPASS, while .env
        # itself must live next to the exe so the portable app stays writable.
        template_path = resource_path(ENV_TEMPLATE_FILENAME)
        if not template_path.exists():
            template_path = project_root() / ENV_TEMPLATE_FILENAME
    if env_path.exists():
        return False
    template = ""
    if template_path.exists():
        template = template_path.read_text(encoding="utf-8")
    if not template:
        template = "PUBLIC_BASE_URL=http://127.0.0.1:18765\nTUNNEL_PROVIDER=none\n"
    template = _set_env_value(template, "OWNER_APPROVAL_PASSWORD", generate_password())
    template = _set_env_value(template, "OAUTH_SIGNING_SECRET", generate_signing_secret())
    template = _set_env_value(template, "APPROVAL_PIN", generate_approval_pin())
    template = _set_env_value(template, "DEFAULT_WORKSPACES", str(home_dir() / "Workspace"))
    env_path.parent.mkdir(parents=True, exist_ok=True)
    env_path.write_text(template, encoding="utf-8")
    logger.info("已生成配置文件 %s（已填入随机审批密码与签名密钥）", env_path)
    return True


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
def _env(env: Mapping[str, str], key: str, default: str = "") -> str:
    value = env.get(key)
    if value is None:
        return default
    return value.strip()


def _env_int(env: Mapping[str, str], key: str, default: int) -> int:
    raw = _env(env, key)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:  # pragma: no cover - defensive
        raise ValueError("环境变量 " + key + " 必须是整数，当前值: " + repr(raw)) from exc


def _env_bool(env: Mapping[str, str], key: str, default: bool = False) -> bool:
    raw = _env(env, key).lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on"}


def split_workspaces(value: str) -> list[str]:
    """Split semicolon-separated workspace paths, normalising and de-duplicating."""
    items: list[str] = []
    for chunk in value.replace("\n", ";").split(";"):
        chunk = chunk.strip().strip('"').strip("'")
        if not chunk:
            continue
        path = Path(os.path.expandvars(os.path.expanduser(chunk)))
        if not path.is_absolute():
            raise ValueError("DEFAULT_WORKSPACES 必须是绝对路径: " + repr(chunk))
        resolved = path.resolve(strict=False)
        text = str(resolved)
        if text not in items:
            items.append(text)
    return items


def is_loopback_host(host: str | None) -> bool:
    return (host or "").lower() in _LOOPBACK_HOSTS


class Settings(BaseModel):
    """Runtime configuration loaded from environment / .env."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    public_base_url: str = "http://127.0.0.1:18765"
    tunnel_provider: TunnelProvider = "none"
    public_port: int = Field(default=18765, ge=1, le=65535)
    admin_port: int = Field(default=18766, ge=1, le=65535)
    owner_approval_password: SecretStr = SecretStr("")
    oauth_signing_secret: SecretStr = SecretStr("")
    approval_pin: SecretStr = SecretStr("")
    admin_token: SecretStr = Field(default_factory=lambda: SecretStr(secrets.token_urlsafe(24)))
    static_client_id: str = ""
    static_client_secret: SecretStr | None = None
    static_client_redirect_uris: list[str] = Field(default_factory=list)
    default_workspaces: list[str] = Field(default_factory=list)
    approval_timeout_seconds: int = Field(default=90, ge=5, le=3600)
    proposal_ttl_seconds: int = Field(default=180, ge=30, le=900)
    replay_grace_seconds: int = Field(default=3600, ge=0, le=86400)
    allow_self_edit: bool = False
    data_dir: Path = Field(default_factory=default_data_dir)
    log_dir: Path = Field(default_factory=default_log_dir)
    host: str = "127.0.0.1"
    version: str = "0.1.0"

    # -- validators -------------------------------------------------------
    @field_validator("public_base_url")
    @classmethod
    def _validate_base_url(cls, value: str) -> str:
        text = (value or "").strip().rstrip("/")
        parts = urlsplit(text)
        if parts.scheme not in {"http", "https"}:
            raise ValueError("PUBLIC_BASE_URL 必须以 http:// 或 https:// 开头")
        if not parts.netloc:
            raise ValueError("PUBLIC_BASE_URL 缺少主机名")
        if parts.query or parts.fragment:
            raise ValueError("PUBLIC_BASE_URL 不能带 query 或 fragment（RFC 8414 要求）")
        if parts.scheme == "http" and not is_loopback_host(parts.hostname):
            raise ValueError(
                "PUBLIC_BASE_URL 使用 http 时只允许 loopback（127.0.0.1/localhost/::1）；公网必须使用 https"
            )
        return text

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        if value not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("服务只允许绑定 loopback 地址，当前值: %r" % (value,))
        return value

    @field_validator("tunnel_provider", mode="before")
    @classmethod
    def _validate_tunnel(cls, value: Any) -> str:
        text = str(value or "none").strip().lower()
        if text not in {"tailscale", "ngrok", "none"}:
            raise ValueError("TUNNEL_PROVIDER 只能是 tailscale / ngrok / none")
        return text

    @field_validator("owner_approval_password")
    @classmethod
    def _validate_password(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value()
        if len(raw) < 10:
            raise ValueError("OWNER_APPROVAL_PASSWORD 至少 10 个字符")
        return value

    @field_validator("oauth_signing_secret")
    @classmethod
    def _validate_secret(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value()
        if len(raw) < 32:
            raise ValueError("OAUTH_SIGNING_SECRET 至少 32 个字符（推荐 64 位十六进制）")
        return value

    @field_validator("approval_pin")
    @classmethod
    def _validate_pin(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value().strip()
        if raw and len(raw) < 4:
            raise ValueError("APPROVAL_PIN 至少 4 个字符")
        return SecretStr(raw)

    @field_validator("default_workspaces")
    @classmethod
    def _validate_workspaces(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            path = Path(os.path.expandvars(os.path.expanduser(str(item))))
            if not path.is_absolute():
                raise ValueError("工作区必须是绝对路径: " + repr(item))
            text = str(path.resolve(strict=False))
            if text not in cleaned:
                cleaned.append(text)
        return cleaned

    @field_validator("data_dir", "log_dir", mode="before")
    @classmethod
    def _coerce_path(cls, value: Any) -> Path:
        return Path(os.path.expanduser(str(value))).resolve(strict=False)

    @model_validator(mode="after")
    def _check_consistency(self) -> "Settings":
        if self.public_port == self.admin_port:
            raise ValueError("PUBLIC_PORT 与 ADMIN_PORT 不能相同（双端口必须物理隔离）")
        if self.tunnel_provider == "none" and not is_loopback_host(urlsplit(self.public_base_url).hostname):
            logger.warning("TUNNEL_PROVIDER=none 但 PUBLIC_BASE_URL 指向公网地址，OAuth 发现页将不可达")
        return self

    # -- derived helpers --------------------------------------------------
    @property
    def issuer_url(self) -> str:
        return self.public_base_url

    @property
    def resource_url(self) -> str:
        return self.public_base_url + "/mcp"

    @property
    def protected_resource_url(self) -> str:
        """Root RFC 9728 address used in WWW-Authenticate."""
        return self.public_base_url + "/.well-known/oauth-protected-resource"

    @property
    def mcp_url(self) -> str:
        return self.public_base_url + "/mcp"

    @property
    def approval_password(self) -> str:
        return self.owner_approval_password.get_secret_value()

    @property
    def signing_secret(self) -> str:
        return self.oauth_signing_secret.get_secret_value()

    @property
    def approval_pin_value(self) -> str:
        return self.approval_pin.get_secret_value()

    @property
    def admin_token_value(self) -> str:
        return self.admin_token.get_secret_value()

    @property
    def static_client_secret_value(self) -> str:
        return self.static_client_secret.get_secret_value() if self.static_client_secret else ""

    def admin_allowed_hosts(self) -> set[str]:
        hosts = {self.host, "127.0.0.1", "localhost", "[::1]", "::1"}
        return {h.lower() for h in hosts}

    def admin_allowed_origins(self) -> set[str]:
        hosts = {"127.0.0.1", "localhost", "[::1]"}
        return {"http://" + h + ":" + str(self.admin_port) for h in hosts}

    def is_https(self) -> bool:
        return urlsplit(self.public_base_url).scheme == "https"

    # -- constructors -----------------------------------------------------
    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None, *, data_dir: Path | None = None,
                 log_dir: Path | None = None) -> "Settings":
        env = os.environ if env is None else env
        password = _env(env, "OWNER_APPROVAL_PASSWORD")
        signing = _env(env, "OAUTH_SIGNING_SECRET")
        pin = _env(env, "APPROVAL_PIN")
        generated_password = False
        generated_secret = False
        if password in _PASSWORD_PLACEHOLDERS:
            password = generate_password()
            generated_password = True
        if signing in _SECRET_PLACEHOLDERS or len(signing) < 32:
            signing = generate_signing_secret()
            generated_secret = True
        if not pin:
            pin = generate_approval_pin()
        if generated_password or generated_secret:
            logger.warning(
                "未在 .env 中找到有效的 OWNER_APPROVAL_PASSWORD / OAUTH_SIGNING_SECRET，"
                "本次运行使用临时随机值（重启后 token 失效）。请修好 %s。",
                ENV_FILENAME,
            )
        workspaces_raw = _env(env, "DEFAULT_WORKSPACES")
        workspaces = split_workspaces(workspaces_raw) if workspaces_raw else [str(home_dir() / "Workspace")]
        static_id = _env(env, "STATIC_CLIENT_ID")
        static_secret = _env(env, "STATIC_CLIENT_SECRET")
        static_redirects = [item.strip() for item in _env(env, "STATIC_CLIENT_REDIRECT_URIS").split(";") if item.strip()]
        admin_token = _env(env, "ADMIN_TOKEN")
        kwargs: dict[str, Any] = {
            "public_base_url": _env(env, "PUBLIC_BASE_URL", "http://127.0.0.1:18765"),
            "tunnel_provider": _env(env, "TUNNEL_PROVIDER", "none"),
            "public_port": _env_int(env, "PUBLIC_PORT", 18765),
            "admin_port": _env_int(env, "ADMIN_PORT", 18766),
            "owner_approval_password": SecretStr(password),
            "oauth_signing_secret": SecretStr(signing),
            "approval_pin": SecretStr(pin),
            "static_client_id": static_id,
            "static_client_secret": SecretStr(static_secret) if static_secret else None,
            "static_client_redirect_uris": static_redirects,
            "default_workspaces": workspaces,
            "approval_timeout_seconds": _env_int(env, "APPROVAL_TIMEOUT_SECONDS", 90),
            "proposal_ttl_seconds": _env_int(env, "PROPOSAL_TTL_SECONDS", 180),
            "replay_grace_seconds": _env_int(env, "REPLAY_GRACE_SECONDS", 3600),
            "allow_self_edit": _env_bool(env, "ALLOW_SELF_EDIT", False),
            "data_dir": data_dir or Path(_env(env, "DATA_DIR") or str(default_data_dir())),
            "log_dir": log_dir or Path(_env(env, "LOG_DIR") or str(default_log_dir())),
        }
        if admin_token:
            kwargs["admin_token"] = SecretStr(admin_token)
        return cls(**kwargs)

    def public_health(self, *, emergency_stop: bool, tunnel: str) -> dict[str, Any]:
        return {
            "status": "ok",
            "emergency_stop": emergency_stop,
            "tunnel": tunnel,
            "service": "gemini-pc-control",
            "version": self.version,
        }


def load_settings(env_file: Path | None = None, *, create_env: bool = True,
                  env: Mapping[str, str] | None = None) -> Settings:
    """Load .env (creating it on first run) into an isolated mapping and build Settings."""
    env_path = env_file or (project_root() / ENV_FILENAME)
    if create_env and env is None:
        try:
            ensure_env_file(env_path)
        except OSError as exc:  # pragma: no cover - read-only install
            logger.warning("无法写入 .env（%s），改用进程环境变量", exc)
    if env is not None:
        return Settings.from_env(env)
    merged: dict[str, str] = {}
    if env_path.exists():
        for key, value in dotenv_values(env_path, encoding="utf-8").items():
            if value is not None:
                merged[key] = value
    merged.update(os.environ)
    return Settings.from_env(merged)


# ---------------------------------------------------------------------------
# Runtime state
# ---------------------------------------------------------------------------
def default_tool_switches() -> dict[str, bool]:
    return {name: True for name in TOOL_NAMES}


def default_enabled_shells() -> list[ShellName]:
    return ["git_bash", "pwsh"]


def _normalize_dir(value: Any) -> str:
    path = Path(os.path.expandvars(os.path.expanduser(str(value))).strip())
    if not str(path):
        raise ValueError("工作区路径不能为空")
    if not path.is_absolute():
        raise ValueError("工作区必须是绝对路径: " + repr(value))
    return str(path.resolve(strict=False))


class RuntimeState(BaseModel):
    """The hot-switchable fields persisted to data/state.json."""

    model_config = ConfigDict(extra="forbid")

    emergency_stop: bool = False
    sandbox_mode: SandboxMode = "whitelist"
    workspaces: list[str] = Field(default_factory=lambda: [str(home_dir() / "Workspace")])
    approval_mode: ApprovalMode = "gemini_chat"
    # Offline #3 review is strictly opt-in and never substitutes for an approval.
    gemini_decision_enabled: bool = Field(default=False, strict=True)
    gemini_decision_timeout_ms: int = Field(default=1000, strict=True, ge=20, le=10000)
    gemini_decision_threshold: float = Field(default=0.9, strict=True, ge=0.5, le=1.0, allow_inf_nan=False)
    enabled_shells: list[ShellName] = Field(default_factory=default_enabled_shells)
    default_shell: ShellName = "git_bash"
    tool_switches: dict[str, bool] = Field(default_factory=default_tool_switches)

    @field_validator("approval_mode", mode="before")
    @classmethod
    def _migrate_approval_mode(cls, value: Any) -> str:
        if value in {"high_risk", "auto"}:
            logger.warning("审批模式 %r 已废弃，已自动收敛为 gemini_chat", value)
            return "gemini_chat"
        return value

    @field_validator("workspaces")
    @classmethod
    def _normalize_workspaces(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            text = _normalize_dir(item)
            if text not in cleaned:
                cleaned.append(text)
        if not cleaned:
            raise ValueError("至少需要一个工作区目录")
        return cleaned

    @field_validator("enabled_shells")
    @classmethod
    def _normalize_shells(cls, value: list[str]) -> list[str]:
        cleaned = [item for item in SHELL_NAMES if item in set(value)]
        if not cleaned:
            raise ValueError("至少需要开启一个 Shell（git_bash / pwsh）")
        return cleaned

    @field_validator("tool_switches", mode="before")
    @classmethod
    def _merge_tool_switches(cls, value: Any) -> dict[str, bool]:
        merged = default_tool_switches()
        if isinstance(value, Mapping):
            for key, enabled in value.items():
                if key in TOOL_NAMES:
                    merged[key] = bool(enabled)
                else:
                    logger.warning("忽略未知工具开关: %r", key)
        return merged

    @model_validator(mode="after")
    def _check_default_shell(self) -> "RuntimeState":
        if self.default_shell not in self.enabled_shells:
            raise ValueError(
                "default_shell=" + repr(self.default_shell) + " 未在 enabled_shells="
                + repr(self.enabled_shells) + " 中"
            )
        return self

    @classmethod
    def from_partial(cls, raw: Mapping[str, Any] | None, *, workspaces: list[str] | None = None) -> "RuntimeState":
        data: dict[str, Any] = {}
        if workspaces:
            data["workspaces"] = workspaces
        if raw:
            for name in cls.model_fields:
                if name in raw:
                    data[name] = raw[name]
        return cls(**data)


class StateStore:
    """Thread-safe runtime state with atomic JSON persistence and listeners."""

    def __init__(
        self,
        path: Path | str,
        state: RuntimeState,
        *,
        leases: list[dict[str, Any]] | None = None,
    ) -> None:
        self._path = Path(path).resolve(strict=False)
        self._state = state
        self._lock = threading.RLock()
        self._io_lock = threading.Lock()
        self._generation = 0
        self._persisted_generation = 0
        self._listeners: list[Callable[[dict[str, Any]], None]] = []
        self._tunnel_status = "offline"
        self._leases: list[dict[str, Any]] = [dict(item) for item in (leases or []) if isinstance(item, Mapping)]
        self._persist()

    # -- lifecycle ---------------------------------------------------------
    @classmethod
    def create(cls, path: Path | str, workspaces: list[str] | None = None) -> "StateStore":
        path = Path(path)
        raw: Mapping[str, Any] | None = None
        corrupted = False
        if path.exists():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning("state.json 损坏（%s），已备份并启用急停保护重建", exc)
                corrupted = True
                backup = path.with_suffix(".corrupt-%s.json" % datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S"))
                try:
                    path.replace(backup)
                except OSError:  # pragma: no cover - best effort
                    pass
                raw = None
        state = RuntimeState.from_partial(raw, workspaces=workspaces)
        persisted_leases: list[dict[str, Any]] = []
        if corrupted:
            state = state.model_copy(update={"emergency_stop": True})
        elif isinstance(raw, Mapping) and isinstance(raw.get("scoped_leases"), list):
            persisted_leases = [dict(item) for item in raw["scoped_leases"] if isinstance(item, Mapping)]
        return cls(path, state, leases=persisted_leases)

    # -- accessors ---------------------------------------------------------
    @property
    def path(self) -> Path:
        return self._path

    def state(self) -> RuntimeState:
        with self._lock:
            return self._state.model_copy(deep=True)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return self._state.model_dump()

    def get(self, name: str) -> Any:
        with self._lock:
            return getattr(self._state, name)

    # -- mutation ----------------------------------------------------------
    def _apply_patch(
        self,
        values: Mapping[str, Any],
    ) -> tuple[dict[str, Any], bool, tuple[int, dict[str, Any], list[dict[str, Any]]] | None]:
        unknown = set(values) - set(RuntimeState.model_fields)
        if unknown:
            raise ValueError("未知状态字段: " + repr(sorted(unknown)))
        with self._lock:
            current_dump = self._state.model_dump()
            payload = dict(current_dump)
            payload.update(values)
            new_state = RuntimeState(**payload)
            snapshot = new_state.model_dump()
            changed = current_dump != snapshot
            self._state = new_state
            persist_snap = self._capture_snapshot_locked() if changed else None
        return snapshot, changed, persist_snap

    def patch(self, values: Mapping[str, Any]) -> dict[str, Any]:
        """Validate and apply a partial update, then persist + notify."""
        snapshot, changed, persist_snap = self._apply_patch(values)
        if persist_snap is not None:
            self._persist_snapshot(persist_snap)
        if changed:
            self._notify(snapshot)
        return snapshot

    async def async_patch(self, values: Mapping[str, Any]) -> dict[str, Any]:
        """Validate and apply a partial update, persisting off the event loop."""
        snapshot, changed, persist_snap = self._apply_patch(values)
        if persist_snap is not None:
            await asyncio.to_thread(self._persist_snapshot, persist_snap)
        if changed:
            self._notify(snapshot)
        return snapshot

    def set(self, **values: Any) -> dict[str, Any]:
        return self.patch(values)

    async def async_set(self, **values: Any) -> dict[str, Any]:
        return await self.async_patch(values)

    def _apply_reset(
        self,
        *,
        emergency_stop: bool = False,
    ) -> tuple[dict[str, Any], tuple[int, dict[str, Any], list[dict[str, Any]]]]:
        with self._lock:
            payload = self._state.model_dump()
            payload["emergency_stop"] = emergency_stop
            self._state = RuntimeState(**payload)
            persist_snap = self._capture_snapshot_locked()
            snapshot = self._state.model_dump()
        return snapshot, persist_snap

    def reset(self, *, emergency_stop: bool = False) -> dict[str, Any]:
        snapshot, persist_snap = self._apply_reset(emergency_stop=emergency_stop)
        self._persist_snapshot(persist_snap)
        self._notify(snapshot)
        return snapshot

    async def async_reset(self, *, emergency_stop: bool = False) -> dict[str, Any]:
        snapshot, persist_snap = self._apply_reset(emergency_stop=emergency_stop)
        await asyncio.to_thread(self._persist_snapshot, persist_snap)
        self._notify(snapshot)
        return snapshot

    # -- tunnel status (in-memory only) -----------------------------------
    @property
    def tunnel_status(self) -> str:
        with self._lock:
            return self._tunnel_status

    def set_tunnel_status(self, status: str) -> None:
        if status not in {"online", "offline"}:
            raise ValueError("tunnel 状态只能是 online / offline")
        with self._lock:
            self._tunnel_status = status

    # -- listeners ---------------------------------------------------------
    def subscribe(self, callback: Callable[[dict[str, Any]], None]) -> Callable[[], None]:
        with self._lock:
            self._listeners.append(callback)

        def unsubscribe() -> None:
            with self._lock:
                if callback in self._listeners:
                    self._listeners.remove(callback)

        return unsubscribe

    def _notify(self, snapshot: dict[str, Any]) -> None:
        with self._lock:
            listeners = list(self._listeners)
        for listener in listeners:
            try:
                listener(snapshot)
            except Exception:  # pragma: no cover - a bad listener must not break state
                logger.exception("状态监听器执行失败")

    # -- persisted scoped leases -------------------------------------------
    def get_leases(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(item) for item in self._leases]

    def set_leases(self, leases: list[dict[str, Any]]) -> None:
        with self._lock:
            self._leases = [dict(item) for item in leases if isinstance(item, Mapping)]
            persist_snap = self._capture_snapshot_locked()
        self._persist_snapshot(persist_snap)

    async def async_set_leases(self, leases: list[dict[str, Any]]) -> None:
        with self._lock:
            self._leases = [dict(item) for item in leases if isinstance(item, Mapping)]
            persist_snap = self._capture_snapshot_locked()
        await asyncio.to_thread(self._persist_snapshot, persist_snap)

    # -- persistence -------------------------------------------------------
    def _capture_snapshot_locked(self) -> tuple[int, dict[str, Any], list[dict[str, Any]]]:
        self._generation += 1
        return (
            self._generation,
            self._state.model_dump(),
            [dict(item) for item in self._leases],
        )

    def _persist_snapshot(
        self,
        snapshot: tuple[int, dict[str, Any], list[dict[str, Any]]],
    ) -> None:
        generation, state_dict, leases_copy = snapshot
        with self._io_lock:
            if generation <= self._persisted_generation:
                return
            payload = {
                "version": 1,
                "saved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                **state_dict,
                "scoped_leases": leases_copy,
            }
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_suffix(self._path.suffix + ".tmp")
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            os.replace(tmp, self._path)
            self._persisted_generation = generation

    def _persist(self) -> None:
        with self._lock:
            snapshot = self._capture_snapshot_locked()
        self._persist_snapshot(snapshot)
