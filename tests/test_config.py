"""Configuration, secret bootstrap and StateStore persistence."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError

from src.config import (
    TOOL_NAMES,
    RuntimeState,
    Settings,
    StateStore,
    default_tool_switches,
    ensure_env_file,
    split_workspaces,
)


def test_settings_rejects_public_http(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        Settings(
            public_base_url="http://example.com",
            owner_approval_password=SecretStr("x" * 12),
            oauth_signing_secret=SecretStr("y" * 64),
            default_workspaces=[str(tmp_path)],
            data_dir=tmp_path / "data",
            log_dir=tmp_path / "logs",
        )


def test_settings_rejects_identical_ports(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        Settings(
            public_base_url="http://127.0.0.1:18765",
            public_port=18765,
            admin_port=18765,
            owner_approval_password=SecretStr("x" * 12),
            oauth_signing_secret=SecretStr("y" * 64),
            default_workspaces=[str(tmp_path)],
            data_dir=tmp_path / "data",
            log_dir=tmp_path / "logs",
        )


def test_settings_derived_urls(tmp_path: Path) -> None:
    settings = Settings(
        public_base_url="https://pc.example-tailnet.ts.net/",
        owner_approval_password=SecretStr("x" * 12),
        oauth_signing_secret=SecretStr("y" * 64),
        default_workspaces=[str(tmp_path)],
        data_dir=tmp_path / "data",
        log_dir=tmp_path / "logs",
    )
    assert settings.public_base_url == "https://pc.example-tailnet.ts.net"
    assert settings.issuer_url == "https://pc.example-tailnet.ts.net"
    assert settings.mcp_url == "https://pc.example-tailnet.ts.net/mcp"
    assert settings.protected_resource_url == "https://pc.example-tailnet.ts.net/.well-known/oauth-protected-resource"
    assert settings.is_https() is True


def test_split_workspaces_dedupes_and_expands(tmp_path: Path) -> None:
    first = tmp_path / "a"
    second = tmp_path / "b"
    values = split_workspaces(str(first) + ";" + str(second) + ";" + str(first) + ";")
    assert values == [str(first.resolve()), str(second.resolve())]


def test_ensure_env_file_fills_secrets(tmp_path: Path) -> None:
    template = tmp_path / "template.env"
    template.write_text(
        "PUBLIC_BASE_URL=https://pc.example-tailnet.ts.net\n"
        "OWNER_APPROVAL_PASSWORD=change-me-to-strong-password\n"
        "OAUTH_SIGNING_SECRET=replace-with-64-hex-chars\n"
        "DEFAULT_WORKSPACES=C:\\Users\\YourName\\Workspace\n",
        encoding="utf-8",
    )
    env_path = tmp_path / ".env"
    created = ensure_env_file(env_path, template)
    assert created is True
    text = env_path.read_text(encoding="utf-8")
    assert "change-me-to-strong-password" not in text
    assert "replace-with-64-hex-chars" not in text
    assert "YourName" not in text
    values = dict(
        line.split("=", 1) for line in text.splitlines() if line and not line.startswith("#")
    )
    assert len(values["OAUTH_SIGNING_SECRET"]) == 64
    assert len(values["OWNER_APPROVAL_PASSWORD"]) >= 16
    assert ensure_env_file(env_path, template) is False


def test_state_store_persists_and_reloads(tmp_path: Path) -> None:
    path = tmp_path / "data" / "state.json"
    store = StateStore.create(path, [str(tmp_path)])
    store.set(emergency_stop=True, sandbox_mode="full_disk")
    reloaded = StateStore.create(path)
    assert reloaded.get("emergency_stop") is True
    assert reloaded.get("sandbox_mode") == "full_disk"
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["version"] == 1
    assert "saved_at" in payload


def test_state_store_rejects_unknown_field(tmp_path: Path) -> None:
    store = StateStore.create(tmp_path / "state.json", [str(tmp_path)])
    with pytest.raises(ValueError):
        store.patch({"unknown_field": True})


def test_state_store_rejects_invalid_shell(tmp_path: Path) -> None:
    store = StateStore.create(tmp_path / "state.json", [str(tmp_path)])
    with pytest.raises(ValidationError):
        store.patch({"enabled_shells": ["pwsh"], "default_shell": "git_bash"})


def test_state_store_notifies_listener(tmp_path: Path) -> None:
    store = StateStore.create(tmp_path / "state.json", [str(tmp_path)])
    seen: list[dict] = []
    unsubscribe = store.subscribe(seen.append)
    store.set(sandbox_mode="full_disk")
    unsubscribe()
    store.set(sandbox_mode="whitelist")
    assert len(seen) == 1
    assert seen[0]["sandbox_mode"] == "full_disk"


def test_state_store_keeps_all_tool_switches(tmp_path: Path) -> None:
    store = StateStore.create(tmp_path / "state.json", [str(tmp_path)])
    snapshot = store.snapshot()
    assert set(snapshot["tool_switches"]) == set(TOOL_NAMES)
    assert all(snapshot["tool_switches"].values())
    assert default_tool_switches() == snapshot["tool_switches"]


def test_state_store_ignores_unknown_tool_switch_on_load(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text(
        json.dumps({"version": 1, "workspaces": [str(tmp_path)], "tool_switches": {"nope": False, "read_file": False}}),
        encoding="utf-8",
    )
    store = StateStore.create(path)
    snapshot = store.snapshot()
    assert "nope" not in snapshot["tool_switches"]
    assert snapshot["tool_switches"]["read_file"] is False


def test_runtime_state_requires_default_shell_enabled(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        RuntimeState(enabled_shells=["pwsh"], default_shell="git_bash", workspaces=[str(tmp_path)])

def test_frozen_env_uses_bundled_template(tmp_path: Path, monkeypatch) -> None:
    import sys

    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / ".env.example").write_text(
        "PUBLIC_BASE_URL=https://pc.example-tailnet.ts.net\n"
        "TUNNEL_PROVIDER=tailscale\n"
        "OWNER_APPROVAL_PASSWORD=change-me-to-strong-password\n"
        "OAUTH_SIGNING_SECRET=replace-with-64-hex-chars\n",
        encoding="utf-8",
    )
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(app_dir / "GeminiPCControl.exe"))
    monkeypatch.setattr(sys, "_MEIPASS", str(bundle), raising=False)

    created = ensure_env_file()
    assert created is True
    env_file = app_dir / ".env"
    assert env_file.exists()
    values = dict(
        line.split("=", 1) for line in env_file.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    )
    assert values["PUBLIC_BASE_URL"] == "https://pc.example-tailnet.ts.net"
    assert values["TUNNEL_PROVIDER"] == "tailscale"
    assert len(values["OAUTH_SIGNING_SECRET"]) == 64
