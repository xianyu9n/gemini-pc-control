"""Shared fixtures: temporary settings, state store, apps and a live dual-port server."""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
import pytest
from pydantic import SecretStr

from src.config import Settings, StateStore
from src.main_server import DualPortServer, create_apps


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    public_port = overrides.pop("public_port", free_port())
    admin_port = overrides.pop("admin_port", free_port())
    while admin_port == public_port:
        admin_port = free_port()
    payload: dict[str, Any] = {
        "public_base_url": "http://127.0.0.1:" + str(public_port),
        "public_port": public_port,
        "admin_port": admin_port,
        "tunnel_provider": "none",
        "owner_approval_password": SecretStr("unit-test-password-123"),
        "oauth_signing_secret": SecretStr("f" * 64),
        "approval_pin": SecretStr("2580"),
        "default_workspaces": [str(tmp_path / "workspace")],
        "data_dir": tmp_path / "data",
        "log_dir": tmp_path / "logs",
    }
    payload.update(overrides)
    if "public_base_url" not in overrides:
        payload["public_base_url"] = "http://127.0.0.1:" + str(payload["public_port"])
    return Settings(**payload)


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return make_settings(tmp_path)


@pytest.fixture
def store(tmp_path: Path, settings: Settings) -> StateStore:
    for workspace in settings.default_workspaces:
        Path(workspace).mkdir(parents=True, exist_ok=True)
    return StateStore.create(settings.data_dir / "state.json", settings.default_workspaces)


@pytest.fixture
async def live_server(settings: Settings, store: StateStore) -> AsyncIterator[tuple[Settings, StateStore]]:
    server = DualPortServer.from_settings(settings, store)
    await server.start()
    try:
        yield settings, store
    finally:
        await server.stop()


def asgi_client(app: Any, base_url: str, *, headers: dict[str, str] | None = None) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app)
    # trust_env=False: never inherit system proxies (NO_PROXY contains [::1] here,
    # which makes httpx URLPattern parsing crash on this machine).
    return httpx.AsyncClient(transport=transport, base_url=base_url, headers=headers, timeout=10.0, trust_env=False)


@pytest.fixture
async def public_client(settings: Settings, store: StateStore) -> AsyncIterator[httpx.AsyncClient]:
    public_app, _admin_app = create_apps(settings, store)
    async with asgi_client(public_app, "http://127.0.0.1:" + str(settings.public_port)) as client:
        yield client


@pytest.fixture
async def admin_client(settings: Settings, store: StateStore) -> AsyncIterator[httpx.AsyncClient]:
    _public_app, admin_app = create_apps(settings, store)
    async with asgi_client(
        admin_app,
        "http://127.0.0.1:" + str(settings.admin_port),
        headers={"X-Admin-Token": settings.admin_token_value},
    ) as client:
        yield client
