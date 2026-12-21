"""Milestone 1 acceptance: dual-port isolation and loopback Host/Origin guard."""

from __future__ import annotations

import socket

import httpx
import pytest

from src.config import TOOL_NAMES, Settings, StateStore


async def test_public_health_ok(public_client: httpx.AsyncClient) -> None:
    response = await public_client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["emergency_stop"] is False
    assert payload["tunnel"] == "offline"
    assert payload["service"] == "gemini-pc-control"


async def test_public_port_does_not_expose_ui(public_client: httpx.AsyncClient) -> None:
    assert (await public_client.get("/ui")).status_code == 404
    assert (await public_client.get("/api/ping")).status_code == 404
    assert (await public_client.get("/api/state")).status_code == 404


async def test_public_port_root_is_404(public_client: httpx.AsyncClient) -> None:
    assert (await public_client.get("/")).status_code == 404


async def test_admin_ping_with_loopback_host(admin_client: httpx.AsyncClient, settings: Settings) -> None:
    response = await admin_client.get("/api/ping", headers={"Host": "127.0.0.1:" + str(settings.admin_port)})
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["mcp_url"].endswith("/mcp")


async def test_admin_rejects_forged_host(admin_client: httpx.AsyncClient) -> None:
    response = await admin_client.get("/api/ping", headers={"Host": "evil.com"})
    assert response.status_code == 403
    assert response.json()["detail"] == "forbidden host"


async def test_admin_rejects_forged_origin(admin_client: httpx.AsyncClient) -> None:
    response = await admin_client.get("/api/ping", headers={"Origin": "http://evil.com"})
    assert response.status_code == 403
    assert response.json()["detail"] == "forbidden origin"


async def test_admin_rejects_host_with_other_port(admin_client: httpx.AsyncClient) -> None:
    response = await admin_client.get("/api/ping", headers={"Host": "127.0.0.1:9999"})
    assert response.status_code == 403


async def test_admin_ui_served(admin_client: httpx.AsyncClient) -> None:
    response = await admin_client.get("/ui")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "Gemini PC Control" in response.text
    assert response.headers["cache-control"] == "no-store"


async def test_admin_api_requires_token(settings: Settings, store: StateStore) -> None:
    from src.main_server import create_apps
    from tests.conftest import asgi_client

    _public_app, admin_app = create_apps(settings, store)
    async with asgi_client(admin_app, "http://127.0.0.1:" + str(settings.admin_port)) as anon:
        assert (await anon.get("/api/state")).status_code == 401
        assert (await anon.get("/api/ping")).status_code == 200


async def test_admin_state_lists_all_tools(admin_client: httpx.AsyncClient) -> None:
    response = await admin_client.get("/api/state")
    assert response.status_code == 200
    payload = response.json()
    assert payload["tools"] == list(TOOL_NAMES)
    assert payload["state"]["sandbox_mode"] == "whitelist"
    assert payload["tools"][0] == "list_directory"


async def test_live_dual_port_server(settings: Settings, store: StateStore) -> None:
    from src.main_server import DualPortServer

    server = DualPortServer.from_settings(settings, store)
    await server.start()
    try:
        async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
            public = await client.get("http://127.0.0.1:" + str(settings.public_port) + "/health")
            assert public.status_code == 200
            ui = await client.get("http://127.0.0.1:" + str(settings.public_port) + "/ui")
            assert ui.status_code == 404
            admin = await client.get(
                "http://127.0.0.1:" + str(settings.admin_port) + "/api/ping",
                headers={"Host": "127.0.0.1:" + str(settings.admin_port)},
            )
            assert admin.status_code == 200
            forged = await client.get(
                "http://127.0.0.1:" + str(settings.admin_port) + "/api/ping",
                headers={"Host": "evil.com"},
            )
            assert forged.status_code == 403
    finally:
        await server.stop()
    assert server.tasks == []
    with pytest.raises(OSError):
        with socket.create_connection(("127.0.0.1", settings.public_port), timeout=0.5):
            pass
