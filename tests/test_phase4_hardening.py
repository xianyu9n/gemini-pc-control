"""Phase 4 tests: AuditLog ring+rotation, ASGI multi-header guard, CSP nonce, BearerAuthGate, Tailscale port check."""

from __future__ import annotations

import json
import re
from pathlib import Path

import httpx
import pytest

from src.config import Settings, StateStore
from src.main_server import AdminHostGuard, create_apps
from src.oauth.middleware import BearerAuthGate
from src.security.audit import AuditLog
from src.tunnel.tailscale import TailscaleTunnel


def test_audit_log_ring_buffer_and_rotation(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, max_tail=10, max_bytes=4096, backup_count=2)
    for idx in range(60):
        log.tool_call(tool="read_file", ok=True, arguments={"idx": idx, "pad": "x" * 120})
    # Rotation occurred
    assert path.with_name("audit.jsonl.1").exists()
    # Ring tail returns last 10 entries in O(1) without reading whole file
    tail = log.tail(10)
    assert len(tail) == 10
    assert tail[-1]["arguments"]["idx"] == 59

    # Reloading a fresh AuditLog seeds ring from file tail
    reloaded = AuditLog(path, max_tail=10)
    assert reloaded.tail(5)[-1]["arguments"]["idx"] == 59


async def test_ui_csp_uses_nonce_without_unsafe_inline(settings: Settings, store: StateStore) -> None:
    _public_app, admin_app = create_apps(settings, store)
    transport = httpx.ASGITransport(app=admin_app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url=f"http://127.0.0.1:{settings.admin_port}",
        trust_env=False,
    ) as client:
        resp = await client.get("/ui")
        assert resp.status_code == 200
        csp = resp.headers.get("content-security-policy", "")
        match = re.search(r"script-src 'self' 'nonce-([^']+)'", csp)
        assert match is not None, csp
        assert "'unsafe-inline'" not in csp.split("style-src")[0]
        nonce = match.group(1)
        assert f'<script nonce="{nonce}">' in resp.text


async def test_admin_host_guard_rejects_duplicate_host_and_joins_split_cookies(settings: Settings) -> None:
    seen_ok = False

    async def inner(scope, receive, send):
        nonlocal seen_ok
        seen_ok = True
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    guard = AdminHostGuard(inner, settings)
    responses: list[dict] = []

    async def send(msg):
        responses.append(msg)

    async def receive():
        return {"type": "http.request", "body": b""}

    # Duplicate Host headers must be rejected with 403
    dup_scope = {
        "type": "http",
        "path": "/api/state",
        "headers": [
            (b"host", f"127.0.0.1:{settings.admin_port}".encode()),
            (b"host", b"evil.example"),
            (b"x-admin-token", settings.admin_token_value.encode()),
        ],
    }
    await guard(dup_scope, receive, send)
    assert responses[0]["status"] == 403
    assert seen_ok is False

    # Split Cookie headers (HTTP/2 style) must be combined cleanly
    responses.clear()
    split_cookie_scope = {
        "type": "http",
        "path": "/api/state",
        "headers": [
            (b"host", f"127.0.0.1:{settings.admin_port}".encode()),
            (b"cookie", b"foo=bar"),
            (b"cookie", f"admin_token={settings.admin_token_value}".encode()),
        ],
    }
    await guard(split_cookie_scope, receive, send)
    assert responses[0]["status"] == 200
    assert seen_ok is True


async def test_bearer_auth_gate_covers_mcp_subpaths() -> None:
    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    gate = BearerAuthGate(inner, metadata_url="http://127.0.0.1:18765/.well-known/oauth-protected-resource")
    for path in ("/mcp", "/mcp/", "/mcp/events"):
        msgs: list[dict] = []

        async def send(m):
            msgs.append(m)

        async def recv():
            return {"type": "http.request", "body": b""}

        await gate({"type": "http", "path": path, "headers": []}, recv, send)
        assert msgs[0]["status"] == 401


def test_tailscale_is_serving_requires_matching_port(settings: Settings) -> None:
    tunnel = TailscaleTunnel(settings)
    other_port = settings.public_port + 1
    assert tunnel._is_serving(f"https://x.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:{other_port}\n") is False
    assert tunnel._is_serving(f"https://x.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:{settings.public_port}\n") is True
