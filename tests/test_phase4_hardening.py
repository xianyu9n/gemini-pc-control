"""Phase 4 tests: AuditLog ring+rotation, ASGI multi-header guard, CSP nonce, BearerAuthGate, Tailscale port check."""

from __future__ import annotations

import re
from pathlib import Path

import httpx

from src.config import Settings, StateStore
from src.desktop.ui_routes import build_admin_routes
from src.main_server import (
    MAX_SESSION_BODY_BYTES,
    AdminBootstrapStore,
    AdminHostGuard,
    AdminSessionLimiter,
    create_admin_app,
    create_apps,
)
from src.mcp_server.server import build_service
from src.oauth.middleware import BearerAuthGate
from src.security.audit import AuditLog
from src.tunnel.base import build_tunnel
from src.tunnel.tailscale import TailscaleTunnel


def test_audit_log_ring_buffer_and_rotation(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, max_tail=10, max_bytes=4096, backup_count=2)
    try:
        for idx in range(60):
            log.tool_call(tool="read_file", ok=True, arguments={"idx": idx, "pad": "x" * 120})
        assert log.flush() is True
        # Rotation occurred
        assert path.with_name("audit.jsonl.1").exists()
        # Ring tail returns last 10 entries in O(1) without reading whole file
        tail = log.tail(10)
        assert len(tail) == 10
        assert tail[-1]["arguments"]["idx"] == 59

        # Reloading a fresh AuditLog seeds ring from file tail
        reloaded = AuditLog(path, max_tail=10)
        try:
            assert reloaded.tail(5)[-1]["arguments"]["idx"] == 59
        finally:
            reloaded.close()
    finally:
        log.close()


async def test_ui_csp_uses_nonce_without_unsafe_inline(settings: Settings, store: StateStore) -> None:
    _public_app, admin_app = create_apps(settings, store)
    transport = httpx.ASGITransport(app=admin_app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url=f"http://127.0.0.1:{settings.admin_port}",
        headers={"X-Admin-Token": settings.admin_token_value},
        trust_env=False,
    ) as client:
        resp = await client.get("/ui")
        assert resp.status_code == 200
        assert "set-cookie" not in resp.headers
        csp = resp.headers.get("content-security-policy", "")
        match = re.search(r"script-src 'self' 'nonce-([^']+)'", csp)
        assert match is not None, csp
        assert "'unsafe-inline'" not in csp.split("style-src")[0]
        nonce = match.group(1)
        assert f'<script nonce="{nonce}">' in resp.text


async def test_unauthenticated_ui_never_mints_admin_cookie(settings: Settings, store: StateStore) -> None:
    service = build_service(settings, store)
    tunnel = build_tunnel(settings, store)
    routes = build_admin_routes(settings, store, service.deps, tunnel, service)
    _public_app, admin_app = create_apps(settings, store, extra_admin_routes=routes)
    transport = httpx.ASGITransport(app=admin_app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url=f"http://127.0.0.1:{settings.admin_port}",
        trust_env=False,
    ) as client:
        assert (await client.get("/api/state")).status_code == 401
        r_ui = await client.get("/ui")
        assert r_ui.status_code == 401
        assert "admin_token" not in r_ui.cookies
        assert "admin_token" not in client.cookies
        assert "set-cookie" not in r_ui.headers
        assert r_ui.headers.get("cache-control") == "no-store"
        assert r_ui.headers.get("referrer-policy") == "same-origin"
        assert 'action="/api/session"' in r_ui.text

        assert (await client.get("/api/state")).status_code == 401
        r_patch = await client.patch("/api/state", json={"sandbox_mode": "full_disk"})
        assert r_patch.status_code == 401
        assert store.get("sandbox_mode") == "whitelist"


async def test_ui_bootstrap_single_use_and_expiry(settings: Settings, store: StateStore) -> None:
    bootstrap_store = AdminBootstrapStore()
    code = bootstrap_store.issue(ttl_seconds=60.0)
    expired_code = bootstrap_store.issue(ttl_seconds=-1.0)
    _public_app, admin_app = create_apps(settings, store, bootstrap_store=bootstrap_store)
    transport = httpx.ASGITransport(app=admin_app)
    base_url = f"http://127.0.0.1:{settings.admin_port}"

    async with httpx.AsyncClient(transport=transport, base_url=base_url, trust_env=False) as client:
        # Missing, invalid, and expired codes must fail without setting admin_token
        for bad_url in ("/ui/bootstrap", "/ui/bootstrap?code=wrong", f"/ui/bootstrap?code={expired_code}"):
            bad = await client.get(bad_url, follow_redirects=False)
            assert bad.status_code == 401
            assert "admin_token" not in bad.cookies
            assert bad.headers.get("cache-control") == "no-store"
            assert bad.headers.get("referrer-policy") == "same-origin"

        # Valid code exchanges once for HttpOnly SameSite=Strict admin_token cookie
        ok = await client.get(f"/ui/bootstrap?code={code}", follow_redirects=False)
        assert ok.status_code == 303
        assert ok.headers["location"] == "/ui"
        assert ok.headers.get("cache-control") == "no-store"
        assert ok.headers.get("referrer-policy") == "no-referrer"
        set_cookie = ok.headers.get("set-cookie", "")
        assert "admin_token=" in set_cookie
        assert "httponly" in set_cookie.lower()
        assert "samesite=strict" in set_cookie.lower()
        assert "admin_token" in client.cookies

        # Authenticated session can now view /ui and query /api/state
        ui_resp = await client.get("/ui")
        assert ui_resp.status_code == 200
        assert ui_resp.headers.get("referrer-policy") == "same-origin"
        assert "set-cookie" not in ui_resp.headers
        assert (await client.get("/api/state")).status_code == 200

    # Replaying the consumed code must fail
    async with httpx.AsyncClient(transport=transport, base_url=base_url, trust_env=False) as replay_client:
        replay = await replay_client.get(f"/ui/bootstrap?code={code}", follow_redirects=False)
        assert replay.status_code == 401
        assert "admin_token" not in replay_client.cookies


async def test_api_session_login_with_password_and_admin_token(settings: Settings, store: StateStore) -> None:
    _public_app, admin_app = create_apps(settings, store)
    transport = httpx.ASGITransport(app=admin_app)
    base_url = f"http://127.0.0.1:{settings.admin_port}"

    # Wrong password rejected (JSON & form)
    async with httpx.AsyncClient(transport=transport, base_url=base_url, trust_env=False) as client:
        bad_json = await client.post("/api/session", json={"password": "wrong-password"})
        assert bad_json.status_code == 401
        assert "admin_token" not in client.cookies

        bad_form = await client.post("/api/session", data={"password": "wrong-password"}, follow_redirects=False)
        assert bad_form.status_code == 401
        assert "admin_token" not in client.cookies

        # Origin: null (e.g. sandboxed iframe or no-referrer form POST) must stay rejected
        null_origin = await client.post(
            "/api/session",
            headers={"Origin": "null"},
            data={"password": settings.approval_password},
            follow_redirects=False,
        )
        assert null_origin.status_code == 403
        assert "admin_token" not in client.cookies

        # Form login with same-origin header and OWNER_APPROVAL_PASSWORD succeeds and redirects to /ui
        ok_form = await client.post(
            "/api/session",
            headers={"Origin": base_url},
            data={"password": settings.approval_password},
            follow_redirects=False,
        )
        assert ok_form.status_code == 303
        assert ok_form.headers["location"] == "/ui"
        assert ok_form.headers.get("cache-control") == "no-store"
        assert ok_form.headers.get("referrer-policy") == "no-referrer"
        assert "admin_token" in client.cookies
        assert (await client.get("/api/state")).status_code == 200

    # JSON login with X-Admin-Token succeeds
    async with httpx.AsyncClient(transport=transport, base_url=base_url, trust_env=False) as api_client:
        ok_tok = await api_client.post(
            "/api/session",
            headers={"X-Admin-Token": settings.admin_token_value},
            json={},
        )
        assert ok_tok.status_code == 200
        assert ok_tok.json() == {"ok": True}
        assert "admin_token" in api_client.cookies
        assert (await api_client.get("/api/state")).status_code == 200


async def test_api_session_does_not_accept_bootstrap_code(settings: Settings, store: StateStore) -> None:
    bootstrap_store = AdminBootstrapStore()
    code = bootstrap_store.issue(ttl_seconds=60.0)
    _public_app, admin_app = create_apps(settings, store, bootstrap_store=bootstrap_store)
    transport = httpx.ASGITransport(app=admin_app)
    base_url = f"http://127.0.0.1:{settings.admin_port}"

    async with httpx.AsyncClient(transport=transport, base_url=base_url, trust_env=False) as client:
        # POST /api/session must not accept or consume bootstrap codes (kept strictly on GET /ui/bootstrap)
        resp_json = await client.post("/api/session", json={"code": code})
        assert resp_json.status_code == 401
        assert "admin_token" not in client.cookies

        resp_form = await client.post("/api/session", data={"code": code}, follow_redirects=False)
        assert resp_form.status_code == 401
        assert "admin_token" not in client.cookies

        # The bootstrap code remains unconsumed and works via GET /ui/bootstrap
        boot = await client.get(f"/ui/bootstrap?code={code}", follow_redirects=False)
        assert boot.status_code == 303
        assert "admin_token" in client.cookies


async def test_api_session_rejects_oversized_body(settings: Settings, store: StateStore) -> None:
    _public_app, admin_app = create_apps(settings, store)
    transport = httpx.ASGITransport(app=admin_app)
    base_url = f"http://127.0.0.1:{settings.admin_port}"
    oversized = "a" * (MAX_SESSION_BODY_BYTES + 128)

    async with httpx.AsyncClient(transport=transport, base_url=base_url, trust_env=False) as client:
        r_json = await client.post("/api/session", json={"password": oversized})
        assert r_json.status_code == 413
        assert "admin_token" not in client.cookies
        assert r_json.headers.get("cache-control") == "no-store"

        r_form = await client.post(
            "/api/session",
            data={"password": oversized},
            follow_redirects=False,
        )
        assert r_form.status_code == 413
        assert "admin_token" not in client.cookies
        assert r_form.headers.get("cache-control") == "no-store"


async def test_api_session_rate_limits_consecutive_failures_with_backoff(
    settings: Settings,
    store: StateStore,
) -> None:
    now = [1000.0]
    admin_core = create_admin_app(settings, store)
    admin_core.state.session_limiter = AdminSessionLimiter(
        max_failures=5,
        base_backoff_seconds=15.0,
        max_backoff_seconds=300.0,
        clock=lambda: now[0],
    )
    admin_app = AdminHostGuard(admin_core, settings)
    transport = httpx.ASGITransport(app=admin_app)
    base_url = f"http://127.0.0.1:{settings.admin_port}"

    async with httpx.AsyncClient(transport=transport, base_url=base_url, trust_env=False) as client:
        for _ in range(4):
            r = await client.post("/api/session", json={"password": "wrong"})
            assert r.status_code == 401
            assert "admin_token" not in client.cookies

        # 5th consecutive failure triggers 429 lockout with Retry-After
        locked = await client.post("/api/session", json={"password": "wrong"})
        assert locked.status_code == 429
        assert int(locked.headers["retry-after"]) == 15
        assert locked.headers.get("cache-control") == "no-store"
        assert "admin_token" not in client.cookies

        # While locked, even valid credentials and form submissions are rejected with 429
        blocked_valid = await client.post("/api/session", json={"password": settings.approval_password})
        assert blocked_valid.status_code == 429
        assert "retry-after" in blocked_valid.headers
        assert "admin_token" not in client.cookies

        blocked_form = await client.post(
            "/api/session",
            data={"password": settings.approval_password},
            follow_redirects=False,
        )
        assert blocked_form.status_code == 429
        assert "retry-after" in blocked_form.headers
        assert "admin_token" not in client.cookies

        # Advance clock past initial 15s backoff; another failure doubles backoff to 30s
        now[0] += 16.0
        locked_again = await client.post("/api/session", json={"password": "wrong"})
        assert locked_again.status_code == 429
        assert int(locked_again.headers["retry-after"]) == 30

        # Advance clock past 30s backoff; valid password succeeds and resets failure counter
        now[0] += 31.0
        ok = await client.post("/api/session", json={"password": settings.approval_password})
        assert ok.status_code == 200
        assert ok.json() == {"ok": True}
        assert "admin_token" in client.cookies

        # Failure counter was reset, so a single bad attempt returns 401 (not 429)
        after_reset = await client.post("/api/session", json={"password": "wrong"})
        assert after_reset.status_code == 401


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

        async def send(m, out: list[dict] = msgs):
            out.append(m)

        async def recv():
            return {"type": "http.request", "body": b""}

        await gate({"type": "http", "path": path, "headers": []}, recv, send)
        assert msgs[0]["status"] == 401


def test_tailscale_is_serving_requires_matching_port(settings: Settings) -> None:
    tunnel = TailscaleTunnel(settings)
    other_port = settings.public_port + 1
    assert tunnel._is_serving(f"https://x.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:{other_port}\n") is False
    assert tunnel._is_serving(f"https://x.ts.net (Funnel on)\n|-- / proxy http://127.0.0.1:{settings.public_port}\n") is True
