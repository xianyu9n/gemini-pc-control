"""Issue #2 acceptance tests: zero-downtime hot reload (proxy + blue-green worker + lease persistence)."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

import httpx

from src.config import Settings, StateStore
from src.hot_reload import SupervisorRuntime
from src.main_server import AdminBootstrapStore
from src.oauth.store import OAuthStore
from src.security.approval import ApprovalQueue
from src.tunnel.base import TunnelController, TunnelProvider, TunnelState


class _FakeTunnel(TunnelProvider):
    name = "fake"

    async def start(self) -> TunnelState:
        return self._set("online", "fake tunnel online")

    async def stop(self) -> TunnelState:
        return self._set("offline", "fake tunnel offline")


def _mint_oauth_token(settings: Settings) -> str:
    store = OAuthStore(
        settings.data_dir / "oauth_store.json",
        settings.signing_secret,
        settings.public_base_url,
        replay_grace_seconds=settings.replay_grace_seconds,
    )
    code = store.issue_authorization_code(
        "pytest-hot-reload",
        ["mcp"],
        "chal",
        settings.public_base_url + "/cb",
        True,
        settings.resource_url,
        subject="owner",
    )
    loaded = store.load_authorization_code("pytest-hot-reload", code)
    tokens = store.exchange_authorization_code(loaded)
    return tokens.access_token


async def _mcp_call(
    client: httpx.AsyncClient,
    token: str,
    method: str,
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    response = await client.post(
        "/mcp",
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": "2025-06-18",
        },
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
    )
    assert response.status_code == 200, f"unexpected {response.status_code}: {response.text[:300]}"
    for line in response.text.splitlines():
        if line.startswith("data:"):
            try:
                payload = json.loads(line[5:].strip())
            except json.JSONDecodeError:
                continue
            if "result" in payload:
                return payload["result"]
    raise AssertionError("没有 JSON-RPC result: " + response.text[:400])


# ---------------------------------------------------------------------------
# 1. ScopedLease persistence in state.json
# ---------------------------------------------------------------------------
async def test_scoped_lease_persists_across_reload_and_clears_on_shutdown(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    state_path = tmp_path / "data" / "state.json"
    store1 = StateStore.create(state_path, [str(ws)])
    q1 = ApprovalQueue(state_store=store1)
    lease = q1.grant_scoped_lease(
        minutes=15,
        workspaces=[str(ws)],
        capabilities={"workspace_write", "dev_commands"},
        command_prefixes={"pytest"},
        idle_timeout_sec=300.0,
        client_id="client-reload",
        summary="热更新持久租约测试",
    )

    # state.json must contain the serialized lease
    raw = json.loads(state_path.read_text(encoding="utf-8"))
    assert len(raw["scoped_leases"]) == 1
    assert raw["scoped_leases"][0]["lease_id"] == lease.lease_id

    # Graceful reload drain preserves persisted leases
    await q1.aclose(reason="reload")

    store2 = StateStore.create(state_path)
    q2 = ApprovalQueue(state_store=store2)
    restored = q2.list_leases()
    assert len(restored) == 1
    assert restored[0]["lease_id"] == lease.lease_id
    assert q2.match_lease("write_file", {"path": str(ws / "a.txt")}, client_id="client-reload") is not None
    assert q2.match_lease("run_bash", {"command": "pytest -q", "cwd": str(ws)}, client_id="client-reload") is not None

    # Full shutdown clears persisted leases
    await q2.aclose(reason="shutdown")
    store3 = StateStore.create(state_path)
    assert ApprovalQueue(state_store=store3).list_leases() == []

    # Expired leases on disk are pruned on load
    expired_dict = lease.to_dict()
    expired_dict["expires_at"] = time.time() - 10.0
    store3.set_leases([expired_dict])
    q4 = ApprovalQueue(state_store=StateStore.create(state_path))
    assert q4.list_leases() == []


# ---------------------------------------------------------------------------
# 2. Blue-green reload: zero 502, OAuth / admin_token / ScopedLease preserved
# ---------------------------------------------------------------------------
async def test_blue_green_reload_zero_502_and_preserves_state(settings: Settings, store: StateStore) -> None:
    store.set(approval_mode="auto")

    # Pre-seed an active ScopedLease and an OAuth token before starting supervisor
    seed_queue = ApprovalQueue(state_store=store)
    lease = seed_queue.grant_scoped_lease(
        minutes=20,
        workspaces=settings.default_workspaces,
        capabilities={"workspace_write"},
        summary="跨重载保留测试",
    )
    token = _mint_oauth_token(settings)
    tunnel = TunnelController(_FakeTunnel(settings), store)
    await tunnel.start()

    bootstrap_store = AdminBootstrapStore()
    bootstrap_code = bootstrap_store.issue()
    supervisor = SupervisorRuntime(
        settings,
        store,
        tunnel,
        bootstrap_store=bootstrap_store,
        startup_timeout=25.0,
        drain_timeout=8.0,
    )
    await supervisor.start()

    pub_client = httpx.AsyncClient(base_url=f"http://127.0.0.1:{settings.public_port}", timeout=20.0, trust_env=False)
    adm_client = httpx.AsyncClient(base_url=f"http://127.0.0.1:{settings.admin_port}", timeout=20.0, trust_env=False)
    try:
        # 1. Unauthenticated /ui must not mint admin_token; authenticate via single-use bootstrap code
        anon_ui = await adm_client.get("/ui")
        assert anon_ui.status_code == 401
        assert "admin_token" not in adm_client.cookies

        boot_resp = await adm_client.get(f"/ui/bootstrap?code={bootstrap_code}", follow_redirects=False)
        assert boot_resp.status_code == 303
        assert boot_resp.headers["location"] == "/ui"
        assert boot_resp.headers["cache-control"] == "no-store"
        assert boot_resp.headers["referrer-policy"] == "no-referrer"
        assert "admin_token" in adm_client.cookies

        ui_resp = await adm_client.get("/ui")
        assert ui_resp.status_code == 200
        assert "set-cookie" not in ui_resp.headers

        # Bootstrap code is single-use and cannot be replayed
        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{settings.admin_port}", timeout=10.0, trust_env=False
        ) as replay_client:
            replay_resp = await replay_client.get(f"/ui/bootstrap?code={bootstrap_code}", follow_redirects=False)
            assert replay_resp.status_code == 401
            assert "admin_token" not in replay_client.cookies

        ping1 = (await adm_client.get("/api/ping")).json()
        pid1 = ping1["pid"]
        assert ping1["tunnel"] == "online"

        # Verify lease and OAuth token work on gen-1
        leases1 = (await adm_client.get("/api/leases")).json()["leases"]
        assert any(item["lease_id"] == lease.lease_id for item in leases1)
        tools1 = await _mcp_call(pub_client, token, "tools/list")
        assert len(tools1["tools"]) >= 16

        # 2. Fire continuous /health traffic while triggering blue-green reload
        stop_traffic = asyncio.Event()
        traffic_statuses: list[int] = []

        async def _traffic_loop() -> None:
            while not stop_traffic.is_set():
                r = await pub_client.get("/health")
                traffic_statuses.append(r.status_code)
                await asyncio.sleep(0.05)

        traffic_task = asyncio.create_task(_traffic_loop())
        try:
            reload_resp = await adm_client.post("/api/reload", json={})
            assert reload_resp.status_code == 200, reload_resp.text
            reload_data = reload_resp.json()
            assert reload_data["ok"] is True
            assert reload_data["generation"] == 2
            assert reload_data["pid"] != pid1
            assert reload_data["previous_pid"] == pid1
        finally:
            stop_traffic.set()
            await traffic_task

        assert traffic_statuses and all(code == 200 for code in traffic_statuses), f"saw non-200: {traffic_statuses}"

        # 3. Verify same cookie, same OAuth token, same ScopedLease, and live tunnel on gen-2
        state_resp = await adm_client.get("/api/state")
        assert state_resp.status_code == 200
        ping2 = (await adm_client.get("/api/ping")).json()
        assert ping2["pid"] == reload_data["pid"]
        assert ping2["tunnel"] == "online"

        leases2 = (await adm_client.get("/api/leases")).json()["leases"]
        assert any(item["lease_id"] == lease.lease_id for item in leases2)

        tools2 = await _mcp_call(pub_client, token, "tools/list")
        assert len(tools2["tools"]) >= 16
        assert store.tunnel_status == "online"
    finally:
        await pub_client.aclose()
        await adm_client.aclose()
        await tunnel.stop()
        await supervisor.shutdown()


# ---------------------------------------------------------------------------
# 3. Failure rollback: broken new Worker keeps old Worker online
# ---------------------------------------------------------------------------
async def test_reload_failure_rolls_back_and_keeps_old_worker_online(settings: Settings, store: StateStore) -> None:
    tunnel = TunnelController(_FakeTunnel(settings), store)

    supervisor = SupervisorRuntime(settings, store, tunnel, startup_timeout=15.0, drain_timeout=5.0)
    await supervisor.start()

    pub_client = httpx.AsyncClient(base_url=f"http://127.0.0.1:{settings.public_port}", timeout=15.0, trust_env=False)
    adm_client = httpx.AsyncClient(
        base_url=f"http://127.0.0.1:{settings.admin_port}",
        headers={"X-Admin-Token": settings.admin_token_value},
        timeout=15.0,
        trust_env=False,
    )
    try:
        old_pid = (await adm_client.get("/api/ping")).json()["pid"]

        # Inject a broken worker command (simulating syntax error on reload)
        supervisor._worker_cmd_builder = lambda _ready: [
            sys.executable,
            "-c",
            "import sys; sys.stderr.write('SyntaxError: simulated broken reload\\n'); sys.exit(1)",
        ]

        bad = await adm_client.post("/api/reload", json={})
        assert bad.status_code == 502
        payload = bad.json()
        assert payload["ok"] is False
        assert payload["rolled_back"] is True
        assert "SyntaxError" in payload["error"]

        # Old worker must still serve requests with the same PID
        assert (await pub_client.get("/health")).status_code == 200
        assert (await adm_client.get("/api/ping")).json()["pid"] == old_pid
    finally:
        await pub_client.aclose()
        await adm_client.aclose()
        await supervisor.shutdown()


# ---------------------------------------------------------------------------
# 4. In-flight task guard + force override + schema change notification
# ---------------------------------------------------------------------------
async def test_reload_blocks_with_active_task_and_notifies_schema_change(
    settings: Settings, store: StateStore
) -> None:
    store.set(approval_mode="auto")
    token = _mint_oauth_token(settings)
    tunnel = TunnelController(_FakeTunnel(settings), store)

    supervisor = SupervisorRuntime(settings, store, tunnel, startup_timeout=25.0, drain_timeout=8.0)
    await supervisor.start()

    pub_client = httpx.AsyncClient(base_url=f"http://127.0.0.1:{settings.public_port}", timeout=20.0, trust_env=False)
    adm_client = httpx.AsyncClient(
        base_url=f"http://127.0.0.1:{settings.admin_port}",
        headers={"X-Admin-Token": settings.admin_token_value},
        timeout=20.0,
        trust_env=False,
    )
    try:
        # Start a running background task on gen-1
        started = await _mcp_call(
            pub_client,
            token,
            "tools/call",
            {"name": "start_background_task", "arguments": {"command": "sleep 30"}},
        )
        assert started["isError"] is False

        # Non-forced reload must be blocked (409)
        blocked = await adm_client.post("/api/reload", json={"force": False})
        assert blocked.status_code == 409
        bdata = blocked.json()
        assert bdata["ok"] is False
        assert bdata["blocked"] is True
        assert bdata["active_tasks"] >= 1
        assert bdata.get("at")
        status_blocked = (await adm_client.get("/api/reload/status")).json()
        assert status_blocked["last_reload"]["at"] == bdata["at"]

        # Simulate schema hash drift between gen-1 and gen-2, then force reload
        assert supervisor.active_worker is not None
        supervisor.active_worker.tools_schema_hash = "previous-schema-hash"

        forced = await adm_client.post("/api/reload", json={"force": True})
        assert forced.status_code == 200
        fdata = forced.json()
        assert fdata["ok"] is True
        assert fdata["generation"] == 2
        assert fdata["schema_changed"] is True
        assert fdata.get("at")
        status_forced = (await adm_client.get("/api/reload/status")).json()
        assert status_forced["last_reload"]["at"] == fdata["at"]

        # Audit log on gen-2 should record mcp_tools_list_changed
        audit = (await adm_client.get("/api/audit?limit=20")).json()["entries"]
        assert any(entry.get("event") == "mcp_tools_list_changed" for entry in audit)
    finally:
        await pub_client.aclose()
        await adm_client.aclose()
        await supervisor.shutdown()


async def test_drain_pipe_forwards_worker_logs_without_access_duplicates(caplog: Any) -> None:
    import logging
    from collections import deque

    from src.hot_reload import _drain_pipe

    reader = asyncio.StreamReader()
    lines = [
        b"22:59:19 INFO src.oauth.store: refresh token rotated (fam edc81ef9)\n",
        b"22:59:21 INFO src.server: [public] POST /mcp -> 401 (1.9ms) 108.177.69.70\n",
        b"22:59:21 WARNING src.oauth.middleware: rejected /mcp (401): reason=expired\n",
        b"22:59:22 ERROR asyncio: boom\n",
        b"Traceback (most recent call last):\n",
        b"  File \"x.py\", line 1, in <module>\n",
    ]
    for raw in lines:
        reader.feed_data(raw)
    reader.feed_eof()

    sink: deque[str] = deque(maxlen=20)
    caplog.set_level(logging.DEBUG, logger="src.hot_reload")
    await _drain_pipe(reader, sink, "worker-g1-err")

    assert len(sink) == len(lines)
    by_msg = [(r.levelno, r.getMessage()) for r in caplog.records if r.name == "src.hot_reload"]
    assert any(lvl == logging.INFO and "src.oauth.store: refresh token rotated" in msg for lvl, msg in by_msg)
    assert any(lvl == logging.DEBUG and "[public] POST /mcp -> 401" in msg for lvl, msg in by_msg)
    assert not any(lvl >= logging.INFO and "[public] POST /mcp -> 401" in msg for lvl, msg in by_msg)
    assert any(lvl == logging.WARNING and "src.oauth.middleware: rejected /mcp (401)" in msg for lvl, msg in by_msg)
    assert any(lvl == logging.ERROR and "Traceback (most recent call last):" in msg for lvl, msg in by_msg)
    assert any(lvl == logging.ERROR and 'File "x.py"' in msg for lvl, msg in by_msg)


async def test_reverse_proxy_keepalive_expiry_outlives_poll_intervals() -> None:
    from src.hot_reload import AsyncReverseProxy

    proxy = AsyncReverseProxy(lambda: None)
    try:
        pool = getattr(proxy._client._transport, "_pool", None)
        assert pool is not None
        keepalive_expiry = getattr(pool, "_keepalive_expiry", None)
        assert isinstance(keepalive_expiry, (int, float))
        assert keepalive_expiry == 30.0
        assert keepalive_expiry > 15.0
    finally:
        await proxy.aclose()


# ---------------------------------------------------------------------------
# 5. Reverse proxy ASGI request-body streaming
# ---------------------------------------------------------------------------
class _StreamingTransport(httpx.AsyncBaseTransport):
    """Minimal transport that forwards Request.stream lazily without MockTransport's eager aread()."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._handler(request)


async def test_reverse_proxy_streams_fixed_content_length_body() -> None:
    from src.hot_reload import AsyncReverseProxy

    captured_headers: list[tuple[str, str]] = []
    captured_chunks: list[bytes] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        captured_headers.extend((k.lower(), v) for k, v in request.headers.items())
        async for chunk in request.stream:
            captured_chunks.append(chunk)
        return httpx.Response(200, stream=httpx.ByteStream(b"ok"))

    events = iter([
        {"type": "http.request", "body": b"hello ", "more_body": True},
        {"type": "http.request", "body": b"world", "more_body": False},
    ])
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return next(events)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/upload",
        "query_string": b"",
        "headers": [(b"content-length", b"11"), (b"content-type", b"application/octet-stream")],
    }
    async with httpx.AsyncClient(transport=_StreamingTransport(handle), trust_env=False) as client:
        proxy = AsyncReverseProxy(lambda: 9001, client=client)
        await proxy(scope, receive, send)

    header_map = dict(captured_headers)
    assert header_map["content-length"] == "11"
    assert "transfer-encoding" not in header_map
    assert captured_chunks == [b"hello ", b"world"]
    assert sent[0]["type"] == "http.response.start"
    assert sent[0]["status"] == 200


async def test_reverse_proxy_streams_chunked_body_and_strips_conflicting_content_length() -> None:
    from src.hot_reload import AsyncReverseProxy

    captured_headers: list[tuple[str, str]] = []
    captured_chunks: list[bytes] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        captured_headers.extend((k.lower(), v) for k, v in request.headers.items())
        async for chunk in request.stream:
            captured_chunks.append(chunk)
        return httpx.Response(200, stream=httpx.ByteStream(b"ok"))

    events = iter([
        {"type": "http.request", "body": b"part-1", "more_body": True},
        {"type": "http.request", "body": b"", "more_body": True},
        {"type": "http.request", "body": b"part-2", "more_body": False},
    ])
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return next(events)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/chunked",
        "query_string": b"",
        "headers": [(b"transfer-encoding", b"chunked"), (b"content-length", b"999")],
    }
    async with httpx.AsyncClient(transport=_StreamingTransport(handle), trust_env=False) as client:
        proxy = AsyncReverseProxy(lambda: 9001, client=client)
        await proxy(scope, receive, send)

    header_map = dict(captured_headers)
    assert header_map.get("transfer-encoding") == "chunked"
    assert "content-length" not in header_map
    assert captured_chunks == [b"part-1", b"part-2"]
    assert sent[0]["status"] == 200


async def test_reverse_proxy_preserves_bodyless_get_and_post_headers() -> None:
    from src.hot_reload import AsyncReverseProxy

    seen: list[dict[str, str]] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        seen.append({k.lower(): v for k, v in request.headers.items()})
        return httpx.Response(200, stream=httpx.ByteStream(b"ok"))

    async def never_called_receive() -> dict[str, Any]:
        raise AssertionError("receive() should not be awaited for bodyless requests")

    async def send(_message: dict[str, Any]) -> None:
        return None

    async with httpx.AsyncClient(transport=_StreamingTransport(handle), trust_env=False) as client:
        proxy = AsyncReverseProxy(lambda: 9001, client=client)
        await proxy(
            {"type": "http", "method": "GET", "path": "/health", "query_string": b"", "headers": []},
            never_called_receive,
            send,
        )
        await proxy(
            {
                "type": "http",
                "method": "POST",
                "path": "/empty",
                "query_string": b"",
                "headers": [(b"content-length", b"0")],
            },
            never_called_receive,
            send,
        )
        await proxy(
            {"type": "http", "method": "POST", "path": "/no-cl", "query_string": b"", "headers": []},
            never_called_receive,
            send,
        )

    assert len(seen) == 3
    for hdrs in seen:
        assert "transfer-encoding" not in hdrs
    assert "content-length" not in seen[0]
    assert seen[1]["content-length"] == "0"
    assert seen[2]["content-length"] == "0"


async def test_reverse_proxy_forwards_first_chunk_before_upload_completes() -> None:
    from src.hot_reload import AsyncReverseProxy

    first_chunk_reached_upstream = asyncio.Event()
    received_chunks: list[bytes] = []

    async def handle(request: httpx.Request) -> httpx.Response:
        async for chunk in request.stream:
            received_chunks.append(chunk)
            if len(received_chunks) == 1:
                first_chunk_reached_upstream.set()
        return httpx.Response(200, stream=httpx.ByteStream(b"streamed"))

    step = 0

    async def receive() -> dict[str, Any]:
        nonlocal step
        step += 1
        if step == 1:
            return {"type": "http.request", "body": b"chunk-1", "more_body": True}
        # Block chunk-2 until upstream proves it already received chunk-1.
        await asyncio.wait_for(first_chunk_reached_upstream.wait(), timeout=2.0)
        return {"type": "http.request", "body": b"chunk-2", "more_body": False}

    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/paced",
        "query_string": b"",
        "headers": [(b"content-length", b"14")],
    }
    async with httpx.AsyncClient(transport=_StreamingTransport(handle), trust_env=False) as client:
        proxy = AsyncReverseProxy(lambda: 9001, client=client)
        await asyncio.wait_for(proxy(scope, receive, send), timeout=3.0)

    assert first_chunk_reached_upstream.is_set()
    assert received_chunks == [b"chunk-1", b"chunk-2"]
    assert sent[0]["status"] == 200


async def test_reverse_proxy_client_disconnect_mid_upload_returns_cleanly_without_502() -> None:
    from src.hot_reload import AsyncReverseProxy, _ClientDisconnectedError

    upstream_saw_disconnect = False

    async def handle(request: httpx.Request) -> httpx.Response:
        nonlocal upstream_saw_disconnect
        try:
            async for _chunk in request.stream:
                pass
        except _ClientDisconnectedError:
            upstream_saw_disconnect = True
            raise
        return httpx.Response(200, stream=httpx.ByteStream(b"should-not-complete"))

    events = iter([
        {"type": "http.request", "body": b"partial", "more_body": True},
        {"type": "http.disconnect"},
    ])
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return next(events)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/upload",
        "query_string": b"",
        "headers": [(b"content-length", b"100")],
    }
    async with httpx.AsyncClient(transport=_StreamingTransport(handle), trust_env=False) as client:
        proxy = AsyncReverseProxy(lambda: 9001, client=client)
        await proxy(scope, receive, send)

    assert upstream_saw_disconnect is True
    assert sent == []


async def test_reverse_proxy_retries_cutover_before_body_consumption_only() -> None:
    from src.hot_reload import AsyncReverseProxy

    # Case A: ConnectError before any body chunk is read -> retries on new port and succeeds.
    current_port = 9001
    attempts_a: list[int] = []

    async def handle_before_body(request: httpx.Request) -> httpx.Response:
        nonlocal current_port
        assert request.url.port is not None
        attempts_a.append(request.url.port)
        if request.url.port == 9001:
            current_port = 9002
            raise httpx.ConnectError("stale worker closed")
        body = b"".join([chunk async for chunk in request.stream])
        return httpx.Response(200, stream=httpx.ByteStream(body))

    events_a = iter([{"type": "http.request", "body": b"payload-a", "more_body": False}])
    sent_a: list[dict[str, Any]] = []

    async def receive_a() -> dict[str, Any]:
        return next(events_a)

    async def send_a(message: dict[str, Any]) -> None:
        sent_a.append(message)

    scope_a = {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "query_string": b"",
        "headers": [(b"content-length", b"9")],
    }
    async with httpx.AsyncClient(transport=_StreamingTransport(handle_before_body), trust_env=False) as client:
        proxy = AsyncReverseProxy(lambda: current_port, client=client)
        await proxy(scope_a, receive_a, send_a)

    assert attempts_a == [9001, 9002]
    assert sent_a[0]["status"] == 200
    assert b"".join(m.get("body", b"") for m in sent_a) == b"payload-a"

    # Case B: Transport error after body consumption starts -> no retry, returns 502.
    current_port = 9001
    attempts_b: list[int] = []

    async def handle_after_body(request: httpx.Request) -> httpx.Response:
        nonlocal current_port
        assert request.url.port is not None
        attempts_b.append(request.url.port)
        async for _chunk in request.stream:
            current_port = 9002
            raise httpx.WriteError("worker died mid-body")
        return httpx.Response(200, stream=httpx.ByteStream(b"unreachable"))

    events_b = iter([
        {"type": "http.request", "body": b"first", "more_body": True},
        {"type": "http.request", "body": b"second", "more_body": False},
    ])
    sent_b: list[dict[str, Any]] = []

    async def receive_b() -> dict[str, Any]:
        return next(events_b)

    async def send_b(message: dict[str, Any]) -> None:
        sent_b.append(message)

    scope_b = {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "query_string": b"",
        "headers": [(b"content-length", b"11")],
    }
    async with httpx.AsyncClient(transport=_StreamingTransport(handle_after_body), trust_env=False) as client:
        proxy = AsyncReverseProxy(lambda: current_port, client=client)
        await proxy(scope_b, receive_b, send_b)

    assert attempts_b == [9001]
    assert sent_b[0]["status"] == 502


