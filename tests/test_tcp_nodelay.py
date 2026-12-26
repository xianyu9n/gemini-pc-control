"""Regression tests for TCP_NODELAY on DualPortServer sockets and gateway benchmark loops."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import statistics
import time
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import uvicorn

from benchmarks import bench_gateway
from benchmarks._perf import Workload
from src.config import Settings, StateStore
from src.main_server import DualPortServer, _bind_loopback_socket, _NoDelayH11Protocol
from src.mcp_server.server import build_service


def _mint_token(service: Any, settings: Settings) -> str:
    code = service.oauth_store.issue_authorization_code(
        "pytest-nodelay",
        ["mcp"],
        "chal",
        settings.public_base_url + "/cb",
        True,
        settings.resource_url,
        subject="owner",
    )
    loaded = service.oauth_store.load_authorization_code("pytest-nodelay", code)
    return service.oauth_store.exchange_authorization_code(loaded).access_token


def test_bind_loopback_socket_enables_tcp_nodelay() -> None:
    sock = _bind_loopback_socket("127.0.0.1", 0)
    try:
        assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) != 0
    finally:
        sock.close()


async def test_nodelay_protocol_sets_tcp_nodelay_on_accepted_socket() -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        client.connect(listener.getsockname())
        accepted, _ = listener.accept()
        try:
            # Explicitly disable TCP_NODELAY first to prove connection_made enables it.
            accepted.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 0)
            assert accepted.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) == 0

            config = uvicorn.Config(lambda scope, receive, send: None, http=_NoDelayH11Protocol)
            config.load()
            server_state = uvicorn.Server(config).server_state
            protocol = _NoDelayH11Protocol(config=config, server_state=server_state, app_state={})

            class _FakeTransport(asyncio.Transport):
                def get_extra_info(self, name: str, default: Any = None) -> Any:
                    if name == "socket":
                        return accepted
                    if name == "sockname":
                        return accepted.getsockname()
                    if name == "peername":
                        return accepted.getpeername()
                    return default

            protocol.connection_made(_FakeTransport())
            assert accepted.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) != 0
        finally:
            accepted.close()
    finally:
        client.close()
        listener.close()


async def test_dual_port_server_accepted_sockets_have_tcp_nodelay(settings: Settings, store: StateStore) -> None:
    server = DualPortServer.from_settings(settings, store, public_bind_port=0, admin_bind_port=0)
    await server.start()
    try:
        for sock in server._sockets:
            assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) != 0

        async with (
            httpx.AsyncClient(base_url=f"http://127.0.0.1:{server.actual_public_port}", trust_env=False) as pub,
            httpx.AsyncClient(
                base_url=f"http://127.0.0.1:{server.actual_admin_port}",
                trust_env=False,
                headers={"X-Admin-Token": settings.admin_token_value},
            ) as adm,
        ):
            r_pub = await pub.get("/health")
            assert r_pub.status_code == 200
            r_adm = await adm.get("/api/ping")
            assert r_adm.status_code == 200

            pub_conns = list(server._public.server_state.connections)
            adm_conns = list(server._admin.server_state.connections)
            assert pub_conns, "expected active keep-alive connection on public listener"
            assert adm_conns, "expected active keep-alive connection on admin listener"
            for conn in (*pub_conns, *adm_conns):
                transport = getattr(conn, "transport", None)
                assert transport is not None
                raw_sock = transport.get_extra_info("socket")
                assert raw_sock is not None
                assert raw_sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) != 0
    finally:
        await server.stop()


async def test_sequential_keepalive_mcp_avoids_nagle_delayed_ack_stall(settings: Settings, store: StateStore) -> None:
    ws = Path(settings.default_workspaces[0])
    target = ws / "sample.txt"
    target.write_text("hello nodelay\n" * 20, encoding="utf-8")

    service = build_service(settings, store)
    token = _mint_token(service, settings)

    server = DualPortServer.from_settings(
        settings,
        store,
        mcp_app=service.mcp_app,
        extra_public_routes=service.extra_routes,
        public_middleware=service.middleware,
        public_bind_port=0,
        admin_bind_port=0,
    )
    await server.start()
    try:
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": "2025-06-18",
        }
        async with httpx.AsyncClient(
            base_url=f"http://127.0.0.1:{server.actual_public_port}",
            trust_env=False,
            timeout=10.0,
        ) as client:
            timings_ms: list[float] = []
            for req_id in range(1, 9):
                started = time.perf_counter()
                resp = await client.post(
                    "/mcp",
                    headers=headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": {"name": "read_file", "arguments": {"path": str(target)}},
                    },
                )
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                assert resp.status_code == 200
                data_lines = [line[5:].strip() for line in resp.text.splitlines() if line.startswith("data:")]
                assert any("result" in json.loads(line) for line in data_lines)
                if req_id > 1:
                    timings_ms.append(elapsed_ms)

        median_ms = statistics.median(timings_ms)
        # Without TCP_NODELAY, Nagle + Delayed ACK adds ~40 ms per keep-alive SSE response (~48 ms median).
        assert median_ms < 25.0, f"expected warm keep-alive MCP median < 25 ms, got {median_ms:.2f} ms ({timings_ms})"
    finally:
        await server.stop()


async def test_gateway_benchmark_separates_direct_and_proxy_loops(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: list[str] = []
    proxy_rpc = object()

    @contextlib.asynccontextmanager
    async def _fake_gateway() -> AsyncIterator[Any]:
        yield SimpleNamespace(
            ws=tmp_path,
            runtime=SimpleNamespace(active_worker=SimpleNamespace(public_port=19999)),
            rpc=proxy_rpc,
            token="tok",
            cold_ms=10.0,
            leftovers=lambda: {"residual_workers": 0, "ready_files": 0},
        )

    counts = {"direct": 0, "proxy": 0}

    async def _fake_rpc_sample(rpc: Any, name: str, args: dict[str, Any]) -> float:
        kind = "proxy" if rpc is proxy_rpc else "direct"
        calls.append(kind)
        counts[kind] += 1
        if counts[kind] == 1:
            return 999.0  # cold connection setup sample must be dropped
        return 3.0 if kind == "direct" else 5.0

    async def _fake_components(g: Any, samples: int) -> dict[str, Any]:
        return {}

    async def _fake_switch(g: Any) -> dict[str, Any]:
        return {
            "ready_ms": 100.0,
            "drain_ms": 50.0,
            "admin_sse_disconnects": 0,
            "admin_sse_end": "client_closed",
            "requests": 10,
            "failed_requests": 0,
            "max_tick_lag_ms": 1.0,
            "audit_events": 1,
        }

    monkeypatch.setattr(bench_gateway, "gateway", _fake_gateway)
    monkeypatch.setattr(bench_gateway, "rpc_sample", _fake_rpc_sample)
    monkeypatch.setattr(bench_gateway, "_component_costs", _fake_components)
    monkeypatch.setattr(bench_gateway, "_switch", _fake_switch)

    result = await bench_gateway.run_gateway_async(Workload(samples=3, reloads=1))
    assert calls == ["direct", "direct", "direct", "direct", "proxy", "proxy", "proxy", "proxy"]
    assert result["direct"]["p50_ms"] == pytest.approx(3.0)
    assert result["direct"]["p99_ms"] == pytest.approx(3.0)
    assert result["proxy"]["p50_ms"] == pytest.approx(5.0)
    assert result["proxy"]["p99_ms"] == pytest.approx(5.0)
    assert result["overhead_ms"] == pytest.approx(2.0)
