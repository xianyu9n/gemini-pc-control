"""Guarded admin SSE continuity and termination. No live workers or operator credentials."""
from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

from src.config import Settings, StateStore
from src.hot_reload import AsyncReverseProxy, SupervisorRuntime, WorkerHandle
from src.main_server import AdminHostGuard
from src.tunnel.base import build_tunnel

PREAMBLE = b"retry: 3000\n\nevent: hello\ndata: {}\n\n"


def _worker(generation: int) -> WorkerHandle:
    return WorkerHandle(generation, generation, 8100 + generation, 8200 + generation, "test", "now")


class _Feed(httpx.AsyncByteStream):
    def __init__(self, generation: int, hold: bool) -> None:
        self.generation = generation
        self.hold = hold
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield PREAMBLE[:5]
        yield PREAMBLE[5:] + b"event: audit\r\ndata: "
        yield str(self.generation).encode() + b"\r\n\r"
        yield b"\nevent: incomplete\ndata: "
        if self.hold:
            await asyncio.Event().wait()

    async def aclose(self) -> None:
        self.closed = True


@pytest.mark.parametrize("end", ["eof", "disconnect", "shutdown", "denied", "first_denied", "no_auth"])
async def test_admin_feed_generation_boundary(settings: Settings, store: StateStore, end: str) -> None:
    runtime = SupervisorRuntime(settings, store, build_tunnel(settings, store))
    runtime._active = _worker(1)
    requests: list[httpx.Request] = []
    feeds: list[_Feed] = []
    sent: list[dict[str, Any]] = []
    inbound: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    inbound.put_nowait({"type": "http.request", "body": b""})

    def handle(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        generation = len(requests)
        if end == "first_denied" or (end == "denied" and generation == 2):
            return httpx.Response(401, stream=httpx.ByteStream(b"denied"))
        feed = _Feed(generation, hold=end != "eof" or generation < 3)
        feeds.append(feed)
        return httpx.Response(200, headers={"content-type": "text/event-stream; charset=utf-8"}, stream=feed)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)
        if b"event: audit" not in message.get("body", b""):
            return
        worker = runtime.active_worker
        assert worker is not None
        if worker.generation < 3:
            runtime._active = _worker(worker.generation + 1)
            worker.retired.set()
        elif end == "disconnect":
            inbound.put_nowait({"type": "http.disconnect"})
        elif end == "shutdown":
            worker.retired.set()

    headers = [(b"host", b"127.0.0.1"), (b"last-event-id", b"synthetic")]
    if end != "no_auth":
        headers.append((b"cookie", b"admin_token=" + settings.admin_token_value.encode()))
    scope = {"type": "http", "method": "GET", "path": "/api/events", "query_string": b"topic=test%20scope",
             "headers": headers}
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle), trust_env=False) as client:
        client.cookies.set("unrelated", "must-not-be-forwarded")
        proxy = AsyncReverseProxy(runtime._get_admin_port, client=client)
        app = AdminHostGuard(runtime._build_admin_router(proxy), settings)
        await asyncio.wait_for(app(scope, inbound.get, send), 2)

    assert all(feed.closed for feed in feeds)
    assert [m["status"] for m in sent if m["type"] == "http.response.start"] == [
        401 if end in {"no_auth", "first_denied"} else 200
    ]
    if end == "no_auth":
        assert not requests
        return
    for i, request in enumerate(requests, 1):
        assert request.url.port == 8200 + i
        assert request.url.raw_path == b"/api/events?topic=test%20scope"
        assert request.headers["cookie"] == "admin_token=" + settings.admin_token_value
        assert request.headers["last-event-id"] == "synthetic"
        assert "x-admin-token" not in request.headers
    body = b"".join(m.get("body", b"") for m in sent)
    if end == "first_denied":
        assert len(requests) == 1 and body == b"denied"
        return
    n = 1 if end == "denied" else 3
    assert len(requests) == (2 if end == "denied" else 3)
    assert body == PREAMBLE + b"".join(f"event: audit\r\ndata: {i}\r\n\r\n".encode() for i in range(1, n + 1))
    assert sent[-1]["more_body"] is (end == "disconnect")
