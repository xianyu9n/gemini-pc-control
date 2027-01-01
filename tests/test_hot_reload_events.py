"""Guarded admin SSE continuity and termination. No live workers or operator credentials."""
from __future__ import annotations

import asyncio
import time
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


class _ChunkStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes], *, hold: bool = False) -> None:
        self._chunks = chunks
        self._hold = hold
        self.closed = False

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk
        if self._hold:
            await asyncio.Event().wait()

    async def aclose(self) -> None:
        self.closed = True


async def _collect_sse_frames(chunks: list[bytes]) -> list[bytes]:
    worker = _worker(1)

    def handle(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream; charset=utf-8"},
            stream=_ChunkStream(chunks),
        )

    inbound: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    inbound.put_nowait({"type": "http.request", "body": b""})
    frames: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        if message["type"] == "http.response.body" and message.get("body"):
            frames.append(message["body"])

    scope = {"type": "http", "method": "GET", "path": "/api/events", "query_string": b"", "headers": []}
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle), trust_env=False) as client:
        proxy = AsyncReverseProxy(lambda: worker.admin_port, client=client)
        await asyncio.wait_for(proxy.follow_admin_events(lambda: worker, scope, inbound.get, send), 2)
    return frames


@pytest.mark.parametrize("delimiter", [b"\n\n", b"\r\n\r\n", b"\r\n\n", b"\n\r\n"])
async def test_sse_split_delimiters_and_empty_chunks(delimiter: bytes) -> None:
    frame1 = b"event: audit\ndata: first" + delimiter
    frame2 = b"event: audit\ndata: second" + delimiter
    # Test every single-split boundary inside the first delimiter plus interleaved empty chunks.
    prefix = b"event: audit\ndata: first"
    for split_at in range(1, len(delimiter)):
        chunks = [
            b"",
            prefix + delimiter[:split_at],
            b"",
            delimiter[split_at:] + frame2[:6],
            b"",
            frame2[6:],
            b"event: trailing\ndata: incomplete",
        ]
        frames = await _collect_sse_frames(chunks)
        assert frames == [frame1, frame2]

    # Also verify 1-byte chunking across the full stream.
    raw = frame1 + frame2
    byte_chunks = [raw[i : i + 1] for i in range(len(raw))]
    assert await _collect_sse_frames(byte_chunks) == [frame1, frame2]


async def test_sse_multi_frame_burst_single_chunk_and_tail_compaction() -> None:
    expected = [f"event: audit\ndata: {i}\n\n".encode() for i in range(250)]
    partial_head = b"event: audit\ndata: tail-"
    partial_tail = b"complete\r\n\r\n"
    burst = b"".join(expected) + partial_head
    frames = await _collect_sse_frames([burst, b"", partial_tail])
    assert frames == [*expected, partial_head + partial_tail]


async def test_sse_preamble_suppression_across_worker_reload_bursts() -> None:
    worker1 = _worker(1)
    worker2 = _worker(2)
    active = worker1
    streams: list[_ChunkStream] = []

    preamble_crlf = b"retry: 3000\r\n\r\nevent: hello\r\ndata: {}\r\n\r\n"
    w1_frame = b"event: audit\r\ndata: gen1\r\n\r\n"
    w2_frame = b"event: audit\r\ndata: gen2\r\n\r\n"

    def handle(_request: httpx.Request) -> httpx.Response:
        if len(streams) == 0:
            stream = _ChunkStream([preamble_crlf + w1_frame + b"event: partial\r\ndata: cut"], hold=True)
        else:
            stream = _ChunkStream([preamble_crlf + w2_frame], hold=False)
        streams.append(stream)
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=stream)

    inbound: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    inbound.put_nowait({"type": "http.request", "body": b""})
    frames: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal active
        body = message.get("body", b"")
        if message["type"] == "http.response.body" and body:
            frames.append(body)
            if body == w1_frame:
                active = worker2
                worker1.retired.set()

    scope = {"type": "http", "method": "GET", "path": "/api/events", "query_string": b"", "headers": []}
    async with httpx.AsyncClient(transport=httpx.MockTransport(handle), trust_env=False) as client:
        proxy = AsyncReverseProxy(lambda: active.admin_port, client=client)
        await asyncio.wait_for(proxy.follow_admin_events(lambda: active, scope, inbound.get, send), 2)

    assert len(streams) == 2
    assert all(s.closed for s in streams)
    assert frames == [
        b"retry: 3000\r\n\r\n",
        b"event: hello\r\ndata: {}\r\n\r\n",
        w1_frame,
        w2_frame,
    ]


async def test_sse_large_chunked_frame_linear_scaling() -> None:
    payload_512k = b"data: " + b"x" * (512 * 1024 - 10) + b"\r\n\r\n"
    chunks = [payload_512k[i : i + 1024] for i in range(0, len(payload_512k), 1024)]

    t0 = time.perf_counter()
    frames = await _collect_sse_frames(chunks)
    elapsed_sec = time.perf_counter() - t0

    assert frames == [payload_512k]
    # Quadratic rescanning takes ~2.8-3.0s for 512 KiB in 1 KiB chunks; linear scanning finishes in <50ms.
    assert elapsed_sec < 0.5, f"512 KiB chunked SSE frame took {elapsed_sec:.3f}s (expected linear < 0.5s)"

