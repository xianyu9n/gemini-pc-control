"""Zero-downtime hot reload: resident loopback reverse proxy + blue-green Worker supervisor.

Architecture
------------
Parent process (resident):
  * Owns the pywebview window and TunnelController (closing the window is the
    only thing that stops Tailscale Funnel).
  * Pins a single per-session ``admin_token`` and passes it to every Worker via
    ``ADMIN_TOKEN`` so desktop panel cookies stay valid across reloads.
  * Listens on ``public_port`` (18765) and ``admin_port`` (18766) with pure-ASGI
    streaming reverse proxies (HTTP + SSE pass-through, no buffering).
  * Handles parent-owned admin routes (``/api/tunnel*``, ``/api/focus``,
    ``/api/reload*``) directly behind ``AdminHostGuard``.

Worker child process (ephemeral, hot-swappable):
  * Runs ``python -m src.main_server --worker --public-port 0 --admin-port 0``.
  * Reports its bound loopback ports + ``tools_schema_hash`` via ``--ready-file``.
  * Restores persisted ``ScopedLease`` records from ``state.json`` on startup
    and preserves them when drained with ``reason="reload"``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sys
import tempfile
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence
from urllib.parse import parse_qs

import httpx

from .config import Settings, StateStore, is_frozen, project_root
from .main_server import (
    AccessLogMiddleware,
    AdminBootstrapStore,
    AdminHostGuard,
    DualPortServer,
    _send_json,
    handle_bootstrap_exchange,
)
from .mcp_server.proc import hidden_subprocess_kwargs
from .tunnel.base import TunnelController

logger = logging.getLogger("src.hot_reload")

_HOP_BY_HOP_HEADERS = frozenset({
    b"connection",
    b"keep-alive",
    b"proxy-authenticate",
    b"proxy-authorization",
    b"te",
    b"trailers",
    b"transfer-encoding",
    b"upgrade",
    b"proxy-connection",
})

_SSE_FRAME_DELIMITER = re.compile(rb"\r?\n\r?\n")


@dataclass
class WorkerHandle:
    """Metadata and process handle for a running Worker subprocess."""

    generation: int
    pid: int
    public_port: int
    admin_port: int
    tools_schema_hash: str
    started_at: str
    process: asyncio.subprocess.Process | None = field(default=None, repr=False)
    stderr_lines: deque[str] = field(default_factory=lambda: deque(maxlen=80), repr=False)
    drain_tasks: list[asyncio.Task[Any]] = field(default_factory=list, repr=False)
    retired: asyncio.Event = field(default_factory=asyncio.Event, repr=False, compare=False)

    def public_view(self) -> dict[str, Any]:
        return {
            "generation": self.generation,
            "pid": self.pid,
            "public_port": self.public_port,
            "admin_port": self.admin_port,
            "tools_schema_hash": self.tools_schema_hash,
            "started_at": self.started_at,
        }


# ---------------------------------------------------------------------------
# Pure-ASGI streaming reverse proxy (HTTP + SSE)
# ---------------------------------------------------------------------------
async def _read_request_body(receive: Any) -> bytes:
    chunks: list[bytes] = []
    while True:
        message = await receive()
        msg_type = message.get("type")
        if msg_type == "http.disconnect":
            break
        if msg_type == "http.request":
            chunk = message.get("body", b"")
            if chunk:
                chunks.append(chunk)
            if not message.get("more_body", False):
                break
    return b"".join(chunks)


def _filter_request_headers(raw_headers: Sequence[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
    out: list[tuple[bytes, bytes]] = []
    for k, v in raw_headers:
        kl = k.lower()
        if kl in _HOP_BY_HOP_HEADERS:
            continue
        out.append((k, v))
    return out


def _filter_response_headers(raw_headers: Sequence[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
    out: list[tuple[bytes, bytes]] = []
    for k, v in raw_headers:
        kl = k.lower()
        if kl in _HOP_BY_HOP_HEADERS:
            continue
        out.append((k, v))
    return out


class AsyncReverseProxy:
    """Minimal pure-ASGI reverse proxy supporting streaming HTTP and SSE."""

    def __init__(
        self,
        get_port: Callable[[], int | None],
        *,
        upstream_host: str = "127.0.0.1",
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._get_port = get_port
        self._upstream_host = upstream_host
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(connect=10.0, read=None, write=60.0, pool=10.0),
            limits=httpx.Limits(max_connections=200, max_keepalive_connections=40, keepalive_expiry=30.0),
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def follow_admin_events(
        self, current: Callable[[], WorkerHandle | None], scope: dict[str, Any], receive: Any, send: Any
    ) -> None:
        """Keep one guarded admin GET alive across *successful* worker changes only."""
        headers = _filter_request_headers(scope.get("headers") or [])
        query = scope.get("query_string") or b""
        body = await _read_request_body(receive)
        started = False
        greeted = False

        async def disconnected() -> None:
            while (await receive())["type"] != "http.disconnect":
                pass

        async def pump(worker: WorkerHandle) -> None:
            nonlocal started, greeted
            # Never merge cookies from other requests, or substitute the supervisor's
            # credentials. The new worker must authorize the original subscription.
            url = httpx.URL(f"http://{self._upstream_host}:{worker.admin_port}/api/events", query=query or None)
            req = httpx.Request("GET", url, headers=headers, content=body or None)
            response = await self._client.send(req, stream=True, follow_redirects=False, auth=None)
            try:
                media = response.headers.get("content-type", "").split(";")[0].strip().lower()
                is_feed = (response.status_code == 200 and media == "text/event-stream"
                           and response.headers.get("content-encoding", "identity") == "identity")
                if started and not is_feed:
                    return  # fail closed; never splice a denial/error into the feed
                if not started:
                    await send({"type": "http.response.start", "status": response.status_code,
                                "headers": _filter_response_headers(response.headers.raw)})
                    started = True
                if not is_feed:
                    async for chunk in response.aiter_raw():
                        await send({"type": "http.response.body", "body": chunk, "more_body": True})
                    return

                # Forward one complete SSE frame at a time. Do not join fragments
                # across workers or re-emit the route's retry/hello preamble.
                pending = bytearray()
                cursor = 0
                async for chunk in response.aiter_raw():
                    if not chunk:
                        continue
                    prev_len = len(pending)
                    pending.extend(chunk)
                    scan_pos = max(cursor, prev_len - 3)
                    while match := _SSE_FRAME_DELIMITER.search(pending, scan_pos):
                        end = match.end()
                        frame = bytes(pending[cursor:end])
                        cursor = end
                        scan_pos = end
                        first = frame.partition(b"\n")[0].rstrip(b"\r")
                        hello = first == b"event: hello"
                        if not (greeted and (hello or first.startswith(b"retry:"))):
                            await send({"type": "http.response.body", "body": frame, "more_body": True})
                            greeted |= hello
                    if cursor == len(pending):
                        pending.clear()
                        cursor = 0
                    elif cursor > 0:
                        del pending[:cursor]
                        cursor = 0
            finally:
                await response.aclose()

        disconnect = asyncio.create_task(disconnected())
        try:
            while (worker := current()) is not None and not worker.retired.is_set():
                stream = asyncio.create_task(pump(worker))
                retired = asyncio.create_task(worker.retired.wait())
                try:
                    done, _ = await asyncio.wait((disconnect, stream, retired), return_when=asyncio.FIRST_COMPLETED)
                    if disconnect in done:
                        return
                    if stream in done:
                        await stream
                        break  # EOF is not permission to reconnect
                except httpx.HTTPError:
                    if not started:
                        await _send_json(send, 502, {"detail": "upstream worker connection failed"})
                        return
                    break
                finally:
                    stream.cancel()
                    retired.cancel()
                    await asyncio.gather(stream, retired, return_exceptions=True)
            if started:
                await send({"type": "http.response.body", "body": b"", "more_body": False})
            else:
                await _send_json(send, 503, {"detail": "worker unavailable"})
        finally:
            disconnect.cancel()
            await asyncio.gather(disconnect, return_exceptions=True)

    async def fetch_buffered(
        self,
        method: str,
        target_suffix: str,
        headers: Sequence[tuple[bytes, bytes]],
        content: bytes | None = None,
    ) -> tuple[httpx.Response | None, tuple[int, dict[str, Any]] | None]:
        """Forward a single request to the active worker without substituting auth."""
        last_exc: Exception | None = None
        for attempt in range(2):
            port = self._get_port()
            if port is None:
                return None, (503, {"detail": "worker unavailable"})
            url = f"http://{self._upstream_host}:{port}{target_suffix}"
            req = self._client.build_request(method, url, headers=headers, content=content)
            try:
                resp = await self._client.send(req, follow_redirects=False, auth=None)
                return resp, None
            except (httpx.TransportError, OSError) as exc:
                last_exc = exc
                if attempt == 0 and (
                    self._get_port() != port
                    or (
                        method.upper() in ("GET", "HEAD", "OPTIONS")
                        and isinstance(exc, (httpx.ReadError, httpx.RemoteProtocolError))
                    )
                ):
                    continue
                return None, (502, {"detail": "upstream worker connection failed", "error": str(exc)})
        return None, (502, {"detail": "upstream worker unavailable", "error": str(last_exc)})

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
            return
        if scope["type"] != "http":
            return

        method = scope.get("method", "GET")
        raw_path = scope.get("raw_path")
        path = raw_path.decode("latin-1") if isinstance(raw_path, (bytes, bytearray)) else (scope.get("path") or "/")
        query_bytes = scope.get("query_string") or b""
        query = query_bytes.decode("latin-1") if isinstance(query_bytes, (bytes, bytearray)) else str(query_bytes)
        target_suffix = f"{path}?{query}" if query else path
        headers = _filter_request_headers(scope.get("headers") or [])
        body = await _read_request_body(receive)

        # Retry once if the upstream port rotated mid-connect (blue-green cutover).
        last_exc: Exception | None = None
        for attempt in range(2):
            port = self._get_port()
            if port is None:
                await _send_json(send, 503, {"detail": "worker unavailable"})
                return
            url = f"http://{self._upstream_host}:{port}{target_suffix}"
            req = self._client.build_request(
                method,
                url,
                headers=headers,
                content=body if body else None,
            )
            try:
                upstream_resp = await self._client.send(req, stream=True)
            except (httpx.TransportError, OSError) as exc:
                last_exc = exc
                if attempt == 0 and (self._get_port() != port or (method.upper() in ("GET", "HEAD", "OPTIONS") and isinstance(exc, (httpx.ReadError, httpx.RemoteProtocolError)))):
                    continue
                await _send_json(send, 502, {"detail": "upstream worker connection failed", "error": str(exc)})
                return

            try:
                resp_headers = _filter_response_headers(upstream_resp.headers.raw)
                await send({
                    "type": "http.response.start",
                    "status": upstream_resp.status_code,
                    "headers": resp_headers,
                })
                async for chunk in upstream_resp.aiter_raw():
                    if chunk:
                        await send({
                            "type": "http.response.body",
                            "body": chunk,
                            "more_body": True,
                        })
                await send({"type": "http.response.body", "body": b"", "more_body": False})
                return
            except asyncio.CancelledError:
                raise
            except (httpx.HTTPError, OSError):
                logger.debug("上游响应流中断: %s %s", method, path, exc_info=True)
                try:
                    await send({"type": "http.response.body", "body": b"", "more_body": False})
                except Exception:  # noqa: BLE001, S110
                    pass
                return
            finally:
                await upstream_resp.aclose()

        await _send_json(send, 502, {"detail": "upstream worker unavailable", "error": str(last_exc)})


# ---------------------------------------------------------------------------
# Worker environment & subprocess helpers
# ---------------------------------------------------------------------------
def build_worker_env(settings: Settings, *, tunnel_status: str = "offline") -> dict[str, str]:
    """Build subprocess env pinning admin_token and all runtime settings."""
    env = dict(os.environ)
    env.update({
        "PUBLIC_BASE_URL": settings.public_base_url,
        "TUNNEL_PROVIDER": settings.tunnel_provider,
        "PUBLIC_PORT": str(settings.public_port),
        "ADMIN_PORT": str(settings.admin_port),
        "OWNER_APPROVAL_PASSWORD": settings.approval_password,
        "OAUTH_SIGNING_SECRET": settings.signing_secret,
        "APPROVAL_PIN": settings.approval_pin_value,
        "ADMIN_TOKEN": settings.admin_token_value,
        "DEFAULT_WORKSPACES": ";".join(settings.default_workspaces),
        "APPROVAL_TIMEOUT_SECONDS": str(settings.approval_timeout_seconds),
        "PROPOSAL_TTL_SECONDS": str(settings.proposal_ttl_seconds),
        "REPLAY_GRACE_SECONDS": str(settings.replay_grace_seconds),
        "ALLOW_SELF_EDIT": "true" if settings.allow_self_edit else "false",
        "DATA_DIR": str(settings.data_dir),
        "LOG_DIR": str(settings.log_dir),
        "TUNNEL_STATUS": tunnel_status,
        "PYTHONUTF8": "1",
    })
    if settings.static_client_id:
        env["STATIC_CLIENT_ID"] = settings.static_client_id
    if settings.static_client_secret_value:
        env["STATIC_CLIENT_SECRET"] = settings.static_client_secret_value
    if settings.static_client_redirect_uris:
        env["STATIC_CLIENT_REDIRECT_URIS"] = ";".join(settings.static_client_redirect_uris)
    return env


def default_worker_command(ready_file: Path, *, log_level: str = "info") -> list[str]:
    return [
        sys.executable,
        "-m",
        "src.main_server",
        "--worker",
        "--no-env",
        "--public-port",
        "0",
        "--admin-port",
        "0",
        "--ready-file",
        str(ready_file),
        "--log-level",
        log_level,
    ]


_WORKER_LOG_RE = re.compile(
    r"^(?P<ts>\d{2}:\d{2}:\d{2})\s+(?P<level>DEBUG|INFO|WARNING|ERROR|CRITICAL)\s+(?P<name>[^:]+):\s*(?P<msg>.*)$"
)
_WORKER_LEVELS: dict[str, int] = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}


def _forward_worker_line(label: str, line: str, current_level: int) -> int:
    """Forward a Worker stdout/stderr line to the parent logger at an appropriate level.

    Access logs from ``src.server`` (``[public]`` / ``[admin]``) are already
    emitted by the parent reverse proxy, so they stay at DEBUG to avoid
    duplicating every polled request in ``desktop.log``.  All other Worker logs
    (OAuth, security, errors, tracebacks) are preserved at their native level.
    """
    match = _WORKER_LOG_RE.match(line)
    if match:
        level_num = _WORKER_LEVELS[match.group("level")]
        logger_name = match.group("name").strip()
        msg = match.group("msg")
        if (
            logger_name == "src.server"
            and level_num == logging.INFO
            and (msg.startswith("[public] ") or msg.startswith("[admin] "))
        ):
            logger.debug("[%s] %s", label, line)
        else:
            logger.log(level_num, "[%s] %s: %s", label, logger_name, msg)
        return level_num

    if line.startswith("Traceback (most recent call last):"):
        current_level = logging.ERROR
    if current_level >= logging.WARNING:
        logger.log(current_level, "[%s] %s", label, line)
    elif label.endswith("-err"):
        logger.warning("[%s] %s", label, line)
    else:
        logger.debug("[%s] %s", label, line)
    return current_level


async def _drain_pipe(stream: asyncio.StreamReader | None, sink: deque[str], label: str) -> None:
    if stream is None:
        return
    current_level = logging.INFO
    try:
        while True:
            raw = await stream.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").rstrip()
            if line:
                sink.append(line)
                current_level = _forward_worker_line(label, line, current_level)
    except asyncio.CancelledError:
        raise
    except Exception:  # noqa: BLE001, S110
        pass


# ---------------------------------------------------------------------------
# Optional source-directory watcher (pure stdlib, debounced)
# ---------------------------------------------------------------------------
_WATCHED_SUFFIXES: frozenset[str] = frozenset({".py", ".html", ".css", ".js"})
_IGNORED_WATCH_DIRS: frozenset[str] = frozenset({"__pycache__", ".git", "node_modules"})


class SourceWatcher:
    """Polls Python/HTML source files under ``src/`` and triggers non-forced reload."""

    def __init__(
        self,
        watch_dir: Path,
        on_change: Callable[[], Any],
        *,
        poll_interval: float = 1.0,
        debounce_seconds: float = 0.8,
    ) -> None:
        self.watch_dir = watch_dir
        self._on_change = on_change
        self.poll_interval = poll_interval
        self.debounce_seconds = debounce_seconds
        self._task: asyncio.Task[Any] | None = None
        self._stop = asyncio.Event()

    def _snapshot(self) -> dict[str, int]:
        mtimes: dict[str, int] = {}
        stack: list[str] = [os.fspath(self.watch_dir)]
        while stack:
            current_dir = stack.pop()
            try:
                with os.scandir(current_dir) as entries:
                    for entry in entries:
                        name = entry.name
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                if name not in _IGNORED_WATCH_DIRS:
                                    stack.append(entry.path)
                                continue
                            _, ext = os.path.splitext(name)
                            if ext.lower() not in _WATCHED_SUFFIXES:
                                continue
                            mtimes[entry.path] = entry.stat().st_mtime_ns
                        except OSError:
                            continue
            except OSError:
                continue
        return mtimes

    def start(self) -> None:
        if self._task is None:
            self._stop.clear()
            self._task = asyncio.create_task(self._loop(), name="hot-reload-watcher")

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _loop(self) -> None:
        baseline = await asyncio.to_thread(self._snapshot)
        pending_since: float | None = None
        while not self._stop.is_set():
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.poll_interval)
                break
            except asyncio.TimeoutError:
                pass
            current = await asyncio.to_thread(self._snapshot)
            if self._stop.is_set():
                break
            if current != baseline:
                baseline = current
                pending_since = time.monotonic()
            elif pending_since is not None and (time.monotonic() - pending_since) >= self.debounce_seconds:
                pending_since = None
                logger.info("检测到源码变更，触发自动热更新")
                try:
                    result = self._on_change()
                    if asyncio.iscoroutine(result):
                        await result
                except Exception:  # noqa: BLE001
                    logger.exception("自动热更新触发失败")


# ---------------------------------------------------------------------------
# Blue-green Worker supervisor
# ---------------------------------------------------------------------------
class SupervisorRuntime:
    """Manages resident reverse proxy ports + blue-green Worker subprocesses."""

    def __init__(
        self,
        settings: Settings,
        store: StateStore,
        tunnel: TunnelController,
        *,
        focus: Callable[[], bool] | None = None,
        bootstrap_store: AdminBootstrapStore | None = None,
        public_bind_port: int | None = None,
        admin_bind_port: int | None = None,
        watch_sources: bool = False,
        watch_dir: Path | None = None,
        worker_cmd_builder: Callable[[Path], list[str]] | None = None,
        worker_cwd: Path | None = None,
        startup_timeout: float = 25.0,
        drain_timeout: float = 10.0,
        log_level: str = "info",
    ) -> None:
        self.settings = settings
        self.store = store
        self.tunnel = tunnel
        self._focus = focus
        self._bootstrap_store = bootstrap_store or AdminBootstrapStore()
        self._public_bind_port = public_bind_port
        self._admin_bind_port = admin_bind_port
        self._watch_sources = watch_sources and not is_frozen()
        self._watch_dir = watch_dir or (project_root() / "src")
        self._worker_cmd_builder = worker_cmd_builder
        self._worker_cwd = worker_cwd or project_root()
        self.startup_timeout = startup_timeout
        self.drain_timeout = drain_timeout
        self.log_level = log_level

        self._active: WorkerHandle | None = None
        self._generation = 0
        self._reload_count = 0
        self._last_reload: dict[str, Any] | None = None
        self._reload_lock = asyncio.Lock()
        self._draining: set[asyncio.Task[Any]] = set()
        self._control_client: httpx.AsyncClient | None = None
        self._public_proxy: AsyncReverseProxy | None = None
        self._admin_proxy: AsyncReverseProxy | None = None
        self.server: DualPortServer | None = None
        self._watcher: SourceWatcher | None = None

    @property
    def active_worker(self) -> WorkerHandle | None:
        return self._active

    @property
    def actual_public_port(self) -> int:
        return self.server.actual_public_port if self.server is not None else self.settings.public_port

    @property
    def actual_admin_port(self) -> int:
        return self.server.actual_admin_port if self.server is not None else self.settings.admin_port

    def _get_public_port(self) -> int | None:
        return self._active.public_port if self._active is not None else None

    def _get_admin_port(self) -> int | None:
        return self._active.admin_port if self._active is not None else None

    def reload_status(self) -> dict[str, Any]:
        return {
            "mode": "supervisor",
            "generation": self._generation,
            "reload_count": self._reload_count,
            "watch_sources": self._watch_sources,
            "worker": self._active.public_view() if self._active is not None else None,
            "last_reload": self._last_reload,
        }

    # -- lifecycle ---------------------------------------------------------
    async def start(self) -> None:
        self._control_client = httpx.AsyncClient(
            trust_env=False,
            timeout=httpx.Timeout(connect=5.0, read=15.0, write=10.0, pool=5.0),
        )
        self._public_proxy = AsyncReverseProxy(self._get_public_port, upstream_host=self.settings.host)
        self._admin_proxy = AsyncReverseProxy(self._get_admin_port, upstream_host=self.settings.host)

        # Start generation-1 worker before opening the public/admin proxy ports.
        worker = await self._spawn_and_verify_worker(generation=1)
        self._active = worker
        self._generation = 1

        public_app = AccessLogMiddleware(self._public_proxy, label="proxy-public")
        admin_router = self._build_admin_router(self._admin_proxy)
        admin_app = AccessLogMiddleware(AdminHostGuard(admin_router, self.settings), label="proxy-admin")

        self.server = DualPortServer(
            self.settings,
            self.store,
            public_app,
            admin_app,
            public_bind_port=self._public_bind_port,
            admin_bind_port=self._admin_bind_port,
        )
        await self.server.start()

        if self._watch_sources:
            self._watcher = SourceWatcher(self._watch_dir, lambda: self.reload(force=False))
            self._watcher.start()

        logger.info(
            "热更新代理已就绪 | public=:%s admin=:%s -> worker pid=%s (:%s / :%s)",
            self.actual_public_port,
            self.actual_admin_port,
            worker.pid,
            worker.public_port,
            worker.admin_port,
        )

    async def shutdown(self) -> None:
        if self._watcher is not None:
            await self._watcher.stop()
            self._watcher = None
        if self._active is not None:
            self._active.retired.set()
        if self.server is not None:
            await self.server.stop()
            self.server = None
        if self._active is not None:
            active = self._active
            self._active = None
            await self._drain_worker(active, reason="shutdown")
        if self._draining:
            await asyncio.gather(*list(self._draining), return_exceptions=True)
            self._draining.clear()
        if self._public_proxy is not None:
            await self._public_proxy.aclose()
            self._public_proxy = None
        if self._admin_proxy is not None:
            await self._admin_proxy.aclose()
            self._admin_proxy = None
        if self._control_client is not None:
            await self._control_client.aclose()
            self._control_client = None

    # -- parent-owned admin routes -----------------------------------------
    def _build_admin_router(self, proxy: AsyncReverseProxy) -> Any:
        supervisor = self

        async def _router(scope: dict[str, Any], receive: Any, send: Any) -> None:
            if scope["type"] != "http":
                await proxy(scope, receive, send)
                return
            path = scope.get("path") or ""
            method = (scope.get("method") or "GET").upper()

            if path == "/ui/bootstrap" and method == "GET":
                query_raw = (scope.get("query_string") or b"").decode("latin-1")
                code = (parse_qs(query_raw, keep_blank_values=False).get("code") or [""])[0]
                accept = ""
                for raw_k, raw_v in scope.get("headers") or ():
                    if raw_k.lower() == b"accept":
                        accept = raw_v.decode("latin-1").lower()
                        break
                accept_json = "application/json" in accept and "text/html" not in accept
                response = handle_bootstrap_exchange(
                    supervisor.settings,
                    supervisor._bootstrap_store,
                    code,
                    accept_json=accept_json,
                )
                await response(scope, receive, send)
                return
            if path == "/api/dashboard" and method == "GET":
                await supervisor._handle_dashboard(proxy, scope, receive, send)
                return
            if path == "/api/events" and method == "GET":
                await proxy.follow_admin_events(lambda: supervisor.active_worker, scope, receive, send)
                return
            if path == "/api/tunnel" and method == "GET":
                await _send_json(send, 200, {"tunnel": supervisor.tunnel.snapshot()})
                return
            if path == "/api/tunnel/start" and method == "POST":
                try:
                    state = await supervisor.tunnel.start()
                except Exception as exc:  # noqa: BLE001
                    logger.exception("启动隧道失败")
                    await _send_json(send, 500, {"detail": "启动隧道失败: " + str(exc)})
                    return
                await supervisor.sync_tunnel_status(supervisor.store.tunnel_status)
                await _send_json(send, 200, {"tunnel": state})
                return
            if path == "/api/tunnel/stop" and method == "POST":
                try:
                    state = await supervisor.tunnel.stop()
                except Exception as exc:  # noqa: BLE001
                    logger.exception("关闭隧道失败")
                    await _send_json(send, 500, {"detail": "关闭隧道失败: " + str(exc)})
                    return
                await supervisor.sync_tunnel_status(supervisor.store.tunnel_status)
                await _send_json(send, 200, {"tunnel": state})
                return
            if path == "/api/focus" and method == "POST":
                ok = bool(supervisor._focus()) if supervisor._focus else False
                await _send_json(send, 200, {"ok": ok})
                return
            if path == "/api/reload/status" and method == "GET":
                await _send_json(send, 200, supervisor.reload_status())
                return
            if path == "/api/reload" and method == "POST":
                raw = await _read_request_body(receive)
                payload: dict[str, Any] = {}
                if raw.strip():
                    try:
                        parsed = json.loads(raw.decode("utf-8"))
                        if isinstance(parsed, dict):
                            payload = parsed
                    except Exception:  # noqa: BLE001
                        await _send_json(send, 400, {"detail": "请求体必须是 JSON 对象"})
                        return
                result = await supervisor.reload(
                    git_pull=bool(payload.get("git_pull", False)),
                    force=bool(payload.get("force", False)),
                )
                status = 200 if result.get("ok") else (409 if result.get("blocked") else 502)
                await _send_json(send, status, result)
                return

            await proxy(scope, receive, send)

        return _router

    async def _handle_dashboard(
        self,
        proxy: AsyncReverseProxy,
        scope: dict[str, Any],
        receive: Any,
        send: Any,
    ) -> None:
        raw_path = scope.get("raw_path")
        path = (
            raw_path.decode("latin-1")
            if isinstance(raw_path, (bytes, bytearray))
            else (scope.get("path") or "/api/dashboard")
        )
        query_bytes = scope.get("query_string") or b""
        query = query_bytes.decode("latin-1") if isinstance(query_bytes, (bytes, bytearray)) else str(query_bytes)
        target_suffix = f"{path}?{query}" if query else path
        headers = _filter_request_headers(scope.get("headers") or [])
        await _read_request_body(receive)

        upstream_resp, error = await proxy.fetch_buffered("GET", target_suffix, headers)
        if error is not None or upstream_resp is None:
            status, err_payload = error or (502, {"detail": "upstream worker unavailable"})
            await _send_json(send, status, err_payload)
            return

        async def _send_verbatim(resp: httpx.Response) -> None:
            body = resp.content
            resp_headers = [
                (k, v)
                for k, v in _filter_response_headers(resp.headers.raw)
                if k.lower() not in {b"content-length", b"content-encoding"}
            ]
            if not any(k.lower() == b"cache-control" for k, _ in resp_headers):
                resp_headers.append((b"cache-control", b"no-store"))
            resp_headers.append((b"content-length", str(len(body)).encode()))
            await send({
                "type": "http.response.start",
                "status": resp.status_code,
                "headers": resp_headers,
            })
            await send({"type": "http.response.body", "body": body, "more_body": False})

        if upstream_resp.status_code != 200:
            await _send_verbatim(upstream_resp)
            return

        try:
            payload = upstream_resp.json()
        except Exception:  # noqa: BLE001
            await _send_verbatim(upstream_resp)
            return

        if not isinstance(payload, dict):
            await _send_verbatim(upstream_resp)
            return

        if "tunnel" in payload:
            payload["tunnel"] = self.tunnel.snapshot()
        payload["reload"] = self.reload_status()
        await _send_json(send, 200, payload)

    async def sync_tunnel_status(self, status: str) -> None:
        """Push parent tunnel status to the active Worker so /health and /api/state match."""
        worker = self._active
        if worker is None or self._control_client is None:
            return
        try:
            await self._control_client.post(
                f"http://{self.settings.host}:{worker.admin_port}/_internal/tunnel-status",
                headers={"X-Admin-Token": self.settings.admin_token_value},
                json={"status": status},
            )
        except Exception:  # noqa: BLE001 - best effort
            logger.debug("同步隧道状态到 Worker 失败", exc_info=True)

    # -- blue-green reload -------------------------------------------------
    async def reload(self, *, git_pull: bool = False, force: bool = False) -> dict[str, Any]:
        async with self._reload_lock:
            started = time.perf_counter()
            old = self._active

            # 1. Pre-flight check for active background tasks / pending approvals
            if old is not None and not force:
                status = await self._query_worker_status(old)
                active_tasks = int(status.get("active_tasks", 0))
                pending_approvals = int(status.get("pending_approvals", 0))
                if active_tasks > 0 or pending_approvals > 0:
                    result = {
                        "ok": False,
                        "blocked": True,
                        "rolled_back": False,
                        "active_tasks": active_tasks,
                        "pending_approvals": pending_approvals,
                        "generation": old.generation,
                        "pid": old.pid,
                        "detail": (
                            f"存在 {active_tasks} 个活跃后台任务、{pending_approvals} 个待确认提案；"
                            "为避免中断，本次热更新已阻止（传入 force=true 可强制切流）"
                        ),
                        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    }
                    self._last_reload = dict(result)
                    return result

            # 2. Optional git pull before spawning the green worker
            if git_pull:
                ok_pull, pull_msg = await self._run_git_pull()
                if not ok_pull:
                    result = {
                        "ok": False,
                        "blocked": False,
                        "rolled_back": True,
                        "stage": "git_pull",
                        "generation": old.generation if old else 0,
                        "pid": old.pid if old else None,
                        "error": pull_msg,
                        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    }
                    self._last_reload = dict(result)
                    return result

            # 3. Spawn & health-check green worker (rollback automatically on failure)
            next_gen = self._generation + 1
            try:
                new_worker = await self._spawn_and_verify_worker(generation=next_gen)
            except Exception as exc:  # noqa: BLE001
                logger.error("热更新启动新 Worker 失败，已回滚保持旧 Worker (pid=%s) 在线: %s", old.pid if old else None, exc)
                result = {
                    "ok": False,
                    "blocked": False,
                    "rolled_back": True,
                    "stage": "spawn_worker",
                    "generation": old.generation if old else 0,
                    "pid": old.pid if old else None,
                    "error": str(exc),
                    "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                }
                self._last_reload = dict(result)
                return result

            # 4. Atomic upstream switch
            self._active = new_worker
            if old is not None:
                old.retired.set()
            self._generation = next_gen
            self._reload_count += 1

            # 5. Detect MCP tool schema changes & notify
            schema_changed = bool(old is not None and old.tools_schema_hash != new_worker.tools_schema_hash)
            notified_sessions = 0
            if schema_changed:
                notified_sessions = await self._notify_tools_changed(new_worker)

            # 6. Gracefully drain the old worker without blocking the cutover
            if old is not None:
                task = asyncio.create_task(self._drain_worker(old, reason="reload"), name=f"drain-gen-{old.generation}")
                self._draining.add(task)
                task.add_done_callback(self._draining.discard)

            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 1)
            result = {
                "ok": True,
                "blocked": False,
                "rolled_back": False,
                "generation": new_worker.generation,
                "pid": new_worker.pid,
                "previous_pid": old.pid if old else None,
                "public_port": new_worker.public_port,
                "admin_port": new_worker.admin_port,
                "schema_changed": schema_changed,
                "notified_sessions": notified_sessions,
                "elapsed_ms": elapsed_ms,
                "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            self._last_reload = dict(result)
            logger.info(
                "热更新切流完成: gen %s -> %s | pid %s -> %s | schema_changed=%s (%.1fms)",
                old.generation if old else 0,
                new_worker.generation,
                old.pid if old else None,
                new_worker.pid,
                schema_changed,
                elapsed_ms,
            )
            return result

    # -- internal worker control helpers -----------------------------------
    async def _run_git_pull(self) -> tuple[bool, str]:
        proc = await asyncio.create_subprocess_exec(
            "git",
            "pull",
            "--ff-only",
            cwd=str(self._worker_cwd),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            **hidden_subprocess_kwargs(),
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=60.0)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return False, "git pull 超时"
        if proc.returncode != 0:
            msg = (stderr or stdout).decode("utf-8", errors="replace").strip()
            return False, msg or f"git pull 退出码 {proc.returncode}"
        return True, stdout.decode("utf-8", errors="replace").strip()

    async def _query_worker_status(self, worker: WorkerHandle) -> dict[str, Any]:
        if self._control_client is None:
            return {}
        try:
            resp = await self._control_client.get(
                f"http://{self.settings.host}:{worker.admin_port}/_internal/status",
                headers={"X-Admin-Token": self.settings.admin_token_value},
            )
            if resp.status_code == 200:
                return resp.json()
        except Exception:  # noqa: BLE001
            logger.debug("查询旧 Worker 状态失败", exc_info=True)
        return {}

    async def _notify_tools_changed(self, worker: WorkerHandle) -> int:
        if self._control_client is None:
            return 0
        try:
            resp = await self._control_client.post(
                f"http://{self.settings.host}:{worker.admin_port}/_internal/notify-tools-changed",
                headers={"X-Admin-Token": self.settings.admin_token_value},
            )
            if resp.status_code == 200:
                return int(resp.json().get("notified", 0))
        except Exception:  # noqa: BLE001
            logger.debug("通知 Worker 广播 tools/list_changed 失败", exc_info=True)
        return 0

    async def _spawn_and_verify_worker(self, *, generation: int) -> WorkerHandle:
        tmp_fd, tmp_name = tempfile.mkstemp(prefix=f"gpc-worker-g{generation}-", suffix=".json")
        os.close(tmp_fd)
        ready_file = Path(tmp_name)
        try:
            ready_file.unlink(missing_ok=True)
        except OSError:
            pass

        cmd = (
            self._worker_cmd_builder(ready_file)
            if self._worker_cmd_builder is not None
            else default_worker_command(ready_file, log_level=self.log_level)
        )
        env = build_worker_env(self.settings, tunnel_status=self.store.tunnel_status)
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(self._worker_cwd),
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            **hidden_subprocess_kwargs(),
        )
        stderr_lines: deque[str] = deque(maxlen=80)
        drain_tasks = [
            asyncio.create_task(_drain_pipe(proc.stdout, stderr_lines, f"worker-g{generation}-out")),
            asyncio.create_task(_drain_pipe(proc.stderr, stderr_lines, f"worker-g{generation}-err")),
        ]

        try:
            meta = await self._wait_ready_file(proc, ready_file, stderr_lines)
            pub_port = int(meta["public_port"])
            adm_port = int(meta["admin_port"])
            await self._wait_health_ready(proc, pub_port, adm_port, stderr_lines)
            return WorkerHandle(
                generation=generation,
                pid=int(meta.get("pid") or proc.pid or 0),
                public_port=pub_port,
                admin_port=adm_port,
                tools_schema_hash=str(meta.get("tools_schema_hash") or ""),
                started_at=str(meta.get("started_at") or datetime.now(timezone.utc).isoformat(timespec="seconds")),
                process=proc,
                stderr_lines=stderr_lines,
                drain_tasks=drain_tasks,
            )
        except Exception:
            await self._terminate_process(proc, drain_tasks)
            raise
        finally:
            try:
                ready_file.unlink(missing_ok=True)
            except OSError:
                pass

    async def _wait_ready_file(
        self,
        proc: asyncio.subprocess.Process,
        ready_file: Path,
        stderr_lines: deque[str],
    ) -> dict[str, Any]:
        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if proc.returncode is not None:
                await asyncio.sleep(0.05)
                tail = "\n".join(list(stderr_lines)[-15:])
                raise RuntimeError(f"新 Worker 提前退出 (code={proc.returncode}): {tail}")
            if ready_file.exists():
                try:
                    raw = ready_file.read_text(encoding="utf-8").strip()
                    if raw:
                        data = json.loads(raw)
                        if isinstance(data, dict) and data.get("public_port") and data.get("admin_port"):
                            return data
                except (OSError, json.JSONDecodeError):
                    pass
            await asyncio.sleep(0.05)
        tail = "\n".join(list(stderr_lines)[-15:])
        raise TimeoutError(f"等待新 Worker 就绪超时 ({self.startup_timeout}s): {tail}")

    async def _wait_health_ready(
        self,
        proc: asyncio.subprocess.Process,
        public_port: int,
        admin_port: int,
        stderr_lines: deque[str],
    ) -> None:
        if self._control_client is None:
            raise RuntimeError("control client not initialized")
        deadline = time.monotonic() + self.startup_timeout
        pub_url = f"http://{self.settings.host}:{public_port}/health"
        adm_url = f"http://{self.settings.host}:{admin_port}/api/ping"
        while time.monotonic() < deadline:
            if proc.returncode is not None:
                await asyncio.sleep(0.05)
                tail = "\n".join(list(stderr_lines)[-15:])
                raise RuntimeError(f"新 Worker 健康检查期间退出 (code={proc.returncode}): {tail}")
            try:
                r1 = await self._control_client.get(pub_url)
                r2 = await self._control_client.get(adm_url)
                if r1.status_code == 200 and r2.status_code == 200:
                    return
            except (httpx.HTTPError, OSError):
                pass
            await asyncio.sleep(0.08)
        tail = "\n".join(list(stderr_lines)[-15:])
        raise TimeoutError(f"新 Worker /health 健康检查超时: {tail}")

    async def _drain_worker(self, worker: WorkerHandle, *, reason: str) -> None:
        proc = worker.process
        if proc is None:
            return
        if proc.returncode is None and self._control_client is not None:
            try:
                await self._control_client.post(
                    f"http://{self.settings.host}:{worker.admin_port}/_internal/shutdown",
                    headers={"X-Admin-Token": self.settings.admin_token_value},
                    json={"reason": reason},
                    timeout=3.0,
                )
            except Exception:  # noqa: BLE001, S110
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=self.drain_timeout)
            except asyncio.TimeoutError:
                logger.warning("旧 Worker (pid=%s) 排空超时，强制终止", worker.pid)
        await self._terminate_process(proc, worker.drain_tasks)

    @staticmethod
    async def _terminate_process(
        proc: asyncio.subprocess.Process,
        drain_tasks: Sequence[asyncio.Task[Any]],
    ) -> None:
        if proc.returncode is None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except (ProcessLookupError, OSError):
                pass
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                    await asyncio.wait_for(proc.wait(), timeout=3.0)
                except (ProcessLookupError, OSError, asyncio.TimeoutError):
                    pass
        for task in drain_tasks:
            if not task.done():
                task.cancel()
        if drain_tasks:
            await asyncio.gather(*drain_tasks, return_exceptions=True)
