"""Dual-port Uvicorn entry point.

Port 18765 (public)  : /health, OAuth 2.1 discovery + approval page, /mcp
Port 18766 (admin)   : /ui desktop panel, /api/* management endpoints, SSE

The two ASGI apps run inside a single event loop and never share a port.
The admin app additionally rejects any Host/Origin that is not loopback.
In ``--worker`` mode the process can bind to ephemeral loopback ports
(``--public-port 0 --admin-port 0``), report them via ``--ready-file``, and
expose ``/_internal/*`` endpoints for zero-downtime blue-green reloads.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import hmac
import json
import logging
import os
import secrets
import signal
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import BaseRoute, Route

from .config import TOOL_NAMES, Settings, StateStore, load_settings, resource_path
from .oauth.middleware import BearerAuthGate

logger = logging.getLogger("src.server")


# ---------------------------------------------------------------------------
# Pure ASGI helpers (never use BaseHTTPMiddleware: it buffers SSE streams)
# ---------------------------------------------------------------------------
async def _send_json(send: Any, status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [
            (b"content-type", b"application/json; charset=utf-8"),
            (b"content-length", str(len(body)).encode()),
            (b"cache-control", b"no-store"),
            (b"x-content-type-options", b"nosniff"),
        ],
    })
    await send({"type": "http.response.body", "body": body})


_QUIET_ADMIN_POLL_PATHS: frozenset[str] = frozenset({
    "/api/audit",
    "/api/leases",
    "/api/ping",
    "/api/reload/status",
    "/api/system",
    "/api/tasks",
    "/api/tunnel",
    "/api/undo",
})


class AccessLogMiddleware:
    """Minimal pure-ASGI access log (works for SSE; logs at stream end)."""

    def __init__(
        self,
        app: Any,
        *,
        label: str,
        quiet_get_paths: Sequence[str] | frozenset[str] | None = None,
    ) -> None:
        self.app = app
        self.label = label
        if quiet_get_paths is None:
            self.quiet_get_paths = _QUIET_ADMIN_POLL_PATHS if label in {"admin", "proxy-admin"} else frozenset()
        else:
            self.quiet_get_paths = frozenset(quiet_get_paths)

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = time.perf_counter()
        status_code = 500

        async def _send(message: dict) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, _send)
        finally:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            client = scope.get("client") or ("-", 0)
            method = scope.get("method", "?")
            path = scope.get("path", "?")
            log_level = (
                logging.DEBUG
                if method == "GET" and status_code == 200 and path in self.quiet_get_paths
                else logging.INFO
            )
            logger.log(
                log_level,
                "[%s] %s %s -> %s (%.1fms) %s",
                self.label,
                method,
                path,
                status_code,
                elapsed_ms,
                client[0],
            )


class AdminHostGuard:
    """Reject requests whose Host/Origin is not loopback (DNS-rebinding guard).

    Port 18766 must never be reachable from a tunnel; this middleware is the
    second line of defence behind the loopback bind.
    """

    def __init__(self, app: Any, settings: Settings, *, extra_ports: Sequence[int] | None = None) -> None:
        self.app = app
        self.allowed_hosts: set[str] = {
            "127.0.0.1",
            "localhost",
            "[::1]",
            "::1",
        }
        self.allowed_origins = set(settings.admin_allowed_origins())
        self.admin_token = settings.admin_token_value
        self.allow_port(settings.admin_port)
        for port in extra_ports or ():
            self.allow_port(port)

    def allow_port(self, port: int) -> None:
        if port <= 0:
            return
        text = str(port)
        self.allowed_hosts.update({
            "127.0.0.1:" + text,
            "localhost:" + text,
            "[::1]:" + text,
            "::1:" + text,
        })

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        hosts: list[str] = []
        origins: list[str] = []
        cookies: list[str] = []
        header_token = ""
        for raw_k, raw_v in scope.get("headers", []):
            key = raw_k.decode("latin-1").lower()
            val = raw_v.decode("latin-1")
            if key == "host":
                hosts.append(val.strip().lower())
            elif key == "origin":
                origins.append(val.strip().lower())
            elif key == "cookie":
                cookies.append(val)
            elif key == "x-admin-token":
                header_token = val.strip()

        if len(hosts) != 1 or hosts[0] not in self.allowed_hosts:
            host_display = hosts[0] if hosts else ""
            logger.warning("拒绝非法/重复 Host: %r (%s)", hosts, scope.get("path"))
            await _send_json(send, 403, {"detail": "forbidden host", "host": host_display})
            return
        if len(origins) > 1 or (len(origins) == 1 and origins[0] and origins[0] not in self.allowed_origins):
            origin_display = origins[0] if origins else ""
            logger.warning("拒绝非法/重复 Origin: %r (%s)", origins, scope.get("path"))
            await _send_json(send, 403, {"detail": "forbidden origin", "origin": origin_display})
            return
        path = scope.get("path") or ""
        if (path.startswith("/api/") or path.startswith("/_internal/")) and path not in {"/api/ping", "/api/focus"}:
            cookie_token = ""
            for part in "; ".join(cookies).split(";"):
                k, _, v = part.strip().partition("=")
                if k == "admin_token":
                    cookie_token = v.strip()
                    break
            candidate = header_token or cookie_token
            if not candidate or not hmac.compare_digest(candidate, self.admin_token):
                await _send_json(send, 401, {"detail": "admin authentication required"})
                return
        await self.app(scope, receive, send)


# ---------------------------------------------------------------------------
# Public app (18765)
# ---------------------------------------------------------------------------
async def _health(request: Request) -> JSONResponse:
    app_state = request.app.state
    settings: Settings = app_state.settings
    store: StateStore = app_state.state_store
    return JSONResponse(settings.public_health(
        emergency_stop=bool(store.get("emergency_stop")),
        tunnel=store.tunnel_status,
    ))


def create_public_app(
    settings: Settings,
    store: StateStore,
    *,
    mcp_app: Starlette | None = None,
    extra_routes: Sequence[Route] | None = None,
    lifespan: Any = None,
    middleware: Sequence[Any] | None = None,
) -> Starlette:
    """Build the app exposed through the public tunnel (18765).

    Only /health, OAuth endpoints and /mcp live here. The desktop panel is
    never mounted on this port, so GET /ui is naturally a 404.
    """
    routes: list[BaseRoute] = [Route("/health", _health, methods=["GET"])]
    if extra_routes:
        routes.extend(list(extra_routes))
    if mcp_app is not None:
        # The SDK app already registers /mcp, /.well-known/* and /authorize,
        # /token, /register, /revoke. Do NOT mount it: mount('...') would turn
        # /mcp into /mcp/mcp.
        routes.extend(list(mcp_app.routes))
        if lifespan is None:
            lifespan = getattr(mcp_app.router, "lifespan_context", None)
    app = Starlette(routes=routes, lifespan=lifespan, middleware=list(middleware) if middleware else None)
    app.state.settings = settings
    app.state.state_store = store
    app.state.started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return app


# ---------------------------------------------------------------------------
# Admin app (18766)
# ---------------------------------------------------------------------------
_UI_HTML_CACHE: tuple[float, str] | None = None


def _load_ui_html() -> str | None:
    global _UI_HTML_CACHE
    index = resource_path("src/desktop/static/index.html")
    if not index.exists():
        return None
    try:
        mtime = index.stat().st_mtime
    except OSError:
        return None
    if _UI_HTML_CACHE is not None and _UI_HTML_CACHE[0] == mtime:
        return _UI_HTML_CACHE[1]
    html_text = index.read_text(encoding="utf-8")
    _UI_HTML_CACHE = (mtime, html_text)
    return html_text


async def _ui(request: Request) -> Response:
    template = _load_ui_html()
    if template is None:
        return HTMLResponse("<h1>控制面板缺失</h1><p>src/desktop/static/index.html</p>", status_code=500)
    nonce = secrets.token_urlsafe(16)
    html = template.replace("<script>", f'<script nonce="{nonce}">', 1)
    response = HTMLResponse(html, headers={
        "Cache-Control": "no-store",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": (
            f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        ),
    })
    settings: Settings = request.app.state.settings
    response.set_cookie(
        "admin_token",
        settings.admin_token_value,
        httponly=True,
        samesite="strict",
        path="/",
    )
    return response


async def _root(request: Request) -> Response:
    return RedirectResponse("/ui", status_code=307)


async def _favicon(request: Request) -> Response:
    return Response(status_code=204)


async def _api_ping(request: Request) -> JSONResponse:
    app_state = request.app.state
    settings: Settings = app_state.settings
    store: StateStore = app_state.state_store
    return JSONResponse({
        "status": "ok",
        "app": "gemini-pc-control",
        "version": settings.version,
        "pid": os.getpid(),
        "started_at": app_state.started_at,
        "public_base_url": settings.public_base_url,
        "mcp_url": settings.mcp_url,
        "tunnel": store.tunnel_status,
        "emergency_stop": bool(store.get("emergency_stop")),
    })


async def _api_state(request: Request) -> JSONResponse:
    app_state = request.app.state
    settings: Settings = app_state.settings
    store: StateStore = app_state.state_store
    shells = {
        "git_bash": Path(r"C:\Program Files\Git\bin\bash.exe").exists(),
        "pwsh": True,
    }
    return JSONResponse({
        "state": store.snapshot(),
        "tunnel": store.tunnel_status,
        "tools": list(TOOL_NAMES),
        "shells": shells,
        "approval_timeout_seconds": settings.approval_timeout_seconds,
        "config": {
            "version": settings.version,
            "public_base_url": settings.public_base_url,
            "mcp_url": settings.mcp_url,
            "tunnel_provider": settings.tunnel_provider,
        },
    })


def create_admin_app(
    settings: Settings,
    store: StateStore,
    *,
    extra_routes: Sequence[Route] | None = None,
) -> Starlette:
    routes: list[Route] = [
        Route("/", _root, methods=["GET"]),
        Route("/ui", _ui, methods=["GET"]),
        Route("/favicon.ico", _favicon, methods=["GET"]),
        Route("/api/ping", _api_ping, methods=["GET"]),
        Route("/api/state", _api_state, methods=["GET"]),
    ]
    if extra_routes:
        routes.extend(list(extra_routes))
    app = Starlette(routes=routes)
    app.state.settings = settings
    app.state.state_store = store
    app.state.started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return app


def create_apps(
    settings: Settings,
    store: StateStore,
    *,
    mcp_app: Starlette | None = None,
    extra_public_routes: Sequence[Route] | None = None,
    extra_admin_routes: Sequence[Route] | None = None,
    public_middleware: Sequence[Any] | None = None,
) -> tuple[Any, Any]:
    """Build (public_app, admin_app), each wrapped in its own middleware chain."""
    public_core = create_public_app(
        settings,
        store,
        mcp_app=mcp_app,
        extra_routes=extra_public_routes,
        middleware=public_middleware,
    )
    public_gated = BearerAuthGate(public_core, metadata_url=settings.protected_resource_url)
    public_app = AccessLogMiddleware(public_gated, label="public")
    admin_core = create_admin_app(settings, store, extra_routes=extra_admin_routes)
    admin_app = AccessLogMiddleware(AdminHostGuard(admin_core, settings), label="admin")
    return public_app, admin_app


# ---------------------------------------------------------------------------
# Dual-port server lifecycle
# ---------------------------------------------------------------------------
def _bind_loopback_socket(host: str, port: int) -> socket.socket:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    if sys.platform != "win32":
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((host, port))
        sock.listen(128)
        sock.setblocking(False)
        return sock
    except OSError:
        sock.close()
        raise


def _find_admin_guard(app: Any) -> AdminHostGuard | None:
    cur = app
    for _ in range(6):
        if isinstance(cur, AdminHostGuard):
            return cur
        nxt = getattr(cur, "app", None)
        if nxt is None or nxt is cur:
            break
        cur = nxt
    return None


class DualPortServer:
    """Run both Uvicorn servers in one event loop and stop them together."""

    def __init__(
        self,
        settings: Settings,
        store: StateStore,
        public_app: Any,
        admin_app: Any,
        *,
        public_bind_port: int | None = None,
        admin_bind_port: int | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self._public_bind_port = settings.public_port if public_bind_port is None else int(public_bind_port)
        self._admin_bind_port = settings.admin_port if admin_bind_port is None else int(admin_bind_port)
        self.actual_public_port: int = self._public_bind_port
        self.actual_admin_port: int = self._admin_bind_port
        self._public_app = public_app
        self._admin_app = admin_app
        self._public = self._server(public_app, self._public_bind_port, host=settings.host)
        self._admin = self._server(admin_app, self._admin_bind_port, host=settings.host)
        self._sockets: list[socket.socket] = []
        self._tasks: list[asyncio.Task[Any]] = []
        self._stopped = False

    @staticmethod
    def _server(app: Any, port: int, *, host: str = "127.0.0.1") -> uvicorn.Server:
        config = uvicorn.Config(
            app,
            host=host,
            port=port,
            log_config=None,
            log_level="info",
            access_log=False,
            timeout_graceful_shutdown=5,
            server_header=False,
        )
        return uvicorn.Server(config)

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        store: StateStore,
        *,
        mcp_app: Starlette | None = None,
        extra_public_routes: Sequence[Route] | None = None,
        extra_admin_routes: Sequence[Route] | None = None,
        public_middleware: Sequence[Any] | None = None,
        public_bind_port: int | None = None,
        admin_bind_port: int | None = None,
    ) -> "DualPortServer":
        public_app, admin_app = create_apps(
            settings,
            store,
            mcp_app=mcp_app,
            extra_public_routes=extra_public_routes,
            extra_admin_routes=extra_admin_routes,
            public_middleware=public_middleware,
        )
        return cls(
            settings,
            store,
            public_app,
            admin_app,
            public_bind_port=public_bind_port,
            admin_bind_port=admin_bind_port,
        )

    @property
    def tasks(self) -> list[asyncio.Task[Any]]:
        return self._tasks

    async def start(self, timeout: float = 20.0) -> None:
        if self._tasks:
            return
        pub_sock = _bind_loopback_socket(self.settings.host, self._public_bind_port)
        try:
            adm_sock = _bind_loopback_socket(self.settings.host, self._admin_bind_port)
        except OSError:
            pub_sock.close()
            raise
        self._sockets = [pub_sock, adm_sock]
        self.actual_public_port = int(pub_sock.getsockname()[1])
        self.actual_admin_port = int(adm_sock.getsockname()[1])
        guard = _find_admin_guard(self._admin_app)
        if guard is not None:
            guard.allow_port(self.actual_admin_port)

        self._tasks = [
            asyncio.create_task(self._public.serve(sockets=[pub_sock]), name="uvicorn-public"),
            asyncio.create_task(self._admin.serve(sockets=[adm_sock]), name="uvicorn-admin"),
        ]
        deadline = time.monotonic() + timeout
        while not (self._public.started and self._admin.started):
            for task in self._tasks:
                if task.done():
                    exc = task.exception() if not task.cancelled() else None
                    await self.stop()
                    raise RuntimeError("端口启动失败: " + repr(exc))
            if time.monotonic() > deadline:
                await self.stop()
                raise TimeoutError("双端口启动超时")
            await asyncio.sleep(0.05)
        logger.info(
            "公网端口 已启动 http://127.0.0.1:%s   (base=%s)",
            self.actual_public_port, self.settings.public_base_url,
        )
        logger.info(
            "管理端口 已启动 http://127.0.0.1:%s/ui  (仅本机，Host 校验已开启)",
            self.actual_admin_port,
        )

    async def stop(self, timeout: float = 10.0) -> None:
        if self._stopped:
            return
        self._stopped = True
        self._public.should_exit = True
        self._admin.should_exit = True
        if self._tasks:
            try:
                await asyncio.wait_for(asyncio.gather(*self._tasks, return_exceptions=True), timeout)
            except asyncio.TimeoutError:  # pragma: no cover - force cancel
                for task in self._tasks:
                    task.cancel()
                await asyncio.gather(*self._tasks, return_exceptions=True)
            self._tasks = []
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass
        self._sockets = []
        logger.info("两个端口已关闭")

    async def serve_forever(self, stop_event: asyncio.Event | None = None) -> None:
        await self.start()
        try:
            if stop_event is not None:
                await stop_event.wait()
            else:
                done, _pending = await asyncio.wait(self._tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    if not task.cancelled():
                        exc = task.exception()
                        if exc is not None:
                            raise exc
        finally:
            await self.stop()


# ---------------------------------------------------------------------------
# Worker helpers (schema hash, MCP tool-change notification, internal routes)
# ---------------------------------------------------------------------------
def compute_tools_schema_hash(service: Any) -> str:
    """Deterministic SHA-256 fingerprint of registered MCP tool names & schemas."""
    items: list[dict[str, Any]] = []
    tool_manager = getattr(getattr(service, "server", None), "_tool_manager", None)
    list_fn = getattr(tool_manager, "list_tools", None)
    if callable(list_fn):
        for tool in list_fn():
            items.append({
                "name": getattr(tool, "name", ""),
                "description": getattr(tool, "description", ""),
                "parameters": getattr(tool, "parameters", None),
            })
    else:
        for name in TOOL_NAMES:
            items.append({"name": name})
    items.sort(key=lambda entry: str(entry.get("name", "")))
    encoded = json.dumps(items, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


async def notify_tools_list_changed(service: Any) -> int:
    """Best-effort trigger for MCP ``notifications/tools/list_changed``."""
    notified = 0
    mcp_server = getattr(service, "server", None)
    low_level = getattr(mcp_server, "_mcp_server", None)
    sessions = getattr(low_level, "_sessions", None) or getattr(mcp_server, "_sessions", None)
    if sessions:
        for session in list(sessions):
            sender = getattr(session, "send_tool_list_changed", None)
            if callable(sender):
                try:
                    await sender()
                    notified += 1
                except Exception:  # noqa: BLE001 - best effort on closed sessions
                    logger.debug("发送 notifications/tools/list_changed 失败", exc_info=True)
    logger.info("MCP tools/list_changed 通知已触发 (notified_sessions=%s)", notified)
    return notified


def _write_ready_file(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Logging + entry point
# ---------------------------------------------------------------------------
def _reconfigure_streams() -> None:
    """Use UTF-8 when stdout/stderr is a pipe (desktop logs, captured output).

    A real Windows console keeps its code page so Chinese stays readable there.
    """
    for stream in (sys.stdout, sys.stderr):
        try:
            encoding = (getattr(stream, "encoding", "") or "").lower()
            if stream is not None and not stream.isatty() and encoding not in {"utf-8", "utf8"}:
                reconfigure = getattr(stream, "reconfigure", None)
                if callable(reconfigure):
                    reconfigure(encoding="utf-8")
        except (AttributeError, ValueError, OSError):  # pragma: no cover - best effort
            pass


def configure_logging(level: str = "INFO") -> None:
    _reconfigure_streams()
    if logging.getLogger().handlers:
        lvl = getattr(logging, level.upper(), logging.INFO)
        logging.getLogger().setLevel(lvl)
        return
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stderr,
    )
    logging.getLogger("uvicorn.error").setLevel(logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)


async def run_service(
    settings: Settings,
    store: StateStore,
    *,
    mcp_app: Starlette | None = None,
    extra_public_routes: Sequence[Route] | None = None,
    extra_admin_routes: Sequence[Route] | None = None,
    public_middleware: Sequence[Any] | None = None,
    stop_event: asyncio.Event | None = None,
) -> None:
    server = DualPortServer.from_settings(
        settings,
        store,
        mcp_app=mcp_app,
        extra_public_routes=extra_public_routes,
        extra_admin_routes=extra_admin_routes,
        public_middleware=public_middleware,
    )
    await server.serve_forever(stop_event)


def build_runtime_server(
    settings: Settings,
    store: StateStore,
    *,
    extra_admin_routes: Sequence[Route] | None = None,
    public_bind_port: int | None = None,
    admin_bind_port: int | None = None,
) -> DualPortServer:
    """Production wiring: OAuth-protected MCP app on 18765, panel API on 18766."""
    from .mcp_server.server import build_service

    service = build_service(settings, store)
    return DualPortServer.from_settings(
        settings,
        store,
        mcp_app=service.mcp_app,
        extra_public_routes=service.extra_routes,
        extra_admin_routes=extra_admin_routes,
        public_middleware=service.middleware,
        public_bind_port=public_bind_port,
        admin_bind_port=admin_bind_port,
    )


async def _run_worker(
    settings: Settings,
    store: StateStore,
    *,
    public_bind_port: int,
    admin_bind_port: int,
    ready_file: Path | None = None,
) -> None:
    from .desktop.ui_routes import build_admin_routes
    from .mcp_server.server import build_service
    from .tunnel.base import build_tunnel

    service = build_service(settings, store)
    tunnel = build_tunnel(settings, store)
    # Apply parent's tunnel status AFTER build_tunnel() (which initializes store to offline).
    initial_tunnel = (os.environ.get("TUNNEL_STATUS") or "").strip().lower()
    if initial_tunnel in {"online", "offline"}:
        store.set_tunnel_status(initial_tunnel)

    schema_hash = compute_tools_schema_hash(service)
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    stop_event = asyncio.Event()
    shutdown_reason = "shutdown"

    async def _internal_status(request: Request) -> JSONResponse:
        return JSONResponse({
            "pid": os.getpid(),
            "public_port": server.actual_public_port,
            "admin_port": server.actual_admin_port,
            "active_tasks": service.deps.tasks.running_count(),
            "pending_approvals": service.deps.approvals.pending_count(),
            "leases_count": len(service.deps.approvals.list_leases()),
            "tools_schema_hash": schema_hash,
            "started_at": started_at,
        }, headers={"Cache-Control": "no-store"})

    async def _internal_tunnel_status(request: Request) -> JSONResponse:
        try:
            payload = await request.json()
        except Exception:  # noqa: BLE001
            return JSONResponse({"detail": "invalid json"}, status_code=400)
        status = str((payload or {}).get("status") or "").strip().lower()
        if status not in {"online", "offline"}:
            return JSONResponse({"detail": "invalid tunnel status"}, status_code=400)
        store.set_tunnel_status(status)
        return JSONResponse({"ok": True, "tunnel": status})

    async def _internal_shutdown(request: Request) -> JSONResponse:
        nonlocal shutdown_reason
        try:
            payload = await request.json()
            reason = str((payload or {}).get("reason") or "shutdown").strip().lower()
            if reason in {"reload", "shutdown"}:
                shutdown_reason = reason
        except Exception:  # noqa: BLE001, S110
            pass
        loop = asyncio.get_running_loop()
        loop.call_soon(stop_event.set)
        return JSONResponse({"ok": True, "reason": shutdown_reason})

    async def _internal_notify_tools(request: Request) -> JSONResponse:
        count = await notify_tools_list_changed(service)
        service.deps.audit.record("mcp_tools_list_changed", detail={"notified_sessions": count, "hash": schema_hash})
        return JSONResponse({"ok": True, "notified": count, "tools_schema_hash": schema_hash})

    admin_routes = build_admin_routes(settings, store, service.deps, tunnel, service)
    admin_routes.extend([
        Route("/_internal/status", _internal_status, methods=["GET"]),
        Route("/_internal/tunnel-status", _internal_tunnel_status, methods=["POST"]),
        Route("/_internal/shutdown", _internal_shutdown, methods=["POST"]),
        Route("/_internal/notify-tools-changed", _internal_notify_tools, methods=["POST"]),
    ])

    server = DualPortServer.from_settings(
        settings,
        store,
        mcp_app=service.mcp_app,
        extra_public_routes=service.extra_routes,
        extra_admin_routes=admin_routes,
        public_middleware=service.middleware,
        public_bind_port=public_bind_port,
        admin_bind_port=admin_bind_port,
    )

    loop = asyncio.get_running_loop()

    def _on_signal(*_: object) -> None:
        try:
            loop.call_soon_threadsafe(stop_event.set)
        except RuntimeError:
            pass

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _on_signal)
        except (ValueError, OSError):
            pass

    await server.start()
    if ready_file is not None:
        _write_ready_file(ready_file, {
            "pid": os.getpid(),
            "public_port": server.actual_public_port,
            "admin_port": server.actual_admin_port,
            "tools_schema_hash": schema_hash,
            "started_at": started_at,
        })
    try:
        await stop_event.wait()
    finally:
        await server.stop()
        try:
            await service.deps.approvals.aclose(reason=shutdown_reason)
        except Exception:  # noqa: BLE001
            logger.exception("关闭 Worker 审批队列失败")
        try:
            await service.deps.tasks.stop_all()
        except Exception:  # noqa: BLE001
            logger.exception("清理 Worker 后台任务失败")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.main_server", description="启动双端口 MCP 控制服务")
    parser.add_argument("--log-level", default="info", help="日志级别 (debug/info/warning)")
    parser.add_argument("--no-env", action="store_true", help="不读取/生成 .env")
    parser.add_argument("--worker", action="store_true", help="作为热更新 Worker 子进程运行")
    parser.add_argument("--public-port", type=int, default=None, help="覆盖公网监听端口（0=随机空闲端口）")
    parser.add_argument("--admin-port", type=int, default=None, help="覆盖管理监听端口（0=随机空闲端口）")
    parser.add_argument("--ready-file", default="", help="就绪后原子写入端口与元数据的 JSON 文件路径")
    args = parser.parse_args(argv)

    configure_logging(args.log_level)
    settings = load_settings(create_env=not args.no_env)
    store = StateStore.create(settings.data_dir / "state.json", settings.default_workspaces)
    logger.info(
        "启动 Gemini PC Control v%s | worker=%s | base=%s | tunnel=%s | 工作区=%s",
        settings.version, args.worker, settings.public_base_url, settings.tunnel_provider, store.get("workspaces"),
    )

    if args.worker:
        pub_port = settings.public_port if args.public_port is None else args.public_port
        adm_port = settings.admin_port if args.admin_port is None else args.admin_port
        ready_path = Path(args.ready_file) if args.ready_file else None
        try:
            asyncio.run(_run_worker(
                settings,
                store,
                public_bind_port=pub_port,
                admin_bind_port=adm_port,
                ready_file=ready_path,
            ))
        except KeyboardInterrupt:  # pragma: no cover - interactive shutdown
            logger.info("Worker 收到 Ctrl+C，已退出")
        return 0

    server = build_runtime_server(
        settings,
        store,
        public_bind_port=args.public_port,
        admin_bind_port=args.admin_port,
    )
    logger.info("MCP 绑定地址（填到 Gemini 自定义 MCP）: %s", settings.mcp_url)

    async def _serve() -> None:
        await server.serve_forever()

    try:
        asyncio.run(_serve())
    except KeyboardInterrupt:  # pragma: no cover - interactive shutdown
        logger.info("收到 Ctrl+C，已退出")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
