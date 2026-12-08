"""Dual-port Uvicorn entry point.

Port 18765 (public)  : /health, OAuth 2.1 discovery + approval page, /mcp
Port 18766 (admin)   : /ui desktop panel, /api/* management endpoints, SSE

The two ASGI apps run inside a single event loop and never share a port.
The admin app additionally rejects any Host/Origin that is not loopback.
"""

from __future__ import annotations

import argparse
import asyncio
import hmac
import json
import logging
import os
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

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


class AccessLogMiddleware:
    """Minimal pure-ASGI access log (works for SSE; logs at stream end)."""

    def __init__(self, app: Any, *, label: str) -> None:
        self.app = app
        self.label = label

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
            logger.info(
                "[%s] %s %s -> %s (%.1fms) %s",
                self.label,
                scope.get("method", "?"),
                scope.get("path", "?"),
                status_code,
                elapsed_ms,
                client[0],
            )


class AdminHostGuard:
    """Reject requests whose Host/Origin is not loopback (DNS-rebinding guard).

    Port 18766 must never be reachable from a tunnel; this middleware is the
    second line of defence behind the loopback bind.
    """

    def __init__(self, app: Any, settings: Settings) -> None:
        self.app = app
        port = settings.admin_port
        self.allowed_hosts = {
            "127.0.0.1:" + str(port),
            "localhost:" + str(port),
            "[::1]:" + str(port),
            "::1:" + str(port),
            "127.0.0.1",
            "localhost",
            "[::1]",
            "::1",
        }
        self.allowed_origins = settings.admin_allowed_origins()
        self.admin_token = settings.admin_token_value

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
        if path.startswith("/api/") and path not in {"/api/ping", "/api/focus"}:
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
    routes: list[Route] = [Route("/health", _health, methods=["GET"])]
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
) -> tuple[Starlette, Starlette]:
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
class DualPortServer:
    """Run both Uvicorn servers in one event loop and stop them together."""

    def __init__(self, settings: Settings, store: StateStore, public_app: Any, admin_app: Any) -> None:
        self.settings = settings
        self.store = store
        self._public = self._server(public_app, settings.public_port, host=settings.host)
        self._admin = self._server(admin_app, settings.admin_port, host=settings.host)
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
            timeout_graceful_shutdown=3,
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
    ) -> "DualPortServer":
        public_app, admin_app = create_apps(
            settings,
            store,
            mcp_app=mcp_app,
            extra_public_routes=extra_public_routes,
            extra_admin_routes=extra_admin_routes,
            public_middleware=public_middleware,
        )
        return cls(settings, store, public_app, admin_app)

    @property
    def tasks(self) -> list[asyncio.Task[Any]]:
        return self._tasks

    async def start(self, timeout: float = 20.0) -> None:
        if self._tasks:
            return
        self._tasks = [
            asyncio.create_task(self._public.serve(), name="uvicorn-public"),
            asyncio.create_task(self._admin.serve(), name="uvicorn-admin"),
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
            self.settings.public_port, self.settings.public_base_url,
        )
        logger.info(
            "管理端口 已启动 http://127.0.0.1:%s/ui  (仅本机，Host 校验已开启)",
            self.settings.admin_port,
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
                stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError, OSError):  # pragma: no cover - best effort
            pass


def configure_logging(level: str = "INFO") -> None:
    _reconfigure_streams()
    if logging.getLogger().handlers:
        Level = getattr(logging, level.upper(), logging.INFO)
        logging.getLogger().setLevel(Level)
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
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m src.main_server", description="启动双端口 MCP 控制服务")
    parser.add_argument("--log-level", default="info", help="日志级别 (debug/info/warning)")
    parser.add_argument("--no-env", action="store_true", help="不读取/生成 .env")
    args = parser.parse_args(argv)

    configure_logging(args.log_level)
    settings = load_settings(create_env=not args.no_env)
    store = StateStore.create(settings.data_dir / "state.json", settings.default_workspaces)
    logger.info(
        "启动 Gemini PC Control v%s | base=%s | tunnel=%s | 工作区=%s",
        settings.version, settings.public_base_url, settings.tunnel_provider, store.get("workspaces"),
    )
    server = build_runtime_server(settings, store)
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
