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
import math
import os
import secrets
import signal
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any, Callable, Sequence
from urllib.parse import parse_qs

import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import BaseRoute, Route
from uvicorn.protocols.http.h11_impl import H11Protocol

from .config import TOOL_NAMES, Settings, StateStore, load_settings, resource_path
from .mcp_server.registry import TOOL_LABELS, UNDO_TOOL_NAMES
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
    "/api/dashboard",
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
        method = (scope.get("method") or "GET").upper()
        is_public_admin_api = path in {"/api/ping", "/api/focus"} or (path == "/api/session" and method == "POST")
        if (path.startswith("/api/") or path.startswith("/_internal/")) and not is_public_admin_api:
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
DEFAULT_BOOTSTRAP_TTL_SECONDS = 120.0
MAX_SESSION_BODY_BYTES = 4096
SESSION_MAX_FAILURES = 5
SESSION_BASE_BACKOFF_SECONDS = 15.0
SESSION_MAX_BACKOFF_SECONDS = 300.0
_UI_HTML_CACHE: tuple[float, str] | None = None


class AdminSessionLimiter:
    """Thread-safe consecutive-failure backoff limiter for POST /api/session."""

    def __init__(
        self,
        *,
        max_failures: int = SESSION_MAX_FAILURES,
        base_backoff_seconds: float = SESSION_BASE_BACKOFF_SECONDS,
        max_backoff_seconds: float = SESSION_MAX_BACKOFF_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_failures = max(1, int(max_failures))
        self._base_backoff = max(1.0, float(base_backoff_seconds))
        self._max_backoff = max(self._base_backoff, float(max_backoff_seconds))
        self._clock = clock
        self._lock = threading.Lock()
        self._failures = 0
        self._locked_until = 0.0

    def check_retry_after(self) -> float:
        """Return remaining lockout seconds (0.0 if not currently locked)."""
        now = self._clock()
        with self._lock:
            remaining = self._locked_until - now
            return remaining if remaining > 0.0 else 0.0

    def record_failure(self) -> float:
        """Record a failed attempt; returns lockout seconds if threshold reached."""
        now = self._clock()
        with self._lock:
            self._failures += 1
            if self._failures < self._max_failures:
                return 0.0
            exponent = self._failures - self._max_failures
            backoff = min(self._max_backoff, self._base_backoff * (2**exponent))
            self._locked_until = max(self._locked_until, now + backoff)
            return self._locked_until - now

    def record_success(self) -> None:
        """Reset failure counter and lockout after a successful login."""
        with self._lock:
            self._failures = 0
            self._locked_until = 0.0


class AdminBootstrapStore:
    """Thread-safe store of short-lived, single-use admin UI bootstrap codes."""

    def __init__(self, *, default_ttl_seconds: float = DEFAULT_BOOTSTRAP_TTL_SECONDS) -> None:
        self._default_ttl = float(default_ttl_seconds)
        self._lock = threading.Lock()
        self._codes: dict[str, float] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [code for code, exp in self._codes.items() if exp <= now]
        for code in expired:
            self._codes.pop(code, None)

    def issue(self, *, ttl_seconds: float | None = None) -> str:
        ttl = self._default_ttl if ttl_seconds is None else float(ttl_seconds)
        code = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            self._codes[code] = now + ttl
        return code

    def consume(self, candidate: str) -> bool:
        text = (candidate or "").strip()
        if not text:
            return False
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            matched: str | None = None
            for stored in self._codes:
                if hmac.compare_digest(stored, text):
                    matched = stored
            if matched is None:
                return False
            self._codes.pop(matched, None)
            return True


def _extract_admin_cookie(request: Request) -> str:
    cookies = request.headers.getlist("cookie")
    for part in "; ".join(cookies).split(";"):
        k, _, v = part.strip().partition("=")
        if k == "admin_token":
            return v.strip()
    return (request.cookies.get("admin_token") or "").strip()


def _is_admin_authenticated(request: Request, settings: Settings) -> bool:
    header_token = (request.headers.get("x-admin-token") or "").strip()
    cookie_token = _extract_admin_cookie(request)
    candidate = header_token or cookie_token
    return bool(candidate) and hmac.compare_digest(candidate, settings.admin_token_value)


def _set_admin_cookie(response: Response, settings: Settings) -> None:
    response.set_cookie(
        "admin_token",
        settings.admin_token_value,
        httponly=True,
        samesite="strict",
        path="/",
    )


def _render_login_response(
    *,
    error: str = "",
    status_code: int = 401,
    extra_headers: dict[str, str] | None = None,
) -> HTMLResponse:
    error_block = (
        f'<div class="err" role="alert">{escape(error)}</div>' if error else ""
    )
    html = f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Gemini PC Control · 管理员登录</title>
<style>
:root {{ color-scheme: dark; --bg:#080d16; --panel:#0f1726; --line:#1f2c45; --text:#e6edf7; --muted:#8fa3bf; --bad:#fca5a5; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; min-height:100vh; display:grid; place-items:center; padding:24px; background:radial-gradient(900px 560px at 70% -20%, #0f342b 0%, #080d16 65%); color:var(--text); font-family:"Segoe UI","Microsoft YaHei",system-ui,sans-serif; }}
.card {{ width:100%; max-width:400px; background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:24px; }}
.brand {{ display:flex; align-items:center; gap:12px; margin-bottom:16px; }}
.logo {{ width:38px; height:38px; border-radius:10px; border:1px solid #1f3b35; background:linear-gradient(135deg,#123b2f,#0b1220); display:grid; place-items:center; color:#5eead4; font-family:Consolas,monospace; font-weight:700; font-size:15px; }}
h1 {{ font-size:18px; margin:0; }}
.sub {{ font-size:12px; color:var(--muted); margin-top:2px; }}
p.hint {{ font-size:12.5px; color:var(--muted); margin:0 0 16px; line-height:1.5; }}
label {{ display:block; font-size:12.5px; color:var(--muted); margin-bottom:6px; }}
input[type="password"] {{ width:100%; padding:10px 12px; border-radius:10px; border:1px solid var(--line); background:#0b1524; color:var(--text); font-size:13.5px; margin-bottom:14px; }}
button {{ width:100%; cursor:pointer; border-radius:10px; border:1px solid #0e7490; background:#0e7490; color:#e0f2fe; padding:10px 14px; font-size:13.5px; font-weight:600; }}
button:hover {{ background:#0891b2; }}
.err {{ margin-bottom:14px; padding:9px 11px; border-radius:9px; border:1px solid #7f1d1d; background:#2a0f0f; color:var(--bad); font-size:12.5px; }}
</style>
</head>
<body>
<main class="card">
  <div class="brand">
    <div class="logo">GP</div>
    <div>
      <h1>Gemini PC Control</h1>
      <div class="sub">本地控制面板需要验证</div>
    </div>
  </div>
  <p class="hint">请输入 <code>.env</code> 中的 <code>OWNER_APPROVAL_PASSWORD</code> 以建立本机管理会话。</p>
  {error_block}
  <form method="post" action="/api/session" autocomplete="off">
    <label for="password">管理员密码</label>
    <input id="password" name="password" type="password" required autofocus autocomplete="current-password">
    <button type="submit">登录控制面板</button>
  </form>
</main>
</body>
</html>"""
    headers = {
        "Cache-Control": "no-store",
        "Referrer-Policy": "same-origin",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'none'; style-src 'unsafe-inline'; "
            "img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        ),
    }
    if extra_headers:
        headers.update(extra_headers)
    return HTMLResponse(
        html,
        status_code=status_code,
        headers=headers,
    )


def handle_bootstrap_exchange(
    settings: Settings,
    bootstrap_store: AdminBootstrapStore | None,
    code: str,
    *,
    accept_json: bool = False,
) -> Response:
    """Validate and consume a single-use bootstrap code and mint the admin cookie."""
    if bootstrap_store is not None and bootstrap_store.consume(code):
        response = RedirectResponse(
            "/ui",
            status_code=303,
            headers={
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
            },
        )
        _set_admin_cookie(response, settings)
        return response
    if accept_json:
        return JSONResponse(
            {"detail": "invalid or expired bootstrap code"},
            status_code=401,
            headers={
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
            },
        )
    return _render_login_response(error="引导登录链接无效或已失效，请输入管理员密码登录。", status_code=401)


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
    settings: Settings = request.app.state.settings
    if not _is_admin_authenticated(request, settings):
        return _render_login_response(status_code=401)
    template = _load_ui_html()
    if template is None:
        return HTMLResponse("<h1>控制面板缺失</h1><p>src/desktop/static/index.html</p>", status_code=500)
    nonce = secrets.token_urlsafe(16)
    html = template.replace("<script>", f'<script nonce="{nonce}">', 1)
    return HTMLResponse(html, headers={
        "Cache-Control": "no-store",
        "Referrer-Policy": "same-origin",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": (
            f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        ),
    })


async def _ui_bootstrap(request: Request) -> Response:
    settings: Settings = request.app.state.settings
    bootstrap_store: AdminBootstrapStore | None = getattr(request.app.state, "bootstrap_store", None)
    code = request.query_params.get("code", "")
    accept = (request.headers.get("accept") or "").lower()
    accept_json = "application/json" in accept and "text/html" not in accept
    return handle_bootstrap_exchange(settings, bootstrap_store, code, accept_json=accept_json)


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes | None:
    """Read request body up to max_bytes; return None if the payload exceeds the limit."""
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length.strip()) > max_bytes:
                return None
        except ValueError:
            pass
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _session_rate_limit_response(*, is_form: bool, retry_after: float) -> Response:
    retry_seconds = max(1, math.ceil(retry_after))
    if is_form:
        return _render_login_response(
            error=f"尝试次数过多，请在 {retry_seconds} 秒后重试。",
            status_code=429,
            extra_headers={"Retry-After": str(retry_seconds)},
        )
    return JSONResponse(
        {"detail": "too many failed attempts", "retry_after": retry_seconds},
        status_code=429,
        headers={
            "Retry-After": str(retry_seconds),
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        },
    )


async def _api_session(request: Request) -> Response:
    settings: Settings = request.app.state.settings
    limiter: AdminSessionLimiter | None = getattr(request.app.state, "session_limiter", None)
    content_type = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
    is_form = content_type == "application/x-www-form-urlencoded"

    if limiter is not None:
        retry_after = limiter.check_retry_after()
        if retry_after > 0.0:
            return _session_rate_limit_response(is_form=is_form, retry_after=retry_after)

    raw_body = await _read_bounded_body(request, MAX_SESSION_BODY_BYTES)
    if raw_body is None:
        if is_form:
            return _render_login_response(error="请求体过大，请重试。", status_code=413)
        return JSONResponse(
            {"detail": "request body too large"},
            status_code=413,
            headers={
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
            },
        )

    password = ""
    submitted_token = (request.headers.get("x-admin-token") or "").strip()

    if raw_body:
        if is_form:
            parsed_form = parse_qs(raw_body.decode("utf-8", errors="replace"), keep_blank_values=False)
            password = (parsed_form.get("password") or [""])[0]
            if not submitted_token:
                submitted_token = (parsed_form.get("admin_token") or [""])[0].strip()
        else:
            try:
                parsed_json = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return JSONResponse(
                    {"detail": "invalid request body"},
                    status_code=400,
                    headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
                )
            if not isinstance(parsed_json, dict):
                return JSONResponse(
                    {"detail": "invalid request body"},
                    status_code=400,
                    headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
                )
            password = str(parsed_json.get("password") or "")
            if not submitted_token:
                submitted_token = str(parsed_json.get("admin_token") or "").strip()

    authenticated = (
        (bool(submitted_token) and hmac.compare_digest(submitted_token, settings.admin_token_value))
        or (bool(password) and hmac.compare_digest(password, settings.approval_password))
    )
    if not authenticated:
        if limiter is not None:
            lockout = limiter.record_failure()
            if lockout > 0.0:
                return _session_rate_limit_response(is_form=is_form, retry_after=lockout)
        if is_form:
            return _render_login_response(error="密码错误，请重试。", status_code=401)
        return JSONResponse(
            {"detail": "invalid credentials"},
            status_code=401,
            headers={
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
            },
        )

    if limiter is not None:
        limiter.record_success()

    if is_form:
        response: Response = RedirectResponse(
            "/ui",
            status_code=303,
            headers={
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
            },
        )
    else:
        response = JSONResponse(
            {"ok": True},
            status_code=200,
            headers={
                "Cache-Control": "no-store",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
            },
        )
    _set_admin_cookie(response, settings)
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


def build_state_payload(settings: Settings, store: StateStore) -> dict[str, Any]:
    shells = {
        "git_bash": Path(r"C:\Program Files\Git\bin\bash.exe").exists(),
        "pwsh": True,
    }
    return {
        "state": store.snapshot(),
        "tunnel": store.tunnel_status,
        "tools": list(TOOL_NAMES),
        "tool_labels": dict(TOOL_LABELS),
        "undo_tools": list(UNDO_TOOL_NAMES),
        "shells": shells,
        "approval_timeout_seconds": settings.approval_timeout_seconds,
        "config": {
            "version": settings.version,
            "public_base_url": settings.public_base_url,
            "mcp_url": settings.mcp_url,
            "tunnel_provider": settings.tunnel_provider,
        },
    }


async def _api_state(request: Request) -> JSONResponse:
    app_state = request.app.state
    return JSONResponse(build_state_payload(app_state.settings, app_state.state_store))


def create_admin_app(
    settings: Settings,
    store: StateStore,
    *,
    extra_routes: Sequence[Route] | None = None,
    bootstrap_store: AdminBootstrapStore | None = None,
) -> Starlette:
    routes: list[Route] = [
        Route("/", _root, methods=["GET"]),
        Route("/ui", _ui, methods=["GET"]),
        Route("/ui/bootstrap", _ui_bootstrap, methods=["GET"]),
        Route("/favicon.ico", _favicon, methods=["GET"]),
        Route("/api/ping", _api_ping, methods=["GET"]),
        Route("/api/session", _api_session, methods=["POST"]),
        Route("/api/state", _api_state, methods=["GET"]),
    ]
    if extra_routes:
        routes.extend(list(extra_routes))
    app = Starlette(routes=routes)
    app.state.settings = settings
    app.state.state_store = store
    app.state.bootstrap_store = bootstrap_store or AdminBootstrapStore()
    app.state.session_limiter = AdminSessionLimiter()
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
    bootstrap_store: AdminBootstrapStore | None = None,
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
    admin_core = create_admin_app(
        settings,
        store,
        extra_routes=extra_admin_routes,
        bootstrap_store=bootstrap_store,
    )
    admin_app = AccessLogMiddleware(AdminHostGuard(admin_core, settings), label="admin")
    return public_app, admin_app


# ---------------------------------------------------------------------------
# Dual-port server lifecycle
# ---------------------------------------------------------------------------
def _enable_tcp_nodelay(sock: socket.socket) -> None:
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def _bind_loopback_socket(host: str, port: int) -> socket.socket:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    if sys.platform != "win32":
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        _enable_tcp_nodelay(sock)
        sock.bind((host, port))
        sock.listen(128)
        sock.setblocking(False)
        return sock
    except OSError:
        sock.close()
        raise


class _NoDelayH11Protocol(H11Protocol):
    """Uvicorn H11 protocol that explicitly sets TCP_NODELAY on accepted sockets."""

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        sock = transport.get_extra_info("socket")
        if sock is not None:
            try:
                _enable_tcp_nodelay(sock)
            except OSError:
                pass
        super().connection_made(transport)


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
            http=_NoDelayH11Protocol,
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
        bootstrap_store: AdminBootstrapStore | None = None,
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
            bootstrap_store=bootstrap_store,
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
        try:
            service.deps.audit.close()
        except Exception:  # noqa: BLE001
            logger.exception("关闭 Worker 审计日志失败")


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
