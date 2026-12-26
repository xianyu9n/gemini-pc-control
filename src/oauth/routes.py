"""Public OAuth routes that the SDK does not generate.

* GET /.well-known/oauth-protected-resource   -- RFC 9728 root fallback
  (the SDK registers the path-suffixed /.../mcp variant that RFC 9728 3.1
  prescribes; some clients still hardcode the root, so we serve both.)
* GET/POST /approve                           -- the Chinese owner approval page.

The SDK owns /authorize, /token, /register, /revoke and the RFC 8414 metadata.
"""

from __future__ import annotations

import asyncio
import hmac
import html
import logging
import math
import time
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from ..config import Settings
from .models import ApprovalTicket
from .store import LocalOwnerProvider

logger = logging.getLogger("src.oauth.routes")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def build_callback_url(
    redirect_uri: str,
    *,
    code: str | None = None,
    state: str | None = None,
    iss: str | None = None,
    error: str | None = None,
    error_description: str | None = None,
) -> str:
    """Append OAuth response parameters to a registered redirect URI.

    RFC 9207 iss is included explicitly: the SDK's construct_redirect_uri does
    not add it, and we own this redirect from start to finish.
    """
    parts = urlsplit(redirect_uri)
    query = parse_qsl(parts.query, keep_blank_values=True)
    for key, value in (
        ("code", code),
        ("state", state),
        ("iss", iss),
        ("error", error),
        ("error_description", error_description),
    ):
        if value is not None:
            query.append((key, value))
    return urlunsplit(parts._replace(query=urlencode(query)))


def _client_key(request: Request, *, trust_proxy: bool = False) -> str:
    if trust_proxy:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            # The tunnel appends the real client address last; use that entry.
            entries = [part.strip() for part in forwarded.split(",") if part.strip()]
            if entries:
                return entries[-1]
    client = request.client
    return client.host if client and client.host else "unknown"


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _form_action_sources(*redirect_uris: str) -> str:
    """Build the CSP form-action source list.

    The approval form POSTs to /approve, which answers with a 302 to the client's
    registered redirect_uri (e.g. https://oauth-redirect.googleusercontent.com/...).
    Browsers evaluate form-action against that redirect target, so 'self' alone
    silently aborts the navigation (observed: net::ERR_ABORTED and a page that
    "does nothing" after clicking 批准授权).  We therefore allow 'self' plus the
    scheme://host[:port] origin of every redirect_uri the ticket may return to.
    """
    sources = ["'self'"]
    for uri in redirect_uris:
        parts = urlsplit(str(uri))
        if parts.scheme in {"http", "https"} and parts.netloc:
            origin = parts.scheme + "://" + parts.netloc
            if origin not in sources:
                sources.append(origin)
    return " ".join(sources)


def _page(title: str, body: str, *, status: int = 200, headers: dict[str, str] | None = None,
          form_action: str = "'self'", extra_head: str = "") -> HTMLResponse:
    html_text = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
""" + extra_head + """
<title>""" + _esc(title) + """</title>
<style>
:root { color-scheme: dark; --control-border:#5a7296; --accent:#38bdf8; }
* { box-sizing: border-box; }
body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
  background:radial-gradient(1200px 600px at 50% -10%, #123b2f 0%, #0b1220 55%, #080d16 100%);
  color:#e6edf7; font-family:"Segoe UI","Microsoft YaHei",system-ui,sans-serif; padding:24px; }
.card { width:100%; max-width:520px; background:rgba(17,26,43,.92); border:1px solid #1f2c45;
  border-radius:18px; padding:28px 28px 22px; box-shadow:0 24px 60px rgba(0,0,0,.45); }
.brand { display:flex; align-items:center; gap:12px; margin-bottom:16px; }
.logo { width:40px; height:40px; border-radius:11px; border:1px solid #234; display:grid; place-items:center;
  font-family:Consolas,monospace; color:#5eead4; font-weight:700; background:#0c1a18; }
.brand h1 { font-size:18px; margin:0; }
.brand .sub { font-size:12px; color:#8fa3bf; margin-top:2px; }
h2 { font-size:17px; margin:6px 0 10px; }
p.lead { color:#a9bad3; font-size:13.5px; line-height:1.7; margin:0 0 16px; }
.row { display:flex; justify-content:space-between; gap:16px; padding:9px 0; font-size:13px; border-bottom:1px dashed #1b2941; }
.row:last-child { border-bottom:0; }
.k { color:#8fa3bf; flex:0 0 auto; }
.v { font-family:Consolas,monospace; text-align:right; word-break:break-all; }
.scopes { margin:14px 0 4px; padding:12px 14px; background:#0d1626; border:1px solid #1c2a44; border-radius:10px;
  font-size:13px; color:#cfe0f5; }
.warn { margin:16px 0; padding:12px 14px; border-radius:10px; border:1px solid #7f1d1d; background:#2a0f12;
  color:#fecaca; font-size:12.5px; line-height:1.7; }
label { display:block; font-size:13px; color:#a9bad3; margin:14px 0 6px; }
input[type=password] { width:100%; padding:12px 14px; border-radius:10px; border:1px solid var(--control-border);
  background:#0a1320; color:#e6edf7; font-size:14px; }
input[type=password]:focus { border-color:var(--accent); outline:2px solid var(--accent); outline-offset:2px; }
.err { margin-top:12px; padding:10px 12px; border-radius:9px; background:#2a0f12; border:1px solid #7f1d1d;
  color:#fecaca; font-size:13px; }
.actions { display:flex; gap:12px; margin-top:20px; }
button { flex:1; padding:12px 16px; border-radius:10px; border:1px solid transparent; font-size:14px; cursor:pointer; }
button:focus-visible, a.approve:focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
.approve { background:#0ea472; color:#04120c; font-weight:700; border-color:#0ea472; }
.approve:hover { background:#12c489; }
.deny { background:#1b2638; color:#cbd5e1; border-color:var(--control-border); }
.deny:hover { background:#253248; }
.hint { margin-top:16px; font-size:11.5px; color:#6f83a0; line-height:1.6; }
@media (forced-colors: active) {
  :root { --control-border:ButtonBorder; --accent:Highlight; }
  input[type=password], button, .deny, .approve { border-color:ButtonBorder; }
  input[type=password]:focus, button:focus-visible, a.approve:focus-visible { outline:2px solid Highlight; outline-offset:2px; border-color:Highlight; }
  .approve:hover { background:Highlight; border-color:Highlight; color:HighlightText; }
}
@media (prefers-reduced-motion: no-preference) { .card { animation:rise .25s ease-out; } }
@keyframes rise { from { transform:translateY(8px); opacity:.7; } to { transform:none; opacity:1; } }
</style></head><body><div class="card">
<div class="brand"><div class="logo">&gt;_</div><div><h1>Gemini PC Control</h1>
<div class="sub">本机 MCP 远程控制 · 主人授权页</div></div></div>
""" + body + """
</div></body></html>"""
    final_headers = {
        "Cache-Control": "no-store",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action " + form_action + "; frame-ancestors 'none'; base-uri 'none'",
    }
    if headers:
        final_headers.update(headers)
    return HTMLResponse(html_text, status_code=status, headers=final_headers)


def _locked_page(retry_after: float) -> HTMLResponse:
    seconds = max(1, math.ceil(retry_after))
    body = (
        '<h2>尝试次数过多</h2>'
        '<p class="lead">连续输错审批密码，已临时锁定本来源。请在 '
        + str(math.ceil(seconds / 60))
        + " 分钟后重新发起授权请求。</p>"
        '<div class="hint">如果这不是你本人操作，说明有人正在猜测本机的审批密码。'
        "可关闭桌面窗口立即断开公网隧道。</div>"
    )
    return _page(
        "授权已锁定",
        body,
        status=429,
        headers={"Retry-After": str(seconds), "Cache-Control": "no-store"},
    )


def _approval_body(ticket: ApprovalTicket, *, error: str | None = None) -> str:
    scopes = ", ".join(ticket.scopes) if ticket.scopes else "mcp"
    redirect_host = urlsplit(ticket.redirect_uri).netloc or ticket.redirect_uri
    ttl = max(0, int(ticket.expires_at - time.time()))
    parts = [
        '<h2>允许 Gemini 连接这台电脑？</h2>',
        '<p class="lead">云端 Gemini 正请求通过 MCP 控制本机。批准后，它将能调用你开启的工具'
        "（读写文件、执行命令、后台任务、系统监控与截屏等）。</p>",
        '<div class="row"><span class="k">请求方</span><span class="v">' + _esc(ticket.client_name) + "</span></div>",
        '<div class="row"><span class="k">客户端 ID</span><span class="v">' + _esc(ticket.client_id[:18]) + "…</span></div>",
        '<div class="row"><span class="k">回调域名</span><span class="v">' + _esc(redirect_host) + "</span></div>",
        '<div class="row"><span class="k">有效期</span><span class="v">' + str(ttl) + " 秒内有效</span></div>",
        '<div class="scopes">权限范围：<strong>' + _esc(scopes) + "</strong></div>",
        '<div class="warn">仅在你自己刚刚从 Gemini 点击「添加自定义 MCP」时批准。'
        "任何陌生请求都应点「拒绝」——拒绝不会影响本机其它功能。</div>",
    ]
    if error:
        parts.append('<div class="err">' + _esc(error) + "</div>")
    parts.append(
        '<form method="POST" action="/approve">'
        '<input type="hidden" name="ticket" value="' + _esc(ticket.ticket) + '">'
        '<label for="password">主人审批密码（OWNER_APPROVAL_PASSWORD）</label>'
        '<input id="password" name="password" type="password" autocomplete="current-password" '
        'autofocus required maxlength="128">'
        '<div class="actions">'
        '<button class="approve" type="submit" name="action" value="approve">批准授权</button>'
        '<button class="deny" type="submit" name="action" value="deny" formnovalidate>拒绝</button>'
        "</div></form>"
        '<div class="hint">密码只用于本机审批，连续错误 5 次将锁定 5 分钟；'
        "批准记录会写入 data/audit.jsonl。</div>"
    )
    return "".join(parts)


def _error_page(title: str, message: str, *, status: int) -> HTMLResponse:
    body = '<h2>' + _esc(title) + '</h2><p class="lead">' + _esc(message) + "</p>"
    return _page(title, body, status=status, headers={"Cache-Control": "no-store"})


def _redirect_page(title: str, message: str, target: str) -> HTMLResponse:
    """Result page that returns the browser to the client's callback.

    We do NOT rely on the POST answering with a cross-origin 302: some browsers
    (and hardened CSP/redirect handling) abort that navigation, so the user sees
    "nothing happens" after clicking 批准授权.  Instead we return a small same-origin
    page that navigates via <meta http-equiv=refresh> (verified to work under this
    strict CSP) and also offers a manual link as a fallback.
    """
    safe = _esc(target)
    extra_head = '<meta http-equiv="refresh" content="0; url=' + safe + '">'
    body = (
        '<h2>' + _esc(title) + "</h2>"
        '<p class="lead">' + _esc(message) + "</p>"
        '<p class="lead">正在返回 Gemini…如果浏览器没有自动跳转，请点下面的链接：</p>'
        '<p><a class="approve" style="display:inline-block;text-align:center;text-decoration:none;'
        'padding:12px 16px;border-radius:10px;color:#04120c;background:#0ea472;font-weight:700" href="'
        + safe + '">继续（返回 ' + _esc(urlsplit(target).netloc) + "）</a></p>"
    )
    return _page(
        title,
        body,
        status=200,
        headers={"Cache-Control": "no-store"},
        form_action=_form_action_sources(target),
        extra_head=extra_head,
    )


def _protected_resource_payload(settings: Settings) -> dict[str, object]:
    return {
        "resource": settings.resource_url,
        "authorization_servers": [settings.public_base_url],
        "scopes_supported": ["mcp"],
        "bearer_methods_supported": ["header"],
        "resource_name": "Gemini PC Control",
    }


# ---------------------------------------------------------------------------
# Route factory
# ---------------------------------------------------------------------------
def build_public_routes(settings: Settings, provider: LocalOwnerProvider) -> list[Route]:
    async def protected_resource_root(request: Request) -> Response:
        return JSONResponse(
            _protected_resource_payload(settings),
            headers={"Cache-Control": "public, max-age=300"},
        )

    async def approve(request: Request) -> Response:
        if request.method == "GET":
            return await _handle_get(request)
        return await _handle_post(request)

    trust_proxy = settings.tunnel_provider != "none"

    async def _handle_get(request: Request) -> Response:
        ticket_id = request.query_params.get("ticket", "")
        ticket = provider.get_ticket(ticket_id)
        if ticket is None:
            # Page reload / back navigation after approval already completed:
            # re-issue the original redirect so the browser resumes handing the
            # code back to Gemini instead of landing on a dead-end error page.
            replayed = provider.replay_completed(ticket_id)
            if replayed is not None:
                logger.info("审批页刷新但授权已完成，回放原重定向（%s…）", ticket_id[:8])
                return RedirectResponse(replayed, status_code=302, headers={"Cache-Control": "no-store"})
            return _error_page(
                "授权请求已失效",
                "这张审批票据不存在或已过期（5 分钟）。请回到 Gemini 重新发起添加自定义 MCP。",
                status=410,
            )
        remaining = provider.limiter.remaining_lock(_client_key(request, trust_proxy=trust_proxy))
        if remaining > 0:
            return _locked_page(remaining)
        # Allow the form's post-approval 302 to reach the client's callback origin;
        # without this the browser blocks the navigation via form-action 'self'.
        return _page(
            "授权确认",
            _approval_body(ticket),
            form_action=_form_action_sources(ticket.redirect_uri),
        )

    async def _handle_post(request: Request) -> Response:
        form = await request.form()
        ticket_id = str(form.get("ticket") or "")
        action = str(form.get("action") or "approve")
        ticket = provider.get_ticket(ticket_id)
        if ticket is None:
            # Duplicate submit (double click / browser resubmit) of an already
            # handled ticket: replay the original redirect so the OAuth flow
            # completes instead of stranding the user on an error page.
            replayed = provider.replay_completed(ticket_id)
            if replayed is not None:
                logger.info("审批票据重复提交，回放原重定向（%s…）", ticket_id[:8])
                return _redirect_page(
                    "授权已处理",
                    "本次授权已完成，正在返回 Gemini。",
                    replayed,
                )
            return _error_page(
                "授权请求已失效",
                "审批票据不存在或已过期。请回到 Gemini 重新发起。",
                status=410,
            )
        key = _client_key(request, trust_proxy=trust_proxy)
        remaining = provider.limiter.remaining_lock(key)
        if remaining > 0:
            return _locked_page(remaining)

        if action == "deny":
            consumed = provider.consume_ticket(ticket_id)
            if consumed is None:
                return _error_page(
                    "授权请求已失效",
                    "审批票据已被处理或已过期。请回到 Gemini 重新发起。",
                    status=410,
                )
            logger.info("主人拒绝了 %s 的授权请求", consumed.client_id)
            redirect_url = build_callback_url(
                consumed.redirect_uri,
                state=consumed.state,
                iss=settings.public_base_url,
                error="access_denied",
                error_description="owner rejected the authorization request",
            )
            provider.remember_completed(ticket_id, redirect_url)
            return _redirect_page(
                "已拒绝",
                "你已拒绝本次授权请求，正在返回 Gemini。",
                redirect_url,
            )

        password = str(form.get("password") or "").strip()
        if not hmac.compare_digest(password, settings.approval_password):
            remaining = provider.limiter.record_failure(key)
            if remaining > 0:
                return _locked_page(remaining)
            logger.warning("审批密码错误（来源 %s）", key)
            return _page(
                "授权确认",
                _approval_body(ticket, error="密码不正确，请重新输入。"),
                status=401,
                form_action=_form_action_sources(ticket.redirect_uri),
            )

        consumed = provider.consume_ticket(ticket_id)
        if consumed is None:
            return _error_page(
                "授权请求已失效",
                "审批票据已被使用或已过期。请回到 Gemini 重新发起。",
                status=410,
            )
        provider.limiter.record_success(key)
        code = await asyncio.to_thread(provider.issue_code, consumed)
        logger.info("主人批准了 %s 的授权请求（scope=%s）", consumed.client_id, consumed.scopes)
        redirect_url = build_callback_url(
            consumed.redirect_uri,
            code=code,
            state=consumed.state,
            iss=settings.public_base_url,
        )
        provider.remember_completed(ticket_id, redirect_url, code=code)
        return _redirect_page(
            "已批准",
            "授权成功，正在返回 Gemini 完成连接。",
            redirect_url,
        )

    return [
        Route("/.well-known/oauth-protected-resource", protected_resource_root, methods=["GET"]),
        Route("/approve", approve, methods=["GET", "POST"], max_body_size=16384),
    ]
