"""Build the authenticated MCP server and its parent-app wiring.

The SDK hosts OAuth endpoints when MCPServer gets auth settings plus a provider.
Because we compose its routes into our own Starlette app (never mount: mount
would double the /mcp prefix), we must also reproduce the SDK's authentication
middleware chain at the parent level:

    AuthenticationMiddleware(BearerAuthBackend(ProviderTokenVerifier(provider)))
    AuthContextMiddleware

Both are pure ASGI.  The RequireAuthMiddleware that wraps the /mcp endpoint is
already part of the SDK routes, so token validation still happens exactly as
the SDK intends.
"""

from __future__ import annotations

import inspect
import logging
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from mcp.server.auth.middleware.auth_context import AuthContextMiddleware
from mcp.server.auth.middleware.bearer_auth import BearerAuthBackend
from mcp.server.auth.provider import ProviderTokenVerifier
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.routing import Route

from ..config import Settings, StateStore
from ..oauth.routes import build_public_routes
from ..oauth.store import LocalOwnerProvider, OAuthStore
from .common import ToolDeps

logger = logging.getLogger("src.mcp.server")


@dataclass
class MCPService:
    """Everything main_server/desktop needs to expose the public port."""

    server: MCPServer
    provider: LocalOwnerProvider
    oauth_store: OAuthStore
    mcp_app: Starlette
    deps: ToolDeps
    extra_routes: list[Route] = field(default_factory=list)
    middleware: list[Middleware] = field(default_factory=list)


def build_auth_settings(settings: Settings) -> AuthSettings:
    return AuthSettings(
        issuer_url=settings.public_base_url,
        resource_server_url=settings.resource_url,
        client_registration_options=ClientRegistrationOptions(
            enabled=True,
            valid_scopes=["mcp"],
            default_scopes=["mcp"],
        ),
        revocation_options=RevocationOptions(enabled=True),
        required_scopes=["mcp"],
        validate_token_resource=True,
    )


def build_transport_security(settings: Settings) -> TransportSecuritySettings:
    """Allow the public Funnel hostname, loopback, and Google origins.

    Without this the SDK's localhost default would reject every request that
    arrives with Host: <public domain> (HTTP 421) once the tunnel is on.
    """
    public_host = urlsplit(settings.public_base_url).hostname or "127.0.0.1"
    allowed_hosts = [
        "127.0.0.1:*",
        "localhost:*",
        "[::1]:*",
        public_host,
        public_host + ":*",
    ]
    allowed_origins = [
        "http://127.0.0.1:*",
        "http://localhost:*",
        "http://[::1]:*",
        settings.public_base_url,
        "https://gemini.google.com",
        "https://aistudio.google.com",
    ]
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


def register_tools(server: MCPServer, deps: ToolDeps) -> None:
    """Register the 18 controllable tools + in-chat approval tools through the shared ToolGuard pipeline."""
    from .tools_approval import register as register_approval_tools
    from .tools_codemode import register as register_codemode_tools
    from .tools_fs import register as register_fs_tools
    from .tools_sandbox import register as register_sandbox_tools
    from .tools_shell import register as register_shell_tools
    from .tools_system import register as register_system_tools
    from .tools_transfer import register as register_transfer_tools

    for register in (
        register_fs_tools,
        register_shell_tools,
        register_system_tools,
        register_transfer_tools,
        register_codemode_tools,
        register_sandbox_tools,
        register_approval_tools,
    ):
        register(server, deps)

    for tool in server._tool_manager._tools.values():
        if tool.description:
            tool.description = inspect.cleandoc(tool.description)


def build_service(settings: Settings, state: StateStore) -> MCPService:
    oauth_store = OAuthStore(
        settings.data_dir / "oauth_store.json",
        settings.signing_secret,
        settings.public_base_url,
        replay_grace_seconds=settings.replay_grace_seconds,
    )
    oauth_store.ensure_static_client(
        settings.static_client_id,
        settings.static_client_secret_value,
        settings.static_client_redirect_uris,
    )
    provider = LocalOwnerProvider(settings, oauth_store)
    auth = build_auth_settings(settings)
    server = MCPServer(
        name="gemini-pc",
        title="Gemini PC Control",
        version=settings.version,
        instructions=(
            "本机 Windows 控制面板：文件、传输、Shell/后台任务与系统监控工具。"
            "跨文件只读分析优先 run_readonly_workspace_script（免确认），"
            "批量可逆修改用 run_workspace_script，单文件小改用 read_file/edit_file；"
            "脚本内用 ws.help() 查接口与沙箱规则。"
        ),
        auth=auth,
        auth_server_provider=provider,
    )
    deps = ToolDeps.build(settings, state)
    register_tools(server, deps)
    mcp_app = server.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        transport_security=build_transport_security(settings),
    )
    extra_routes = build_public_routes(settings, provider)
    middleware = [
        Middleware(
            AuthenticationMiddleware,
            backend=BearerAuthBackend(
                ProviderTokenVerifier(provider),
                resource_server_url=AnyHttpUrl(settings.resource_url) if auth.validate_token_resource else None,
            ),
        ),
        Middleware(AuthContextMiddleware),
    ]
    logger.info(
        "MCP 服务已构建: issuer=%s resource=%s",
        settings.public_base_url, settings.resource_url,
    )
    return MCPService(
        server=server,
        provider=provider,
        oauth_store=oauth_store,
        mcp_app=mcp_app,
        deps=deps,
        extra_routes=extra_routes,
        middleware=middleware,
    )
