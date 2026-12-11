"""Pure ASGI middleware for the public port.

The SDK's own AuthenticationMiddleware + RequireAuthMiddleware (also pure ASGI)
perform the real bearer validation.  This gate exists to:

* reject anonymous /mcp (and /mcp/*) requests before they reach the transport,
  with the RFC 9728 *root* metadata URL the spec requires in WWW-Authenticate;
* keep 401 responses cheap and explicit without duplicating header dicts.

It never buffers a response body, so SSE streams are unaffected.
"""

from __future__ import annotations

import json
import logging
from typing import Any

logger = logging.getLogger("src.oauth.middleware")


class BearerAuthGate:
    """Require a Bearer credential on /mcp (and /mcp/*); everything else passes through."""

    def __init__(self, app: Any, *, metadata_url: str, mcp_path: str = "/mcp") -> None:
        self.app = app
        self.metadata_url = metadata_url
        self.mcp_path = mcp_path.rstrip("/") or "/mcp"

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path") or ""
        if path != self.mcp_path and not path.startswith(self.mcp_path + "/"):
            await self.app(scope, receive, send)
            return
        authorization = ""
        for raw_k, raw_v in scope.get("headers", []):
            if raw_k.lower() == b"authorization":
                authorization = raw_v.decode("latin-1")
                break
        if authorization.lower().startswith("bearer ") and authorization[7:].strip():
            await self.app(scope, receive, send)
            return
        if not authorization:
            reason = "missing_authorization_header"
        elif not authorization.lower().startswith("bearer "):
            scheme = authorization.split(None, 1)[0][:16]
            reason = f"unsupported_auth_scheme:{scheme}"
        else:
            reason = "empty_bearer_token"
        client = scope.get("client") or ("-", 0)
        logger.warning(
            "拒绝 %s 请求 (401): reason=%s method=%s client=%s",
            path,
            reason,
            scope.get("method", "?"),
            client[0],
        )
        body = json.dumps(
            {"error": "invalid_token", "error_description": "Authentication required"},
            ensure_ascii=False,
        ).encode("utf-8")
        challenge = (
            'Bearer error="invalid_token", error_description="Authentication required", '
            'resource_metadata="' + self.metadata_url + '"'
        )
        await send({
            "type": "http.response.start",
            "status": 401,
            "headers": [
                (b"content-type", b"application/json; charset=utf-8"),
                (b"content-length", str(len(body)).encode()),
                (b"www-authenticate", challenge.encode()),
                (b"cache-control", b"no-store"),
            ],
        })
        await send({"type": "http.response.body", "body": body})
