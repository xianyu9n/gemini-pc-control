"""Pure ASGI middleware for the public port.

The SDK's own AuthenticationMiddleware + RequireAuthMiddleware (also pure ASGI)
perform the real bearer validation.  This gate exists to:

* reject anonymous /mcp requests before they reach the transport, with the
  RFC 9728 *root* metadata URL the spec requires in WWW-Authenticate;
* keep 401 responses cheap and explicit.

It never buffers a response body, so SSE streams are unaffected.
"""

from __future__ import annotations

import json
from typing import Any


class BearerAuthGate:
    """Require a Bearer credential on /mcp; everything else passes through."""

    def __init__(self, app: Any, *, metadata_url: str, mcp_path: str = "/mcp") -> None:
        self.app = app
        self.metadata_url = metadata_url
        self.mcp_path = mcp_path

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope.get("path") != self.mcp_path:
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        authorization = headers.get("authorization") or ""
        if authorization.lower().startswith("bearer ") and authorization[7:].strip():
            await self.app(scope, receive, send)
            return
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
