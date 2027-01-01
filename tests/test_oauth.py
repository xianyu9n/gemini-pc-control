"""Milestone 2 acceptance: OAuth 2.1 discovery, DCR, PKCE, approval page,
refresh rotation, replay-driven family revocation and pure-ASGI bearer protection.
"""

from __future__ import annotations

import base64
import hashlib
import html as html_module
import json
import re
import secrets
import time
from typing import Any, AsyncIterator
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from mcp.server.auth.provider import RefreshToken

from src.config import Settings, StateStore
from src.main_server import DualPortServer
from src.mcp_server.server import build_service
from src.oauth.store import (
    ACCESS_TOKEN_TTL,
    AttemptLimiter,
    LocalOwnerProvider,
    OAuthStore,
)

REDIRECT_URI = "https://gemini.google.com/callback"
STATE = "state-xyz"
PASSWORD = "unit-test-password-123"


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")
    return verifier, challenge


class LiveOAuth:
    def __init__(self, settings: Settings, store: StateStore, service: Any, client: httpx.AsyncClient) -> None:
        self.settings = settings
        self.store = store
        self.service = service
        self.client = client


@pytest.fixture
async def oauth(settings: Settings, store: StateStore) -> AsyncIterator[LiveOAuth]:
    service = build_service(settings, store)
    server = DualPortServer.from_settings(
        settings,
        store,
        mcp_app=service.mcp_app,
        extra_public_routes=service.extra_routes,
        public_middleware=service.middleware,
    )
    await server.start()
    async with httpx.AsyncClient(
        base_url=settings.public_base_url, timeout=15.0, trust_env=False
    ) as client:
        yield LiveOAuth(settings, store, service, client)
    await server.stop()


async def register(oauth: LiveOAuth, redirect_uri: str = REDIRECT_URI) -> dict[str, Any]:
    response = await oauth.client.post(
        "/register",
        json={
            "redirect_uris": [redirect_uri],
            "client_name": "Gemini 探针",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_post",
        },
    )
    assert response.status_code == 201, response.text
    payload = response.json()
    assert payload["client_id"]
    assert payload["client_secret"]
    return payload


async def authorize(oauth: LiveOAuth, client: dict[str, Any], challenge: str,
                    redirect_uri: str = REDIRECT_URI, state: str = STATE) -> str:
    response = await oauth.client.get(
        "/authorize",
        params={
            "client_id": client["client_id"],
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
        },
        follow_redirects=False,
    )
    assert response.status_code == 302, response.text
    location = response.headers["location"]
    assert "/approve?ticket=" in location, location
    return parse_qs(urlsplit(location).query)["ticket"][0]


async def approve(oauth: LiveOAuth, ticket: str, *, password: str = PASSWORD,
                  action: str = "approve") -> httpx.Response:
    return await oauth.client.post(
        "/approve",
        data={"ticket": ticket, "password": password, "action": action},
        follow_redirects=False,
    )


def redirect_target(response: httpx.Response) -> str:
    """Return where an /approve response sends the browser.

    A success/deny now returns a 200 result page carrying the callback URL in a
    <meta http-equiv=refresh> (and a manual link) instead of a cross-origin 302,
    because some browsers abort the latter after a form POST.  A replayed
    already-handled ticket still returns a plain 302 with a Location header.
    """
    if response.status_code == 302:
        return response.headers["location"]
    assert response.status_code in {200, 401}, response.text
    match = re.search(r'http-equiv="refresh"\s+content="0;\s*url=([^"]+)"', response.text)
    assert match is not None, response.text
    return html_module.unescape(match.group(1))


async def token(oauth: LiveOAuth, client: dict[str, Any], **form: str) -> httpx.Response:
    payload = {
        "client_id": client["client_id"],
        "client_secret": client["client_secret"],
    }
    payload.update(form)
    return await oauth.client.post("/token", data=payload)


async def full_token_flow(oauth: LiveOAuth, *, verifier: str | None = None) -> tuple[dict, dict, str | None]:
    client = await register(oauth)
    verifier_local, challenge = pkce_pair()
    verifier = verifier or verifier_local
    ticket = await authorize(oauth, client, challenge)
    response = await approve(oauth, ticket)
    location = redirect_target(response)
    query = parse_qs(urlsplit(location).query)
    assert "code" in query, location
    assert query["state"][0] == STATE
    assert query["iss"][0] == oauth.settings.public_base_url
    token_resp = await token(
        oauth,
        client,
        grant_type="authorization_code",
        code=query["code"][0],
        redirect_uri=REDIRECT_URI,
        code_verifier=verifier,
    )
    return client, token_resp.json(), query["code"][0]


# ---------------------------------------------------------------------------
# Discovery (RFC 8414 / RFC 9728)
# ---------------------------------------------------------------------------
async def test_authorization_server_metadata(oauth: LiveOAuth) -> None:
    response = await oauth.client.get("/.well-known/oauth-authorization-server")
    assert response.status_code == 200
    meta = response.json()
    assert meta["issuer"] == oauth.settings.public_base_url
    assert meta["authorization_endpoint"].endswith("/authorize")
    assert meta["token_endpoint"].endswith("/token")
    assert meta["registration_endpoint"].endswith("/register")
    assert meta["revocation_endpoint"].endswith("/revoke")
    assert meta["code_challenge_methods_supported"] == ["S256"]
    assert set(meta["grant_types_supported"]) == {"authorization_code", "refresh_token"}
    assert meta["response_types_supported"] == ["code"]


async def test_protected_resource_metadata_both_paths(oauth: LiveOAuth) -> None:
    root = await oauth.client.get("/.well-known/oauth-protected-resource")
    suffixed = await oauth.client.get("/.well-known/oauth-protected-resource/mcp")
    for response in (root, suffixed):
        assert response.status_code == 200
        payload = response.json()
        assert payload["resource"] == oauth.settings.resource_url
        assert payload["authorization_servers"] == [oauth.settings.public_base_url]
        assert payload["bearer_methods_supported"] == ["header"]


# ---------------------------------------------------------------------------
# Bearer protection
# ---------------------------------------------------------------------------
async def test_mcp_requires_bearer(oauth: LiveOAuth) -> None:
    response = await oauth.client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert response.status_code == 401
    challenge = response.headers["www-authenticate"]
    assert 'error="invalid_token"' in challenge
    assert 'resource_metadata="' + oauth.settings.protected_resource_url + '"' in challenge
    assert response.json()["error_description"] == "Authentication required"


async def test_mcp_rejects_bogus_token(oauth: LiveOAuth) -> None:
    response = await oauth.client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        headers={"Authorization": "Bearer totally-invalid", "Accept": "application/json, text/event-stream"},
    )
    assert response.status_code == 401


# ---------------------------------------------------------------------------
# DCR + approval page
# ---------------------------------------------------------------------------
async def test_dcr_returns_client_secret(oauth: LiveOAuth) -> None:
    client = await register(oauth)
    assert client["token_endpoint_auth_method"] == "client_secret_post"
    assert client["grant_types"] == ["authorization_code", "refresh_token"]
    assert client["redirect_uris"] == [REDIRECT_URI]


async def test_dcr_rejects_non_https_public_redirect(oauth: LiveOAuth) -> None:
    response = await oauth.client.post(
        "/register",
        json={
            "redirect_uris": ["http://evil.example/callback"],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
        },
    )
    assert response.status_code == 400
    assert response.json()["error"] == "invalid_redirect_uri"


async def test_authorize_redirects_to_chinese_approval_page(oauth: LiveOAuth) -> None:
    client = await register(oauth)
    _verifier, challenge = pkce_pair()
    ticket = await authorize(oauth, client, challenge)
    page = await oauth.client.get("/approve", params={"ticket": ticket})
    assert page.status_code == 200
    assert "text/html" in page.headers["content-type"]
    assert "允许 Gemini 连接这台电脑" in page.text
    assert "批准授权" in page.text
    assert "拒绝" in page.text
    assert "Gemini 探针" in page.text
    assert "OWNER_APPROVAL_PASSWORD" in page.text
    assert page.headers["cache-control"] == "no-store"


async def test_authorize_rejects_unregistered_redirect(oauth: LiveOAuth) -> None:
    client = await register(oauth)
    _verifier, challenge = pkce_pair()
    response = await oauth.client.get(
        "/authorize",
        params={
            "client_id": client["client_id"],
            "redirect_uri": "https://evil.example/steal",
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": STATE,
        },
        follow_redirects=False,
    )
    assert response.status_code in {400, 302}
    if response.status_code == 400:
        assert response.json()["error"] == "invalid_request"


async def test_duplicate_approve_submit_replays_redirect(oauth: LiveOAuth) -> None:
    """A double submit of the approval form (double click / browser resubmit)
    must replay the original 302, not strand the user on a 410."""
    client = await register(oauth)
    verifier, challenge = pkce_pair()
    ticket = await authorize(oauth, client, challenge)

    first = await approve(oauth, ticket)
    first_location = redirect_target(first)
    assert "code=" in first_location

    second = await approve(oauth, ticket)
    assert redirect_target(second) == first_location

    # The replayed code is still the single one that Gemini will exchange.
    code = parse_qs(urlsplit(first_location).query)["code"][0]
    token_resp = await token(
        oauth, client, grant_type="authorization_code", code=code,
        redirect_uri=REDIRECT_URI, code_verifier=verifier,
    )
    assert token_resp.status_code == 200
    assert token_resp.json()["access_token"]


async def test_duplicate_deny_submit_replays_redirect(oauth: LiveOAuth) -> None:
    client = await register(oauth)
    _verifier, challenge = pkce_pair()
    ticket = await authorize(oauth, client, challenge)
    first = await approve(oauth, ticket, password="", action="deny")
    first_target = redirect_target(first)
    second = await approve(oauth, ticket, password="", action="deny")
    assert redirect_target(second) == first_target


async def test_approval_page_csp_allows_redirect_origin(oauth: LiveOAuth) -> None:
    """The approval form 302s to the client's redirect_uri; the page CSP must
    permit form-action to that origin or the browser aborts the navigation
    (observed as '点击批准授权后没有反应' / net::ERR_ABORTED)."""
    client = await register(oauth)
    _verifier, challenge = pkce_pair()
    ticket = await authorize(oauth, client, challenge)
    page = await oauth.client.get("/approve", params={"ticket": ticket})
    assert page.status_code == 200
    csp = page.headers.get("content-security-policy", "")
    assert "form-action" in csp
    # REDIRECT_URI host must be an allowed form-action source.
    assert "https://gemini.google.com" in csp, csp


async def test_approval_page_reload_after_approval_resumes_redirect(oauth: LiveOAuth) -> None:
    """Reloading the approval page after approval must resume the OAuth flow
    (302 back to Gemini with the same code), not show 授权请求已失效."""
    client = await register(oauth)
    verifier, challenge = pkce_pair()
    ticket = await authorize(oauth, client, challenge)
    posted = await approve(oauth, ticket)
    location = redirect_target(posted)

    # Browser reload of /approve?ticket=... after the form was submitted.
    reloaded = await oauth.client.get("/approve", params={"ticket": ticket}, follow_redirects=False)
    assert reloaded.status_code == 302
    assert reloaded.headers["location"] == location

    # ...and the flow completes with the resumed code.
    code = parse_qs(urlsplit(location).query)["code"][0]
    token_resp = await token(
        oauth, client, grant_type="authorization_code", code=code,
        redirect_uri=REDIRECT_URI, code_verifier=verifier,
    )
    assert token_resp.status_code == 200


async def test_deny_redirects_with_access_denied(oauth: LiveOAuth) -> None:
    client = await register(oauth)
    _verifier, challenge = pkce_pair()
    ticket = await authorize(oauth, client, challenge)
    response = await approve(oauth, ticket, password="", action="deny")
    location = redirect_target(response)
    query = parse_qs(urlsplit(location).query)
    assert query["error"][0] == "access_denied"
    assert query["state"][0] == STATE
    assert query["iss"][0] == oauth.settings.public_base_url


async def test_wrong_password_five_times_locks_429(oauth: LiveOAuth) -> None:
    client = await register(oauth)
    _verifier, challenge = pkce_pair()
    ticket = await authorize(oauth, client, challenge)
    for attempt in range(1, 6):
        response = await approve(oauth, ticket, password="wrong-password")
        if attempt < 5:
            assert response.status_code == 401, response.text
            assert "密码不正确" in response.text
        else:
            assert response.status_code == 429
            assert "Retry-After" in response.headers
            assert "尝试次数过多" in response.text
    locked_page = await oauth.client.get("/approve", params={"ticket": ticket})
    assert locked_page.status_code == 429
    blocked = await approve(oauth, ticket)
    assert blocked.status_code == 429


async def test_ticket_is_single_use(oauth: LiveOAuth) -> None:
    """A ticket mints exactly one code. A resubmit replays that same redirect
    (idempotent) rather than 410 -- see test_duplicate_approve_submit_replays_redirect."""
    client = await register(oauth)
    verifier, challenge = pkce_pair()
    ticket = await authorize(oauth, client, challenge)
    first = await approve(oauth, ticket)
    first_code = parse_qs(urlsplit(redirect_target(first)).query)["code"][0]

    second = await approve(oauth, ticket)
    # Replay: identical code, not a freshly minted one.
    assert parse_qs(urlsplit(redirect_target(second)).query)["code"][0] == first_code

    # The single code is still consumable only once.
    ok = await token(
        oauth, client, grant_type="authorization_code", code=first_code,
        redirect_uri=REDIRECT_URI, code_verifier=verifier,
    )
    assert ok.status_code == 200
    replayed = await token(
        oauth, client, grant_type="authorization_code", code=first_code,
        redirect_uri=REDIRECT_URI, code_verifier=verifier,
    )
    assert replayed.status_code == 400
    assert replayed.json()["error"] == "invalid_grant"


async def test_unknown_ticket_is_410(oauth: LiveOAuth) -> None:
    response = await oauth.client.get("/approve", params={"ticket": "not-a-ticket"})
    assert response.status_code == 410


# ---------------------------------------------------------------------------
# Token endpoint
# ---------------------------------------------------------------------------
async def test_authorization_code_with_pkce(oauth: LiveOAuth) -> None:
    client, tokens, _code = await full_token_flow(oauth)
    assert tokens["token_type"] == "Bearer"
    assert ACCESS_TOKEN_TTL == 86400
    assert tokens["expires_in"] == ACCESS_TOKEN_TTL
    assert tokens["refresh_token"]
    assert "mcp" in (tokens.get("scope") or "")


async def test_wrong_pkce_verifier_rejected(oauth: LiveOAuth) -> None:
    client = await register(oauth)
    _verifier, challenge = pkce_pair()
    ticket = await authorize(oauth, client, challenge)
    response = await approve(oauth, ticket)
    code = parse_qs(urlsplit(redirect_target(response)).query)["code"][0]
    bad = await token(
        oauth, client, grant_type="authorization_code", code=code,
        redirect_uri=REDIRECT_URI, code_verifier="wrong-verifier",
    )
    assert bad.status_code == 400
    assert bad.json()["error"] == "invalid_grant"
    assert "incorrect code_verifier" in bad.json()["error_description"]


async def test_code_is_single_use(oauth: LiveOAuth) -> None:
    client, _tokens, code = await full_token_flow(oauth)
    _v2, _c2 = pkce_pair()
    # The verifier of the original exchange is unknown here; a replay is rejected
    # before PKCE by the missing code record.
    replay = await token(
        oauth, client, grant_type="authorization_code", code=code,
        redirect_uri=REDIRECT_URI, code_verifier="anything",
    )
    assert replay.status_code == 400
    assert replay.json()["error"] == "invalid_grant"


async def test_bearer_token_calls_mcp(oauth: LiveOAuth) -> None:
    _client, tokens, _code = await full_token_flow(oauth)
    headers = {
        "Authorization": "Bearer " + tokens["access_token"],
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2025-06-18",
    }
    init = await oauth.client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "pytest", "version": "1"}},
        },
    )
    assert init.status_code == 200
    assert "protocolVersion" in init.text or "result" in init.text
    tools = await oauth.client.post(
        "/mcp", headers=headers,
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    )
    assert tools.status_code == 200
    assert "result" in tools.text


async def test_refresh_rotation_then_replay_revokes_family(oauth: LiveOAuth) -> None:
    # Strict mode for this test: grace would otherwise tolerate the stale replay.
    oauth.service.oauth_store.replay_grace_seconds = 0
    client, tokens, _code = await full_token_flow(oauth)
    rotated = await token(oauth, client, grant_type="refresh_token", refresh_token=tokens["refresh_token"])
    assert rotated.status_code == 200
    new_tokens = rotated.json()
    assert new_tokens["refresh_token"] != tokens["refresh_token"]
    assert new_tokens["access_token"] != tokens["access_token"]

    stale = await token(oauth, client, grant_type="refresh_token", refresh_token=tokens["refresh_token"])
    assert stale.status_code == 400
    assert stale.json()["error"] == "invalid_grant"

    replay_again = await token(oauth, client, grant_type="refresh_token", refresh_token=new_tokens["refresh_token"])
    assert replay_again.status_code == 400
    assert replay_again.json()["error"] == "invalid_grant"

    headers = {"Authorization": "Bearer " + new_tokens["access_token"]}
    check = await oauth.client.post(
        "/mcp", headers=headers,
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
    )
    assert check.status_code == 401


async def test_revocation_endpoint(oauth: LiveOAuth) -> None:
    client, tokens, _code = await full_token_flow(oauth)
    response = await oauth.client.post(
        "/revoke",
        data={"token": tokens["access_token"], "client_id": client["client_id"], "client_secret": client["client_secret"]},
    )
    assert response.status_code == 200
    check = await oauth.client.post(
        "/mcp",
        headers={"Authorization": "Bearer " + tokens["access_token"]},
        json={"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}},
    )
    assert check.status_code == 401


@pytest.mark.parametrize("revoke_field", ["refresh_token", "access_token"])
async def test_revocation_invalidates_previously_rotated_refresh_token(
    oauth: LiveOAuth, revoke_field: str
) -> None:
    """Revoking a family via POST /revoke must prevent grace replay of prior rotated tokens."""
    assert oauth.service.oauth_store.replay_grace_seconds > 0
    client, tokens1, _code = await full_token_flow(oauth)

    rotated = await token(oauth, client, grant_type="refresh_token", refresh_token=tokens1["refresh_token"])
    assert rotated.status_code == 200
    tokens2 = rotated.json()

    revoked = await oauth.client.post(
        "/revoke",
        data={
            "token": tokens2[revoke_field],
            "client_id": client["client_id"],
            "client_secret": client["client_secret"],
        },
    )
    assert revoked.status_code == 200

    # Submitting previously rotated R1 within grace window must fail with invalid_grant.
    res = await token(oauth, client, grant_type="refresh_token", refresh_token=tokens1["refresh_token"])
    assert res.status_code == 400
    assert res.json()["error"] == "invalid_grant"

    # R2 and A2 must also remain rejected.
    res_r2 = await token(oauth, client, grant_type="refresh_token", refresh_token=tokens2["refresh_token"])
    assert res_r2.status_code == 400
    assert res_r2.json()["error"] == "invalid_grant"

    check = await oauth.client.post(
        "/mcp",
        headers={"Authorization": "Bearer " + tokens2["access_token"]},
        json={"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}},
    )
    assert check.status_code == 401


async def test_multihop_replay_detection_invalidates_intermediate_rotated_tokens(oauth: LiveOAuth) -> None:
    """When R1 triggers refresh_replay after R1 -> R2 -> R3, intermediate rotated R2 cannot resurrect the family."""
    oauth.service.oauth_store.replay_grace_seconds = 3600
    oauth.service.oauth_store.max_grace_replays = 1
    client, tokens1, _code = await full_token_flow(oauth)

    res2 = await token(oauth, client, grant_type="refresh_token", refresh_token=tokens1["refresh_token"])
    assert res2.status_code == 200
    tokens2 = res2.json()

    res3 = await token(oauth, client, grant_type="refresh_token", refresh_token=tokens2["refresh_token"])
    assert res3.status_code == 200
    tokens3 = res3.json()

    # First replay of R1 consumes the single allowed grace replay.
    grace = await token(oauth, client, grant_type="refresh_token", refresh_token=tokens1["refresh_token"])
    assert grace.status_code == 200

    # Second replay of R1 exceeds max_grace_replays and revokes the entire family.
    detected = await token(oauth, client, grant_type="refresh_token", refresh_token=tokens1["refresh_token"])
    assert detected.status_code == 400
    assert detected.json()["error"] == "invalid_grant"

    # Previously rotated intermediate R2 must also be rejected and cannot resurrect the family.
    res_r2 = await token(oauth, client, grant_type="refresh_token", refresh_token=tokens2["refresh_token"])
    assert res_r2.status_code == 400
    assert res_r2.json()["error"] == "invalid_grant"

    res_r3 = await token(oauth, client, grant_type="refresh_token", refresh_token=tokens3["refresh_token"])
    assert res_r3.status_code == 400
    assert res_r3.json()["error"] == "invalid_grant"


# ---------------------------------------------------------------------------
# Store / limiter unit tests
# ---------------------------------------------------------------------------
def test_store_persists_hashes_only(tmp_path) -> None:
    store = OAuthStore(tmp_path / "oauth_store.json", "f" * 64, "http://127.0.0.1:18765")
    code = store.issue_authorization_code(
        client_id="cid", scopes=["mcp"], code_challenge="challenge",
        redirect_uri=REDIRECT_URI, redirect_uri_provided_explicitly=True, resource="http://127.0.0.1:18765/mcp",
    )
    raw = (tmp_path / "oauth_store.json").read_text(encoding="utf-8")
    assert code not in raw
    client_id = "cid"
    assert client_id in raw
    assert json.loads(raw)["version"] == 1


def test_store_family_revocation(tmp_path) -> None:
    store = OAuthStore(tmp_path / "oauth_store.json", "f" * 64, "http://127.0.0.1:18765", replay_grace_seconds=0)
    code = store.issue_authorization_code("cid", ["mcp"], "chal", REDIRECT_URI, True, "http://127.0.0.1:18765/mcp")
    loaded = store.load_authorization_code("cid", code)
    assert loaded is not None
    tokens = store.exchange_authorization_code(loaded)
    refresh = store.load_refresh_token("cid", tokens.refresh_token)
    assert refresh is not None
    rotated = store.exchange_refresh_token(refresh, ["mcp"])
    assert store.load_access_token(rotated.access_token) is not None
    # Replay the old refresh token: the whole family is revoked.
    assert store.load_refresh_token("cid", tokens.refresh_token) is None
    assert store.load_access_token(rotated.access_token) is None


def test_store_replay_grace_allows_concurrent_holders(tmp_path) -> None:
    """Default grace: a just-rotated refresh token can be re-exchanged (multiple
    conversations on one connector) without revoking the family, while an
    explicit revocation still kills everything."""
    store = OAuthStore(tmp_path / "oauth_store.json", "f" * 64, "http://127.0.0.1:18765")
    assert store.replay_grace_seconds > 0
    code = store.issue_authorization_code("cid", ["mcp"], "chal", REDIRECT_URI, True, "http://127.0.0.1:18765/mcp")
    loaded = store.load_authorization_code("cid", code)
    assert loaded is not None
    tokens = store.exchange_authorization_code(loaded)
    refresh = store.load_refresh_token("cid", tokens.refresh_token)
    assert refresh is not None
    rotated = store.exchange_refresh_token(refresh, ["mcp"])

    # Conversation B still holds generation-1: within grace, both load + exchange succeed.
    stale = store.load_refresh_token("cid", tokens.refresh_token)
    assert stale is not None
    again = store.exchange_refresh_token(stale, ["mcp"])
    assert again.access_token != rotated.access_token
    # Family alive: the first generation's access token still validates.
    assert store.load_access_token(rotated.access_token) is not None
    # The exchanged (generation-1) record keeps its original rotation timestamp:
    # grace must not slide forward, so once past the window it is a real replay.
    old = store._tokens[store._digest(tokens.refresh_token)]
    assert old.revoked_at is not None and old.reason == "rotated"

    # Explicit /revoke is never inside grace: whole family dies.
    store.revoke(RefreshToken(token=again.refresh_token, client_id="cid", scopes=["mcp"]))
    assert store.load_access_token(rotated.access_token) is None


def test_store_replay_grace_window_expires(tmp_path) -> None:
    """Past the grace window a rotated-token replay revokes the family (anti-theft)."""
    store = OAuthStore(tmp_path / "oauth_store.json", "f" * 64, "http://127.0.0.1:18765", replay_grace_seconds=3600)
    code = store.issue_authorization_code("cid", ["mcp"], "chal", REDIRECT_URI, True, "http://127.0.0.1:18765/mcp")
    loaded = store.load_authorization_code("cid", code)
    assert loaded is not None
    tokens = store.exchange_authorization_code(loaded)
    refresh = store.load_refresh_token("cid", tokens.refresh_token)
    assert refresh is not None
    rotated = store.exchange_refresh_token(refresh, ["mcp"])

    # Simulate the rotation happening 2 hours ago (beyond the 1 h window).
    digest = store._digest(tokens.refresh_token)
    store._tokens[digest].revoked_at = int(time.time()) - 7200

    assert store.load_refresh_token("cid", tokens.refresh_token) is None
    assert store.load_access_token(rotated.access_token) is None


def test_store_replay_grace_caps_replay_count(tmp_path) -> None:
    """Even within the grace window, replaying a rotated token past max_grace_replays revokes the family."""
    store = OAuthStore(
        tmp_path / "oauth_store.json",
        "f" * 64,
        "http://127.0.0.1:18765",
        replay_grace_seconds=3600,
        max_grace_replays=2,
    )
    code = store.issue_authorization_code("cid", ["mcp"], "chal", REDIRECT_URI, True, "http://127.0.0.1:18765/mcp")
    loaded = store.load_authorization_code("cid", code)
    assert loaded is not None
    tokens = store.exchange_authorization_code(loaded)
    refresh = store.load_refresh_token("cid", tokens.refresh_token)
    assert refresh is not None
    rotated = store.exchange_refresh_token(refresh, ["mcp"])

    for _ in range(2):
        stale = store.load_refresh_token("cid", tokens.refresh_token)
        assert stale is not None
        store.exchange_refresh_token(stale, ["mcp"])

    assert store.load_refresh_token("cid", tokens.refresh_token) is None
    assert store.load_access_token(rotated.access_token) is None


def test_store_revoke_family_overwrites_rotated_tokens(tmp_path) -> None:
    """Explicit revocation strips 'rotated' from prior refresh tokens so grace replay cannot resurrect the family."""
    from mcp.server.auth.provider import TokenError

    store = OAuthStore(tmp_path / "oauth_store.json", "f" * 64, "http://127.0.0.1:18765", replay_grace_seconds=3600)
    code = store.issue_authorization_code("cid", ["mcp"], "chal", REDIRECT_URI, True, "http://127.0.0.1:18765/mcp")
    loaded = store.load_authorization_code("cid", code)
    assert loaded is not None
    t1 = store.exchange_authorization_code(loaded)
    assert t1.refresh_token is not None

    r1_model = store.load_refresh_token("cid", t1.refresh_token)
    assert r1_model is not None
    t2 = store.exchange_refresh_token(r1_model, ["mcp"])
    assert t2.refresh_token is not None

    store.revoke(RefreshToken(token=t2.refresh_token, client_id="cid", scopes=["mcp"]))

    r1_record = store._tokens[store._digest(t1.refresh_token)]
    assert r1_record.revoked_at is not None
    assert r1_record.reason == "revoked"
    assert store.load_refresh_token("cid", t1.refresh_token) is None
    with pytest.raises(TokenError) as exc_info:
        store.exchange_refresh_token(
            RefreshToken(token=t1.refresh_token, client_id="cid", scopes=["mcp"]),
            ["mcp"],
        )
    assert exc_info.value.error == "invalid_grant"


def test_store_grace_replay_rejects_legacy_partially_revoked_family(tmp_path) -> None:
    """Defense in depth: legacy persisted stores where R1 is still 'rotated' while R2 is 'revoked' reject grace replay."""
    from mcp.server.auth.provider import TokenError

    store_path = tmp_path / "oauth_store.json"
    store = OAuthStore(store_path, "f" * 64, "http://127.0.0.1:18765", replay_grace_seconds=3600)
    code = store.issue_authorization_code("cid", ["mcp"], "chal", REDIRECT_URI, True, "http://127.0.0.1:18765/mcp")
    loaded = store.load_authorization_code("cid", code)
    assert loaded is not None
    t1 = store.exchange_authorization_code(loaded)
    assert t1.refresh_token is not None

    r1_model = store.load_refresh_token("cid", t1.refresh_token)
    assert r1_model is not None
    t2 = store.exchange_refresh_token(r1_model, ["mcp"])
    assert t2.refresh_token is not None

    store.revoke(RefreshToken(token=t2.refresh_token, client_id="cid", scopes=["mcp"]))

    # Simulate legacy persisted oauth_store.json where R1 kept reason="rotated" after family revocation.
    raw = json.loads(store_path.read_text(encoding="utf-8"))
    r1_digest = store._digest(t1.refresh_token)
    raw["tokens"][r1_digest]["reason"] = "rotated"
    store_path.write_text(json.dumps(raw) + "\n", encoding="utf-8")

    reloaded = OAuthStore(store_path, "f" * 64, "http://127.0.0.1:18765", replay_grace_seconds=3600)
    assert reloaded._tokens[r1_digest].reason == "rotated"
    assert reloaded._tokens[r1_digest].family_id in reloaded._revoked_families
    assert not reloaded._is_grace_replay(reloaded._tokens[r1_digest], int(time.time()))

    with pytest.raises(TokenError) as exc_info:
        reloaded.exchange_refresh_token(
            RefreshToken(token=t1.refresh_token, client_id="cid", scopes=["mcp"]),
            ["mcp"],
        )
    assert exc_info.value.error == "invalid_grant"
    assert reloaded.load_refresh_token("cid", t1.refresh_token) is None
    assert reloaded._tokens[r1_digest].reason == "refresh_replay"


def test_store_multihop_refresh_replay_invalidates_intermediate_rotated(tmp_path) -> None:
    """In R1 -> R2 -> R3, exceeding max_grace_replays on R1 must invalidate intermediate rotated R2 as well."""
    store = OAuthStore(
        tmp_path / "oauth_store.json",
        "f" * 64,
        "http://127.0.0.1:18765",
        replay_grace_seconds=3600,
        max_grace_replays=1,
    )
    code = store.issue_authorization_code("cid", ["mcp"], "chal", REDIRECT_URI, True, "http://127.0.0.1:18765/mcp")
    loaded = store.load_authorization_code("cid", code)
    assert loaded is not None
    t1 = store.exchange_authorization_code(loaded)
    assert t1.refresh_token is not None

    r1_model = store.load_refresh_token("cid", t1.refresh_token)
    assert r1_model is not None
    t2 = store.exchange_refresh_token(r1_model, ["mcp"])
    assert t2.refresh_token is not None

    r2_model = store.load_refresh_token("cid", t2.refresh_token)
    assert r2_model is not None
    t3 = store.exchange_refresh_token(r2_model, ["mcp"])
    assert t3.refresh_token is not None

    # Consume the single grace replay on R1, then trigger refresh_replay.
    r1_grace = store.load_refresh_token("cid", t1.refresh_token)
    assert r1_grace is not None
    store.exchange_refresh_token(r1_grace, ["mcp"])

    assert store.load_refresh_token("cid", t1.refresh_token) is None
    assert store._tokens[store._digest(t2.refresh_token)].reason == "refresh_replay"
    assert store.load_refresh_token("cid", t2.refresh_token) is None
    assert store.load_refresh_token("cid", t3.refresh_token) is None
    assert store.load_access_token(t3.access_token) is None


def test_attempt_limiter_locks_and_recovers() -> None:
    limiter = AttemptLimiter(max_failures=3, lock_seconds=120.0, window_seconds=60.0, global_max_failures=100)
    key = "127.0.0.1"
    for _ in range(2):
        assert limiter.record_failure(key) == 0.0
    remaining = limiter.record_failure(key)
    assert remaining > 100.0
    assert limiter.remaining_lock(key) > 100.0
    limiter.reset()
    assert limiter.remaining_lock(key) == 0.0


def test_provider_rejects_http_public_redirect() -> None:
    from mcp.server.auth.provider import RegistrationError

    class FakeSettings:
        public_base_url = "http://127.0.0.1:18765"
        resource_url = "http://127.0.0.1:18765/mcp"

    provider = LocalOwnerProvider.__new__(LocalOwnerProvider)
    provider.settings = FakeSettings()  # type: ignore[assignment]
    from mcp.shared.auth import OAuthClientInformationFull
    from pydantic import AnyUrl

    info = OAuthClientInformationFull(
        client_id="cid",
        redirect_uris=[AnyUrl("http://evil.example/cb")],
        grant_types=["authorization_code"],
        response_types=["code"],
    )
    import asyncio

    with pytest.raises(RegistrationError):
        asyncio.run(LocalOwnerProvider.register_client(provider, info))


async def test_bearer_auth_gate_logs_secret_free_reasons(caplog: pytest.LogCaptureFixture) -> None:
    import logging

    from src.oauth.middleware import BearerAuthGate

    async def _ok_app(scope: dict, receive: Any, send: Any) -> None:
        raise AssertionError("should not reach app")

    gate = BearerAuthGate(_ok_app, metadata_url="https://example.test/.well-known/oauth-protected-resource")
    caplog.set_level(logging.WARNING, logger="src.oauth.middleware")

    async def _call(headers: list[tuple[bytes, bytes]]) -> int:
        status = 0

        async def _send(msg: dict[str, Any]) -> None:
            nonlocal status
            if msg["type"] == "http.response.start":
                status = msg["status"]

        async def _receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        await gate(
            {"type": "http", "method": "POST", "path": "/mcp", "headers": headers, "client": ("10.0.0.1", 1234)},
            _receive,
            _send,
        )
        return status

    assert await _call([]) == 401
    assert await _call([(b"authorization", b"Basic super-secret-cred")]) == 401
    assert await _call([(b"authorization", b"Bearer   ")]) == 401

    messages = [r.getMessage() for r in caplog.records if r.name == "src.oauth.middleware"]
    assert any("reason=missing_authorization_header" in m for m in messages)
    assert any("reason=unsupported_auth_scheme:Basic" in m for m in messages)
    assert any("reason=empty_bearer_token" in m for m in messages)
    assert all("super-secret-cred" not in m for m in messages)


def test_store_load_access_token_logs_secret_free_reasons(tmp_path, caplog: pytest.LogCaptureFixture) -> None:
    import logging

    store = OAuthStore(tmp_path / "oauth_store.json", "f" * 64, "http://127.0.0.1:18765")
    code = store.issue_authorization_code("cid-1", ["mcp"], "chal", REDIRECT_URI, True, "http://127.0.0.1:18765/mcp")
    loaded = store.load_authorization_code("cid-1", code)
    assert loaded is not None
    tokens = store.exchange_authorization_code(loaded)
    assert tokens.refresh_token is not None

    caplog.set_level(logging.WARNING, logger="src.oauth.store")
    bogus = "secret-bogus-access-token"
    assert store.load_access_token(bogus) is None
    assert store.load_access_token(tokens.refresh_token) is None

    digest = store._digest(tokens.access_token)
    store._tokens[digest].expires_at = int(time.time()) - 10
    assert store.load_access_token(tokens.access_token) is None

    store._tokens[digest].expires_at = int(time.time()) + 3600
    store._tokens[digest].revoked_at = int(time.time()) - 5
    store._tokens[digest].reason = "revoked"
    assert store.load_access_token(tokens.access_token) is None

    messages = [r.getMessage() for r in caplog.records if r.name == "src.oauth.store"]
    assert any("reason=unknown_token" in m for m in messages)
    assert any("reason=wrong_token_kind" in m for m in messages)
    assert any("reason=expired" in m for m in messages)
    assert any("reason=revoked" in m for m in messages)
    assert all(bogus not in m and tokens.access_token not in m and tokens.refresh_token not in m for m in messages)


def test_store_prune_kind_specific_retention(tmp_path, settings: Settings) -> None:
    """Access and refresh token history have separate retention deadlines."""
    from src.oauth.models import TokenRecord

    store = OAuthStore(tmp_path / "oauth_store.json", settings.signing_secret, settings.public_base_url)
    now = 1_800_000_000
    refresh_retention = store.refresh_ttl + 86400

    store._tokens["acc_expired_old"] = TokenRecord(
        token_hash="acc_expired_old",
        kind="access",
        client_id="cid",
        family_id="fam1",
        expires_at=now - 6,
    )
    store._tokens["acc_expired_grace"] = TokenRecord(
        token_hash="acc_expired_grace",
        kind="access",
        client_id="cid",
        family_id="fam1",
        expires_at=now - 5,
    )
    store._tokens["acc_active"] = TokenRecord(
        token_hash="acc_active",
        kind="access",
        client_id="cid",
        family_id="fam1",
        expires_at=now + 3600,
    )
    store._tokens["ref_rotated_recent"] = TokenRecord(
        token_hash="ref_rotated_recent",
        kind="refresh",
        client_id="cid",
        family_id="fam1",
        expires_at=now - 1000,
        revoked_at=now - 2000,
        reason="rotated",
    )
    store._tokens["ref_expired_ancient"] = TokenRecord(
        token_hash="ref_expired_ancient",
        kind="refresh",
        client_id="cid",
        family_id="fam2",
        expires_at=now - refresh_retention - 1,
        revoked_at=now - refresh_retention - 10,
        reason="rotated",
    )

    with store._lock:
        store._rebuild_indexes_locked()
    removed = store.sweep(now=now)
    assert removed == 2
    assert "acc_expired_old" not in store._tokens
    assert "ref_expired_ancient" not in store._tokens
    assert "acc_expired_grace" in store._tokens
    assert "acc_active" in store._tokens
    assert "ref_rotated_recent" in store._tokens
    # Pruned family is also cleaned from secondary indexes.
    assert "fam2" not in store._family_tokens
    assert "fam2" not in store._revoked_families


@pytest.mark.parametrize("ttl_days", [3, 30])
def test_rotated_history_survives_reload_until_original_deadline(tmp_path, settings: Settings, ttl_days: int) -> None:
    from src.oauth.models import TokenRecord

    day = 86400
    start = 1_800_000_000
    ttl = ttl_days * day
    path = tmp_path / "oauth_store.json"
    first = TokenRecord(
        token_hash="previous", kind="refresh", client_id="cid", family_id="family",
        issued_at=start, expires_at=start + ttl, revoked_at=start + 2 * day, reason="rotated",
    )
    current = TokenRecord(
        token_hash="current", kind="refresh", client_id="cid", family_id="family",
        issued_at=start + 2 * day, expires_at=start + 2 * day + ttl,
    )
    path.write_text(json.dumps({"tokens": {t.token_hash: t.model_dump() for t in (first, current)}}), encoding="utf-8")
    store = OAuthStore(path, settings.signing_secret, settings.public_base_url, refresh_ttl=ttl)

    # The previous record still identifies the family while its successor is active.
    assert store.sweep(now=start + ttl + day + 1) == 0
    assert store._family_tokens["family"] == {"previous", "current"}
    deadline = start + 2 * ttl + day
    assert store.sweep(now=deadline) == 0
    assert store.sweep(now=deadline + 1) == 1
    assert store._family_tokens["family"] == {"current"}
    assert store.sweep(now=deadline + 2 * day + 1) == 1
    assert not store._family_tokens and not store._revoked_families


async def test_load_access_token_is_lock_free_on_event_loop(settings: Settings, tmp_path) -> None:
    """LocalOwnerProvider.load_access_token must not block on store._lock held by a worker thread."""
    import threading

    store = OAuthStore(tmp_path / "oauth_store.json", settings.signing_secret, settings.public_base_url)
    provider = LocalOwnerProvider(settings, store)
    code = store.issue_authorization_code(
        "lockfree-cid", ["mcp"], "chal", REDIRECT_URI, True, settings.resource_url
    )
    loaded = store.load_authorization_code("lockfree-cid", code)
    assert loaded is not None
    tokens = store.exchange_authorization_code(loaded)

    lock_acquired = threading.Event()
    release_lock = threading.Event()

    def hold_store_lock() -> None:
        with store._lock:
            lock_acquired.set()
            release_lock.wait(timeout=2.0)

    holder = threading.Thread(target=hold_store_lock, daemon=True)
    holder.start()
    assert lock_acquired.wait(timeout=1.0)
    try:
        t0 = time.perf_counter()
        verified = await provider.load_access_token(tokens.access_token)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert verified is not None
        assert verified.client_id == "lockfree-cid"
        assert elapsed_ms < 5.0, f"load_access_token blocked on store._lock ({elapsed_ms:.2f} ms)"
    finally:
        release_lock.set()
        holder.join(timeout=2.0)


async def test_oauth_store_scaling_10k_tokens_regression(settings: Settings, tmp_path) -> None:
    """At 10,000 rotated refresh tokens, _is_grace_replay, _revoke_family, _prune, and concurrent load_access_token stay sub-ms."""
    import asyncio

    from mcp.shared.auth import OAuthClientInformationFull
    from pydantic import AnyUrl

    from src.oauth.models import TokenRecord

    store = OAuthStore(tmp_path / "oauth_store.json", settings.signing_secret, settings.public_base_url)
    provider = LocalOwnerProvider(settings, store)
    now = int(time.time())

    # Seed 10,000 rotated refresh tokens across 2,500 families.
    with store._lock:
        for i in range(10_000):
            key = f"rot_{i:05d}"
            rec = TokenRecord(
                token_hash=key,
                kind="refresh",
                client_id="scale-cid",
                scopes=["mcp"],
                expires_at=now + store.refresh_ttl,
                resource=settings.resource_url,
                subject="owner",
                family_id=f"fam_{i // 4:04d}",
                issued_at=now - 3600,
                revoked_at=now - 60,
                reason="rotated",
            )
            store._tokens[key] = rec
            store._index_new_token_locked(key, rec)

    # Issue a live session for concurrent load_access_token & refresh exchange testing.
    code = store.issue_authorization_code(
        "scale-cid", ["mcp"], "chal", REDIRECT_URI, True, settings.resource_url
    )
    loaded_code = store.load_authorization_code("scale-cid", code)
    assert loaded_code is not None
    live_tokens = store.exchange_authorization_code(loaded_code)
    assert live_tokens.refresh_token is not None

    # 1. Steady-state _prune (0 due records) at 10,000 tokens must be sub-millisecond.
    with store._lock:
        t0 = time.perf_counter()
        for _ in range(50):
            removed = store._prune(now)
            assert removed == 0
        prune_avg_ms = ((time.perf_counter() - t0) * 1000.0) / 50
    assert prune_avg_ms < 0.5, f"steady-state _prune regressed to {prune_avg_ms:.3f} ms at 10k tokens"

    # 2. _is_grace_replay at 10,000 tokens must be O(1) and sub-millisecond.
    sample_rotated = store._tokens["rot_00000"]
    with store._lock:
        t0 = time.perf_counter()
        for _ in range(100):
            assert store._is_grace_replay(sample_rotated, now) is True
        grace_avg_ms = ((time.perf_counter() - t0) * 1000.0) / 100
    assert grace_avg_ms < 0.2, f"_is_grace_replay regressed to {grace_avg_ms:.3f} ms at 10k tokens"

    # 3. _revoke_family at 10,000 tokens must iterate only the target family (4 tokens) in < 1 ms.
    with store._lock:
        t0 = time.perf_counter()
        store._revoke_family("fam_0000", reason="revoked", now=now)
        revoke_ms = (time.perf_counter() - t0) * 1000.0
        assert store._is_grace_replay(store._tokens["rot_00000"], now) is False
        assert store._tokens["rot_00003"].reason == "revoked"
        assert store._tokens["rot_00004"].reason == "rotated"
    assert revoke_ms < 1.0, f"_revoke_family regressed to {revoke_ms:.3f} ms at 10k tokens"

    # 4. Concurrent event-loop load_access_token during background refresh exchange stays < 1 ms max.
    client_obj = OAuthClientInformationFull(client_id="scale-cid", redirect_uris=[AnyUrl(REDIRECT_URI)])
    refresh_model = await provider.load_refresh_token(client_obj, live_tokens.refresh_token)
    assert refresh_model is not None

    # Warm up once before measuring.
    assert await provider.load_access_token(live_tokens.access_token) is not None

    exchange_task = asyncio.create_task(provider.exchange_refresh_token(client_obj, refresh_model, ["mcp"]))
    read_latencies_ms: list[float] = []
    while not exchange_task.done():
        t0 = time.perf_counter()
        verified = await provider.load_access_token(live_tokens.access_token)
        read_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        assert verified is not None
        await asyncio.sleep(0)
    rotated = await exchange_task
    assert rotated.access_token != live_tokens.access_token
    assert read_latencies_ms, "expected load_access_token calls while refresh exchange ran"
    assert max(read_latencies_ms) < 1.0, (
        f"concurrent load_access_token max latency regressed to {max(read_latencies_ms):.3f} ms"
    )


def test_store_snapshot_monotonic_ordering_and_compact_json(tmp_path) -> None:
    """Stale snapshots never overwrite newer generations, and disk output is compact valid v1 JSON."""
    from mcp.shared.auth import OAuthClientInformationFull
    from pydantic import AnyUrl

    store = OAuthStore(tmp_path / "oauth_store.json", "f" * 64, "http://127.0.0.1:18765")
    c1 = OAuthClientInformationFull(
        client_id="client-1",
        redirect_uris=[AnyUrl(REDIRECT_URI)],
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
    )
    c2 = OAuthClientInformationFull(
        client_id="client-2",
        redirect_uris=[AnyUrl(REDIRECT_URI)],
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
    )

    with store._lock:
        store._clients[c1.client_id] = c1.model_dump(mode="json")
        snap1 = store._capture_snapshot_locked()
        store._clients[c2.client_id] = c2.model_dump(mode="json")
        snap2 = store._capture_snapshot_locked()

    # Persist newer generation first, then attempt stale generation.
    store._persist_snapshot(snap2)
    store._persist_snapshot(snap1)

    raw = (tmp_path / "oauth_store.json").read_text(encoding="utf-8")
    assert raw.count("\n") == 1  # Compact JSON with single trailing newline
    loaded = json.loads(raw)
    assert loaded["version"] == 1
    assert set(loaded["clients"].keys()) == {"client-1", "client-2"}


async def test_concurrent_async_oauth_writes_and_non_blocking_event_loop(
    settings: Settings, tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Async OAuth persistence offloads disk I/O off the event loop and preserves all concurrent updates."""
    import asyncio
    import threading

    from mcp.shared.auth import OAuthClientInformationFull
    from pydantic import AnyUrl

    store = OAuthStore(tmp_path / "oauth_store.json", "f" * 64, settings.public_base_url)
    provider = LocalOwnerProvider(settings, store)

    # Seed an active token so we can verify load_access_token is never blocked by _io_lock.
    init_code = store.issue_authorization_code(
        "seed-cid", ["mcp"], "chal", REDIRECT_URI, True, settings.resource_url
    )
    loaded_init = store.load_authorization_code("seed-cid", init_code)
    assert loaded_init is not None
    seed_tokens = store.exchange_authorization_code(loaded_init)

    io_entered = threading.Event()
    release_io = threading.Event()
    orig_persist = store._persist_snapshot

    def slow_persist(snapshot: Any) -> None:
        io_entered.set()
        release_io.wait(timeout=2.0)
        time.sleep(0.03)
        orig_persist(snapshot)

    monkeypatch.setattr(store, "_persist_snapshot", slow_persist)

    # Start a slow refresh exchange on a worker thread and verify the event loop & load_access_token stay responsive.
    refresh_model = await provider.load_refresh_token(
        OAuthClientInformationFull(client_id="seed-cid", redirect_uris=[AnyUrl(REDIRECT_URI)]),
        seed_tokens.refresh_token or "",
    )
    assert refresh_model is not None

    heartbeat_gaps: list[float] = []
    stop_heartbeat = asyncio.Event()

    async def heartbeat() -> None:
        last = time.perf_counter()
        while not stop_heartbeat.is_set():
            await asyncio.sleep(0.005)
            now = time.perf_counter()
            heartbeat_gaps.append((now - last) * 1000.0)
            last = now

    hb_task = asyncio.create_task(heartbeat())
    client_obj = OAuthClientInformationFull(client_id="seed-cid", redirect_uris=[AnyUrl(REDIRECT_URI)])
    exchange_task = asyncio.create_task(provider.exchange_refresh_token(client_obj, refresh_model, ["mcp"]))

    # Wait until worker thread is inside disk I/O (holding _io_lock, outside _lock).
    while not io_entered.is_set():
        await asyncio.sleep(0.002)

    # load_access_token must succeed immediately without waiting for release_io.
    t0 = time.perf_counter()
    assert await provider.load_access_token(seed_tokens.access_token) is not None
    assert (time.perf_counter() - t0) < 0.05

    release_io.set()
    rotated = await exchange_task
    assert rotated.access_token != seed_tokens.access_token

    # Concurrent registrations must all persist cleanly with valid JSON and no lost updates.
    monkeypatch.setattr(store, "_persist_snapshot", orig_persist)
    clients = [
        OAuthClientInformationFull(
            client_id=f"concurrent-{idx}",
            redirect_uris=[AnyUrl(REDIRECT_URI)],
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
        )
        for idx in range(10)
    ]
    await asyncio.gather(*(provider.register_client(c) for c in clients))

    stop_heartbeat.set()
    await hb_task

    assert heartbeat_gaps, "heartbeat should have ticked while worker thread persisted"
    # Even with 30ms+ simulated disk I/O, event-loop heartbeat should not stall anywhere near that.
    assert sorted(heartbeat_gaps)[len(heartbeat_gaps) // 2] < 20.0

    persisted = json.loads((tmp_path / "oauth_store.json").read_text(encoding="utf-8"))
    for idx in range(10):
        assert f"concurrent-{idx}" in persisted["clients"]

