"""Persisted OAuth data models.

The SDK's pydantic models (AuthorizationCode / RefreshToken / AccessToken /
OAuthClientInformationFull) stay the wire contract.  These records are what we
write to data/oauth_store.json: token and code hashes only, never plaintext.
"""

from __future__ import annotations

import time
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

TokenKind = Literal["access", "refresh"]


class TokenRecord(BaseModel):
    """One issued access or refresh token (stored by hash)."""

    model_config = ConfigDict(extra="ignore")

    token_hash: str
    kind: TokenKind
    client_id: str
    scopes: list[str] = Field(default_factory=list)
    expires_at: int | None = None
    resource: str | None = None
    subject: str | None = None
    family_id: str
    issued_at: int = Field(default_factory=lambda: int(time.time()))
    revoked_at: int | None = None
    reason: str | None = None
    replaced_by: str | None = None
    grace_replays: int = 0

    def is_active(self, now: int | None = None) -> bool:
        now = int(time.time()) if now is None else now
        if self.revoked_at is not None:
            return False
        if self.expires_at is not None and self.expires_at < now:
            return False
        return True


class CodeRecord(BaseModel):
    """A one-time authorization code (stored by hash, 60 s TTL)."""

    model_config = ConfigDict(extra="ignore")

    code_hash: str
    client_id: str
    scopes: list[str] = Field(default_factory=list)
    expires_at: float
    code_challenge: str
    redirect_uri: str
    redirect_uri_provided_explicitly: bool
    resource: str | None = None
    subject: str | None = None
    issued_at: float = Field(default_factory=time.time)


class ApprovalTicket(BaseModel):
    """Short-lived server-side state between /authorize and the /approve page."""

    model_config = ConfigDict(extra="ignore")

    ticket: str
    client_id: str
    client_name: str = ""
    scopes: list[str] = Field(default_factory=list)
    code_challenge: str
    redirect_uri: str
    redirect_uri_provided_explicitly: bool
    state: str | None = None
    resource: str | None = None
    created_at: float = Field(default_factory=time.time)
    expires_at: float = 0.0

    def is_expired(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return now >= self.expires_at
