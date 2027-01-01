"""OAuth persistence, token rotation and the SDK provider adapter.

Security model
--------------
* Tokens and authorization codes are random (>= 256 bit) and stored only as
  HMAC-SHA256 digests keyed by OAUTH_SIGNING_SECRET.  A stolen oauth_store.json
  does not yield usable credentials.
* Refresh tokens rotate on every use; the previous token is revoked and
  recorded as "rotated".  Replaying it revokes the whole token family --
  except within replay_grace_seconds (default: 3600 s / 1 hour),
  where a concurrent holder of the previous generation is tolerated so that
  several Gemini conversations sharing one connector do not kill each other.
  Replay of anything already revoked with reason "refresh_replay" (or after
  the window) still revokes the whole family.
* Clients are stored verbatim (SDK model dump); DCR clients carry a secret that
  the SDK's ClientAuthenticator verifies.
"""

from __future__ import annotations

import asyncio
import hashlib
import heapq
import hmac
import json
import logging
import os
import secrets
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl, ValidationError

from ..config import Settings
from .models import ApprovalTicket, CodeRecord, TokenRecord

logger = logging.getLogger("src.oauth.store")

ACCESS_TOKEN_TTL = 24 * 3600  # 24 hours
REFRESH_TOKEN_TTL = 30 * 86400  # 30 days
#: Authorization code TTL. The browser must hop from the approval page back to
#: Google over the user's proxy and only then exchanges the code; 60 s was too
#: tight on a slow relay (observed: code expired before Google ever called
#: /token). 180 s keeps a comfortable margin while staying short-lived per
#: RFC 6749.
AUTH_CODE_TTL = 180  # seconds
APPROVAL_TICKET_TTL = 300  # seconds
#: A freshly rotated refresh token stays tolerated for this many seconds so a
#: concurrent holder of the previous generation can finish its refresh instead
#: of having its whole family revoked (multi-conversation use of one connector).
#: Default = 3600 s (1 hour), kept separate from ACCESS_TOKEN_TTL so a longer
#: access token does not widen the replay grace window.  0 restores strict mode.
REPLAY_GRACE_SECONDS = 3600
#: Maximum number of grace replays allowed for a single rotated refresh token
#: within REPLAY_GRACE_SECONDS; beyond this cap the token family is revoked.
MAX_GRACE_REPLAYS = 2
#: Post-expiry retention window for rotated/expired refresh tokens (seconds).
#: Bounds on-disk and in-memory token growth on long-running installations
#: while keeping active and grace-window replay detection intact.
ROTATED_REFRESH_RETENTION_SECONDS = 86400  # 24 hours after expires_at
MAX_DCR_CLIENTS = 64
STALE_DCR_CLIENT_TTL = 3600  # 1 hour without any token -> eligible for eviction at cap
MAX_ACTIVE_TICKETS = 128
MAX_COMPLETED_REPLAYS = MAX_ACTIVE_TICKETS
MAX_LIMITER_KEYS = 1024


# ---------------------------------------------------------------------------
# Bruteforce limiter
# ---------------------------------------------------------------------------
class AttemptLimiter:
    """Per-source failure limiter: N failures within a window locks for M seconds.

    A global bucket (key "*") is also enforced so that a tunnel which hides the
    real client IP still cannot be brute-forced from many connections.
    """

    def __init__(
        self,
        max_failures: int = 5,
        lock_seconds: float = 300.0,
        window_seconds: float = 600.0,
        global_max_failures: int = 20,
    ) -> None:
        self.max_failures = max_failures
        self.lock_seconds = lock_seconds
        self.window_seconds = window_seconds
        self.global_max_failures = global_max_failures
        self._failures: dict[str, tuple[int, float]] = {}
        self._locked_until: dict[str, float] = {}
        self._lock = threading.RLock()

    def _prune_locked(self, now: float) -> None:
        if len(self._failures) < MAX_LIMITER_KEYS and len(self._locked_until) < MAX_LIMITER_KEYS:
            return
        for k, (_cnt, ts) in list(self._failures.items()):
            if k != "*" and (now - ts) > self.window_seconds:
                self._failures.pop(k, None)
        for k, until in list(self._locked_until.items()):
            if k != "*" and until <= now:
                self._locked_until.pop(k, None)
        while len(self._failures) > MAX_LIMITER_KEYS:
            oldest = next((k for k in self._failures if k != "*"), None)
            if oldest is None:
                break
            self._failures.pop(oldest, None)

    def remaining_lock(self, key: str, now: float | None = None) -> float:
        now = time.time() if now is None else now
        with self._lock:
            self._prune_locked(now)
            remaining = 0.0
            for candidate in {key, "*"}:
                until = self._locked_until.get(candidate, 0.0)
                if until > now:
                    remaining = max(remaining, until - now)
            return remaining

    def record_failure(self, key: str, now: float | None = None) -> float:
        now = time.time() if now is None else now
        with self._lock:
            self._prune_locked(now)
            for candidate, limit in ((key, self.max_failures), ("*", self.global_max_failures)):
                count, first_ts = self._failures.get(candidate, (0, now))
                if now - first_ts > self.window_seconds:
                    count, first_ts = 0, now
                count += 1
                if count >= limit:
                    self._locked_until[candidate] = now + self.lock_seconds
                    self._failures[candidate] = (0, now)
                    logger.warning("审批密码连错 %s 次，来源 %s 锁定 %ss", count, candidate, self.lock_seconds)
                else:
                    self._failures[candidate] = (count, first_ts)
            return self.remaining_lock(key, now)

    def record_success(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()
            self._locked_until.clear()


# ---------------------------------------------------------------------------
# Store
# ---------------------------------------------------------------------------
class OAuthStore:
    """JSON-backed OAuth store with hashed credentials and family revocation."""

    def __init__(
        self,
        path: Path | str,
        signing_secret: str,
        issuer: str,
        *,
        access_ttl: int = ACCESS_TOKEN_TTL,
        refresh_ttl: int = REFRESH_TOKEN_TTL,
        code_ttl: int = AUTH_CODE_TTL,
        replay_grace_seconds: int = REPLAY_GRACE_SECONDS,
        max_grace_replays: int = MAX_GRACE_REPLAYS,
        rotated_refresh_retention: int = ROTATED_REFRESH_RETENTION_SECONDS,
    ) -> None:
        self._path = Path(path).resolve(strict=False)
        self._key = signing_secret.encode("utf-8")
        self.issuer = issuer
        self.access_ttl = access_ttl
        self.refresh_ttl = refresh_ttl
        self.code_ttl = code_ttl
        self.replay_grace_seconds = max(0, int(replay_grace_seconds))
        self.max_grace_replays = max(0, int(max_grace_replays))
        self.rotated_refresh_retention = max(0, int(rotated_refresh_retention))
        self._lock = threading.RLock()
        self._io_lock = threading.Lock()
        self._generation = 0
        self._persisted_generation = 0
        self._token_json_cache: dict[tuple[Any, ...], bytes] = {}
        self._clients: dict[str, dict[str, Any]] = {}
        self._codes: dict[str, CodeRecord] = {}
        self._tokens: dict[str, TokenRecord] = {}
        # Secondary in-memory indexes (all mutated under self._lock).
        self._family_tokens: dict[str, set[str]] = {}
        self._revoked_families: set[str] = set()
        self._code_expiry_heap: list[tuple[float, str]] = []
        self._token_expiry_heap: list[tuple[float, str]] = []
        self._indexed_code_count = 0
        self._indexed_token_count = 0
        # Copy-on-write immutable map of active access tokens for lock-free reads.
        self._active_access_tokens: Mapping[str, TokenRecord] = MappingProxyType({})
        self._load()

    # -- persistence -------------------------------------------------------
    @property
    def path(self) -> Path:
        return self._path

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("oauth_store.json 无法读取（%s），已备份并重建", exc)
            self._backup_corrupt()
            return
        clients = raw.get("clients") or {}
        if isinstance(clients, Mapping):
            for client_id, payload in clients.items():
                try:
                    OAuthClientInformationFull.model_validate(payload)
                    self._clients[str(client_id)] = dict(payload)
                except ValidationError:
                    logger.warning("跳过损坏的 client 记录: %s", client_id)
        for key, payload in (raw.get("codes") or {}).items():
            try:
                self._codes[str(key)] = CodeRecord.model_validate(payload)
            except ValidationError:
                logger.warning("跳过损坏的授权码记录")
        for key, payload in (raw.get("tokens") or {}).items():
            try:
                self._tokens[str(key)] = TokenRecord.model_validate(payload)
            except ValidationError:
                logger.warning("跳过损坏的 token 记录")
        self._rebuild_code_heap_locked()
        self._rebuild_indexes_locked()
        logger.info(
            "已载入 OAuth 存储: %s 个客户端 / %s 个有效 token",
            len(self._clients), self.active_token_count(),
        )

    # -- in-memory secondary indexes & lock-free read map ------------------
    def _token_prune_at(self, record: TokenRecord) -> float | None:
        if record.expires_at is None:
            return None
        if record.kind == "access":
            return record.expires_at + 5
        retention = max(self.rotated_refresh_retention, self.replay_grace_seconds)
        prune_at = record.expires_at + retention
        if record.revoked_at is not None and record.reason == "rotated":
            grace_end = record.revoked_at + self.replay_grace_seconds
            if grace_end > prune_at:
                prune_at = grace_end
        return prune_at

    def _rebuild_code_heap_locked(self) -> None:
        self._code_expiry_heap = [(code.expires_at + 5, key) for key, code in self._codes.items()]
        heapq.heapify(self._code_expiry_heap)
        self._indexed_code_count = len(self._codes)

    def _rebuild_indexes_locked(self) -> None:
        family_tokens: dict[str, set[str]] = {}
        revoked_families: set[str] = set()
        token_heap: list[tuple[float, str]] = []
        active_access: dict[str, TokenRecord] = {}
        for key, record in self._tokens.items():
            family_tokens.setdefault(record.family_id, set()).add(key)
            if record.revoked_at is not None and record.reason != "rotated":
                revoked_families.add(record.family_id)
            prune_at = self._token_prune_at(record)
            if prune_at is not None:
                token_heap.append((prune_at, key))
            if record.kind == "access" and record.revoked_at is None:
                active_access[key] = record
        heapq.heapify(token_heap)
        self._family_tokens = family_tokens
        self._revoked_families = revoked_families
        self._token_expiry_heap = token_heap
        self._indexed_token_count = len(self._tokens)
        self._active_access_tokens = MappingProxyType(active_access)

    def _index_new_token_locked(self, key: str, record: TokenRecord) -> None:
        self._family_tokens.setdefault(record.family_id, set()).add(key)
        if record.revoked_at is not None and record.reason != "rotated":
            self._revoked_families.add(record.family_id)
        prune_at = self._token_prune_at(record)
        if prune_at is not None:
            heapq.heappush(self._token_expiry_heap, (prune_at, key))
        self._indexed_token_count += 1

    def _publish_active_access_tokens_locked(
        self,
        *,
        add: tuple[str, TokenRecord] | None = None,
        remove: Iterable[str] = (),
    ) -> None:
        current = self._active_access_tokens
        to_remove = [k for k in remove if k in current]
        if add is None and not to_remove:
            return
        updated = dict(current)
        for key in to_remove:
            updated.pop(key, None)
        if add is not None:
            updated[add[0]] = add[1]
        self._active_access_tokens = MappingProxyType(updated)

    def _backup_corrupt(self) -> None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        try:
            self._path.replace(self._path.with_suffix(".corrupt-" + stamp + ".json"))
        except OSError:  # pragma: no cover - best effort
            pass

    def _capture_snapshot_locked(
        self,
    ) -> tuple[int, dict[str, dict[str, Any]], dict[str, CodeRecord], dict[str, TokenRecord]]:
        self._generation += 1
        return (
            self._generation,
            dict(self._clients),
            dict(self._codes),
            dict(self._tokens),
        )

    def _persist_snapshot(
        self,
        snapshot: tuple[int, dict[str, dict[str, Any]], dict[str, CodeRecord], dict[str, TokenRecord]],
    ) -> None:
        generation, clients, codes, tokens = snapshot
        with self._io_lock:
            if generation <= self._persisted_generation:
                return
            saved_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
            clients_json = json.dumps(clients, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            codes_json = json.dumps(
                {key: record.model_dump(mode="json") for key, record in codes.items()},
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
            old_cache = self._token_json_cache
            new_cache: dict[tuple[Any, ...], bytes] = {}
            token_parts: list[bytes] = []
            for idx, (key, record) in enumerate(tokens.items()):
                cache_key = (
                    key,
                    id(record),
                    record.revoked_at,
                    record.reason,
                    record.replaced_by,
                    record.grace_replays,
                    record.expires_at,
                )
                encoded = old_cache.get(cache_key)
                if encoded is None:
                    encoded = (json.dumps(key, ensure_ascii=False) + ":" + record.model_dump_json()).encode("utf-8")
                new_cache[cache_key] = encoded
                token_parts.append(encoded)
                if idx & 255 == 255:
                    time.sleep(0)
            tokens_json = b"{" + b",".join(token_parts) + b"}"
            data = (
                b'{"version":1,"saved_at":'
                + json.dumps(saved_at, ensure_ascii=False).encode("utf-8")
                + b',"clients":'
                + clients_json
                + b',"codes":'
                + codes_json
                + b',"tokens":'
                + tokens_json
                + b"}\n"
            )
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_suffix(self._path.suffix + ".tmp")
            try:
                tmp.write_bytes(data)
                os.replace(tmp, self._path)
            except OSError as exc:  # pragma: no cover - disk full / permissions
                logger.error("写入 oauth_store.json 失败: %s", exc)
            else:
                self._token_json_cache = new_cache
                self._persisted_generation = generation

    def _save(self) -> None:
        with self._lock:
            snapshot = self._capture_snapshot_locked()
        self._persist_snapshot(snapshot)

    def _digest(self, value: str) -> str:
        return hmac.new(self._key, value.encode("utf-8"), hashlib.sha256).hexdigest()

    # -- clients -----------------------------------------------------------
    def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        with self._lock:
            payload = self._clients.get(client_id)
        if not payload:
            return None
        try:
            return OAuthClientInformationFull.model_validate(payload)
        except ValidationError:  # pragma: no cover - defensive
            return None

    def save_client(self, client: OAuthClientInformationFull) -> None:
        with self._lock:
            self._clients[client.client_id] = client.model_dump(mode="json")
            snapshot = self._capture_snapshot_locked()
        self._persist_snapshot(snapshot)
        logger.info("已注册 OAuth 客户端 %s (%s)", client.client_id, client.client_name or "-")

    def register_client_atomic(self, client: OAuthClientInformationFull, *, max_clients: int = MAX_DCR_CLIENTS) -> None:
        """Atomically enforce the DCR client cap, evicting stale unused clients first."""
        now = int(time.time())
        with self._lock:
            if client.client_id not in self._clients and len(self._clients) >= max_clients:
                # Reclaim stale DCR clients that never obtained an active token
                active_cids = {rec.client_id for rec in self._tokens.values() if rec.is_active(now)}
                stale = [
                    (int(payload.get("client_id_issued_at") or 0), cid)
                    for cid, payload in self._clients.items()
                    if cid not in active_cids
                    and payload.get("client_name") != "静态客户端（.env）"
                    and (now - int(payload.get("client_id_issued_at") or 0)) >= STALE_DCR_CLIENT_TTL
                ]
                stale.sort()
                while len(self._clients) >= max_clients and stale:
                    _, stale_cid = stale.pop(0)
                    self._clients.pop(stale_cid, None)
                    logger.info("已清理长期未使用的动态客户端: %s", stale_cid)
                if len(self._clients) >= max_clients:
                    raise RegistrationError("invalid_client_metadata", "已达到最大动态客户端注册上限")
            self._clients[client.client_id] = client.model_dump(mode="json")
            snapshot = self._capture_snapshot_locked()
        self._persist_snapshot(snapshot)
        logger.info("已注册 OAuth 客户端 %s (%s)", client.client_id, client.client_name or "-")

    def list_clients(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                {
                    "client_id": client_id,
                    "client_name": payload.get("client_name"),
                    "redirect_uris": payload.get("redirect_uris") or [],
                    "issued_at": payload.get("client_id_issued_at"),
                }
                for client_id, payload in self._clients.items()
            ]

    def ensure_static_client(
        self,
        client_id: str,
        client_secret: str,
        redirect_uris: list[str],
    ) -> None:
        if not client_id or not client_secret:
            return
        if self.get_client(client_id) is not None:
            return
        info = OAuthClientInformationFull(
            client_id=client_id,
            client_secret=client_secret,
            client_name="静态客户端（.env）",
            redirect_uris=[AnyUrl(url) for url in redirect_uris] if redirect_uris else None,
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            token_endpoint_auth_method="client_secret_post",  # noqa: S106
            client_id_issued_at=int(time.time()),
            client_secret_expires_at=0,
            issuer=self.issuer,
        )
        self.save_client(info)

    # -- authorization codes ----------------------------------------------
    def issue_authorization_code(
        self,
        client_id: str,
        scopes: list[str],
        code_challenge: str,
        redirect_uri: str,
        redirect_uri_provided_explicitly: bool,
        resource: str | None,
        subject: str | None = "owner",
    ) -> str:
        code = secrets.token_urlsafe(32)
        now = time.time()
        record = CodeRecord(
            code_hash=self._digest(code),
            client_id=client_id,
            scopes=list(scopes),
            expires_at=now + self.code_ttl,
            code_challenge=code_challenge,
            redirect_uri=str(redirect_uri),
            redirect_uri_provided_explicitly=bool(redirect_uri_provided_explicitly),
            resource=resource,
            subject=subject,
            issued_at=now,
        )
        with self._lock:
            self._prune(now)
            self._codes[record.code_hash] = record
            heapq.heappush(self._code_expiry_heap, (record.expires_at + 5, record.code_hash))
            self._indexed_code_count += 1
            snapshot = self._capture_snapshot_locked()
        self._persist_snapshot(snapshot)
        return code

    def load_authorization_code(self, client_id: str, code: str) -> AuthorizationCode | None:
        with self._lock:
            record = self._codes.get(self._digest(code))
        if record is None or record.client_id != client_id:
            return None
        if record.expires_at < time.time():
            return None
        return AuthorizationCode(
            code=code,
            scopes=list(record.scopes),
            expires_at=record.expires_at,
            client_id=record.client_id,
            code_challenge=record.code_challenge,
            redirect_uri=AnyUrl(record.redirect_uri),
            redirect_uri_provided_explicitly=record.redirect_uri_provided_explicitly,
            resource=record.resource,
            subject=record.subject,
        )

    def exchange_authorization_code(self, code_model: AuthorizationCode) -> OAuthToken:
        error: TokenError | None = None
        token: OAuthToken | None = None
        with self._lock:
            record = self._codes.pop(self._digest(code_model.code), None)
            if record is None:
                logger.warning("拒绝 authorization_code 兑换: reason=unknown_or_used_code client=%s", code_model.client_id[:12])
                raise TokenError(error="invalid_grant", error_description="authorization code does not exist")
            self._indexed_code_count = max(0, self._indexed_code_count - 1)
            if record.expires_at < time.time():
                snapshot = self._capture_snapshot_locked()
                logger.warning("拒绝 authorization_code 兑换: reason=code_expired client=%s", code_model.client_id[:12])
                error = TokenError(error="invalid_grant", error_description="authorization code has expired")
            elif record.client_id != code_model.client_id:  # pragma: no cover - SDK checks first
                snapshot = self._capture_snapshot_locked()
                error = TokenError(error="invalid_grant", error_description="authorization code does not belong to this client")
            else:
                token = self._issue_pair(
                    client_id=record.client_id,
                    scopes=record.scopes,
                    resource=record.resource,
                    subject=record.subject,
                    family_id=uuid.uuid4().hex,
                    save=False,
                )
                self._prune(time.time())
                snapshot = self._capture_snapshot_locked()
        self._persist_snapshot(snapshot)
        if error is not None:
            raise error
        if token is None:  # pragma: no cover - unreachable
            raise TokenError(error="invalid_grant", error_description="authorization code exchange failed")
        return token

    # -- tokens ------------------------------------------------------------
    def _issue_pair(
        self,
        client_id: str,
        scopes: list[str],
        resource: str | None,
        subject: str | None,
        family_id: str,
        *,
        save: bool = True,
    ) -> OAuthToken:
        now = int(time.time())
        access_token = secrets.token_urlsafe(32)
        refresh_token = secrets.token_urlsafe(32)
        access_record = TokenRecord(
            token_hash=self._digest(access_token),
            kind="access",
            client_id=client_id,
            scopes=list(scopes),
            expires_at=now + self.access_ttl,
            resource=resource,
            subject=subject,
            family_id=family_id,
            issued_at=now,
        )
        refresh_record = TokenRecord(
            token_hash=self._digest(refresh_token),
            kind="refresh",
            client_id=client_id,
            scopes=list(scopes),
            expires_at=now + self.refresh_ttl,
            resource=resource,
            subject=subject,
            family_id=family_id,
            issued_at=now,
        )
        snapshot = None
        with self._lock:
            self._tokens[access_record.token_hash] = access_record
            self._index_new_token_locked(access_record.token_hash, access_record)
            self._tokens[refresh_record.token_hash] = refresh_record
            self._index_new_token_locked(refresh_record.token_hash, refresh_record)
            self._publish_active_access_tokens_locked(add=(access_record.token_hash, access_record))
            if save:
                self._prune(now)
                snapshot = self._capture_snapshot_locked()
        if snapshot is not None:
            self._persist_snapshot(snapshot)
        return OAuthToken(
            access_token=access_token,
            token_type="Bearer",  # noqa: S106
            expires_in=self.access_ttl,
            scope=" ".join(scopes) if scopes else None,
            refresh_token=refresh_token,
        )

    def _is_grace_replay(self, record: TokenRecord, now: int) -> bool:
        """True when a revoked refresh token may be re-exchanged without killing the family.

        Only a token revoked with reason "rotated" (i.e. superseded normally)
        within replay_grace_seconds qualifies, and only if the token family has
        not been revoked.  Explicit revocation ("revoked") and replay revocation
        ("refresh_replay") never qualify.
        """
        if record.revoked_at is None or record.reason != "rotated":
            return False
        if record.grace_replays >= self.max_grace_replays:
            return False
        if self.replay_grace_seconds <= 0 or (now - record.revoked_at) > self.replay_grace_seconds:
            return False
        # Defense in depth (including legacy persisted stores): never allow grace
        # replay if any token in the same family was explicitly or replay-revoked.
        if len(self._tokens) != self._indexed_token_count:
            self._rebuild_indexes_locked()
        return record.family_id not in self._revoked_families

    def load_refresh_token(self, client_id: str, token: str) -> RefreshToken | None:
        now = int(time.time())
        digest = self._digest(token)
        snapshot = None
        with self._lock:
            record = self._tokens.get(digest)
            if record is None or record.kind != "refresh" or record.client_id != client_id:
                reason = "unknown_token" if record is None else ("wrong_token_kind" if record.kind != "refresh" else "client_mismatch")
                logger.warning("拒绝 refresh token: reason=%s digest=%s client=%s", reason, digest[:10], client_id[:12])
                return None
            if record.revoked_at is not None:
                if not self._is_grace_replay(record, now):
                    # Replay of a rotated/revoked refresh token: kill the family.
                    self._revoke_family(record.family_id, reason="refresh_replay", now=now)
                    snapshot = self._capture_snapshot_locked()
                    logger.warning("检测到 refresh token 重放，已吊销 token 家族 %s", family_id_short(record.family_id))
                else:
                    logger.debug(
                        "宽限期内的 refresh token 重放，放行（家族 %s，距轮换 %ss）",
                        family_id_short(record.family_id), now - (record.revoked_at or now),
                    )
            if snapshot is None and record.expires_at is not None and record.expires_at < now:
                logger.warning(
                    "拒绝 refresh token: reason=expired expired_ago=%ss family=%s client=%s",
                    now - record.expires_at,
                    family_id_short(record.family_id),
                    client_id[:12],
                )
                return None
        if snapshot is not None:
            self._persist_snapshot(snapshot)
            return None
        return RefreshToken(
            token=token,
            client_id=record.client_id,
            scopes=list(record.scopes),
            expires_at=record.expires_at,
            resource=record.resource,
            subject=record.subject,
        )

    def exchange_refresh_token(self, refresh_model: RefreshToken, scopes: list[str]) -> OAuthToken:
        now = int(time.time())
        digest = self._digest(refresh_model.token)
        with self._lock:
            record = self._tokens.get(digest)
            if record is None:
                raise TokenError(error="invalid_grant", error_description="refresh token does not exist")
            if record.revoked_at is not None and not self._is_grace_replay(record, now):
                raise TokenError(error="invalid_grant", error_description="refresh token does not exist")
            if record.expires_at is not None and record.expires_at < now:
                raise TokenError(error="invalid_grant", error_description="refresh token has expired")
            effective_scopes = list(scopes or record.scopes)
            if scopes and not set(effective_scopes).issubset(set(record.scopes)):
                raise TokenError(error="invalid_scope", error_description="requested scopes exceed original grant")
            was_revoked = record.revoked_at is not None
            family_id = record.family_id
            token = self._issue_pair(
                client_id=record.client_id,
                scopes=effective_scopes,
                resource=record.resource,
                subject=record.subject,
                family_id=family_id,
                save=False,
            )
            if not was_revoked:
                new_refresh = token.refresh_token or ""
                old_prune_at = self._token_prune_at(record)
                updated_record = record.model_copy(
                    update={
                        "revoked_at": now,
                        "reason": "rotated",
                        "replaced_by": self._digest(new_refresh),
                    }
                )
                self._tokens[digest] = updated_record
                new_prune_at = self._token_prune_at(updated_record)
                if new_prune_at is not None and new_prune_at != old_prune_at:
                    heapq.heappush(self._token_expiry_heap, (new_prune_at, digest))
            else:
                # Grace re-exchange keeps original revoked_at and replaced_by so the
                # window never slides and the primary rotation chain stays intact.
                self._tokens[digest] = record.model_copy(
                    update={"grace_replays": record.grace_replays + 1}
                )
            self._prune(now)
            snapshot = self._capture_snapshot_locked()
        self._persist_snapshot(snapshot)
        if was_revoked:
            logger.info(
                "宽限期内重放已重新签发（家族 %s，原轮换时间未变）", family_id_short(family_id)
            )
        else:
            logger.info("refresh token 已轮换（家族 %s）", family_id_short(family_id))
        return token

    def load_access_token(self, token: str) -> AccessToken | None:
        now = int(time.time())
        digest = self._digest(token)
        # Lock-free hot path: read from the copy-on-write active access token map.
        record = self._active_access_tokens.get(digest)
        if record is None:
            # Lock-free miss lookup to preserve exact secret-free 401 diagnostics
            # (wrong_token_kind / revoked / expired vs unknown_token).
            record = self._tokens.get(digest)
        if record is None:
            logger.warning(
                "拒绝 access token (401): reason=unknown_token digest=%s whitespace=%s",
                digest[:10],
                token != token.strip(),
            )
            return None
        if record.kind != "access":
            logger.warning(
                "拒绝 access token (401): reason=wrong_token_kind kind=%s family=%s client=%s",
                record.kind,
                family_id_short(record.family_id),
                record.client_id[:12],
            )
            return None
        if record.revoked_at is not None:
            logger.warning(
                "拒绝 access token (401): reason=revoked rev_reason=%s age=%ss family=%s client=%s",
                record.reason,
                now - record.revoked_at,
                family_id_short(record.family_id),
                record.client_id[:12],
            )
            return None
        if record.expires_at is not None and record.expires_at < now:
            logger.warning(
                "拒绝 access token (401): reason=expired expired_ago=%ss issued_at=%s family=%s client=%s",
                now - record.expires_at,
                record.issued_at,
                family_id_short(record.family_id),
                record.client_id[:12],
            )
            return None
        return AccessToken(
            token=token,
            client_id=record.client_id,
            scopes=list(record.scopes),
            expires_at=record.expires_at,
            resource=record.resource,
            subject=record.subject,
            claims={"iss": self.issuer},
        )

    def revoke(self, token_model: AccessToken | RefreshToken) -> None:
        with self._lock:
            record = self._tokens.get(self._digest(token_model.token))
            if record is None:
                return
            self._revoke_family(record.family_id, reason="revoked")
            snapshot = self._capture_snapshot_locked()
        self._persist_snapshot(snapshot)

    def _revoke_family(self, family_id: str, *, reason: str, now: int | None = None) -> None:
        now = int(time.time()) if now is None else now
        if len(self._tokens) != self._indexed_token_count:
            self._rebuild_indexes_locked()
        if reason != "rotated":
            self._revoked_families.add(family_id)
        member_keys = self._family_tokens.get(family_id)
        if not member_keys:
            return
        removed_access: list[str] = []
        for key in list(member_keys):
            record = self._tokens.get(key)
            if record is None:
                member_keys.discard(key)
                continue
            if record.revoked_at is None or record.reason == "rotated":
                old_prune_at = self._token_prune_at(record)
                updated = record.model_copy(
                    update={
                        "revoked_at": record.revoked_at if record.revoked_at is not None else now,
                        "reason": reason,
                    }
                )
                self._tokens[key] = updated
                if updated.kind == "access":
                    removed_access.append(key)
                new_prune_at = self._token_prune_at(updated)
                if new_prune_at is not None and new_prune_at != old_prune_at:
                    heapq.heappush(self._token_expiry_heap, (new_prune_at, key))
        if removed_access:
            self._publish_active_access_tokens_locked(remove=removed_access)

    def active_token_count(self) -> int:
        now = int(time.time())
        with self._lock:
            return sum(1 for record in self._tokens.values() if record.is_active(now))

    def token_count(self) -> int:
        with self._lock:
            return len(self._tokens)

    def sweep(self, *, now: int | None = None) -> int:
        """Drop records that can no longer matter; returns the number removed."""
        now = int(time.time()) if now is None else now
        with self._lock:
            return self._prune(now)

    def _prune(self, now: float | int) -> int:
        if len(self._codes) != self._indexed_code_count:
            self._rebuild_code_heap_locked()
        if len(self._tokens) != self._indexed_token_count:
            self._rebuild_indexes_locked()
        removed = 0
        while self._code_expiry_heap and self._code_expiry_heap[0][0] < now:
            prune_at, key = heapq.heappop(self._code_expiry_heap)
            code = self._codes.get(key)
            if code is None:
                continue
            current_prune_at = code.expires_at + 5
            if current_prune_at < now:
                del self._codes[key]
                self._indexed_code_count = max(0, self._indexed_code_count - 1)
                removed += 1
            elif current_prune_at != prune_at:
                heapq.heappush(self._code_expiry_heap, (current_prune_at, key))

        removed_access: list[str] = []
        while self._token_expiry_heap and self._token_expiry_heap[0][0] < now:
            prune_at, key = heapq.heappop(self._token_expiry_heap)
            record = self._tokens.get(key)
            if record is None:
                continue
            token_prune_at = self._token_prune_at(record)
            if token_prune_at is None:
                continue
            if token_prune_at < now:
                del self._tokens[key]
                self._indexed_token_count = max(0, self._indexed_token_count - 1)
                family_members = self._family_tokens.get(record.family_id)
                if family_members is not None:
                    family_members.discard(key)
                    if not family_members:
                        del self._family_tokens[record.family_id]
                        self._revoked_families.discard(record.family_id)
                if record.kind == "access":
                    removed_access.append(key)
                removed += 1
            elif token_prune_at != prune_at:
                heapq.heappush(self._token_expiry_heap, (token_prune_at, key))
        if removed_access:
            self._publish_active_access_tokens_locked(remove=removed_access)
        return removed


def family_id_short(family_id: str) -> str:
    return family_id[:8]


# ---------------------------------------------------------------------------
# SDK provider adapter
# ---------------------------------------------------------------------------
class LocalOwnerProvider(OAuthAuthorizationServerProvider):
    """Bridges the SDK's authorization server to OAuthStore.

    The SDK hosts every RFC 8414 / 9728 / 7591 endpoint; this class supplies the
    persistence callbacks plus the short-lived approval tickets that the Chinese
    approval page consumes.
    """

    def __init__(self, settings: Settings, store: OAuthStore, *, ticket_ttl: float = APPROVAL_TICKET_TTL) -> None:
        self.settings = settings
        self.store = store
        self.ticket_ttl = ticket_ttl
        self.limiter = AttemptLimiter()
        self._tickets: dict[str, ApprovalTicket] = {}
        # ticket_id -> (redirect_url, expires_at, code_digest): lets a duplicate submit
        # of the approval form replay the redirect until the code expires or is exchanged.
        self._completed: dict[str, tuple[str, float, str | None]] = {}
        self._ticket_lock = threading.RLock()
        self.required_scopes = ["mcp"]

    # -- SDK callbacks -----------------------------------------------------
    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return self.store.get_client(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        redirects = [str(url) for url in (client_info.redirect_uris or [])]
        if not redirects:
            raise RegistrationError("invalid_redirect_uri", "redirect_uris 不能为空")
        for url in redirects:
            if not _is_acceptable_redirect(url):
                raise RegistrationError("invalid_redirect_uri", "仅允许 https 或本机 loopback 回调: " + url)
        store = getattr(self, "store", None)
        if store is not None:
            await asyncio.to_thread(store.register_client_atomic, client_info, max_clients=MAX_DCR_CLIENTS)

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        ticket = self._create_ticket(client, params)
        return self.settings.public_base_url + "/approve?ticket=" + ticket.ticket

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        return self.store.load_authorization_code(client.client_id, authorization_code)

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        token = await asyncio.to_thread(self.store.exchange_authorization_code, authorization_code)
        self.forget_completed_by_code(authorization_code.code)
        return token

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        return await asyncio.to_thread(self.store.load_refresh_token, client.client_id, refresh_token)

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        return await asyncio.to_thread(self.store.exchange_refresh_token, refresh_token, scopes)

    async def load_access_token(self, token: str) -> AccessToken | None:
        return self.store.load_access_token(token)

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        await asyncio.to_thread(self.store.revoke, token)

    # -- approval tickets --------------------------------------------------
    def _create_ticket(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> ApprovalTicket:
        now = time.time()
        ticket = ApprovalTicket(
            ticket=secrets.token_urlsafe(24),
            client_id=client.client_id,
            client_name=client.client_name or ("客户端 " + client.client_id[:8]),
            scopes=list(params.scopes or []),
            code_challenge=params.code_challenge,
            redirect_uri=str(params.redirect_uri),
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            state=params.state,
            resource=self.settings.resource_url,
            created_at=now,
            expires_at=now + self.ticket_ttl,
        )
        with self._ticket_lock:
            self._prune_tickets(now)
            while len(self._tickets) >= MAX_ACTIVE_TICKETS:
                oldest_key = next(iter(self._tickets))
                del self._tickets[oldest_key]
            self._tickets[ticket.ticket] = ticket
        return ticket

    def get_ticket(self, ticket_id: str) -> ApprovalTicket | None:
        now = time.time()
        with self._ticket_lock:
            self._prune_tickets(now)
            return self._tickets.get(ticket_id)

    def consume_ticket(self, ticket_id: str) -> ApprovalTicket | None:
        now = time.time()
        with self._ticket_lock:
            self._prune_tickets(now)
            return self._tickets.pop(ticket_id, None)

    def remember_completed(
        self, ticket_id: str, redirect_url: str, *, code: str | None = None, ttl: float | None = None
    ) -> None:
        """Cache the redirect for a just-approved/denied ticket so a duplicate
        form submit replays it instead of failing with 410."""
        now = time.time()
        window = float(self.store.code_ttl) if ttl is None else ttl
        code_digest = self.store._digest(code) if code else None
        with self._ticket_lock:
            self._prune_tickets(now)
            while len(self._completed) >= MAX_COMPLETED_REPLAYS:
                oldest_key = next(iter(self._completed))
                del self._completed[oldest_key]
            self._completed[ticket_id] = (redirect_url, now + window, code_digest)

    def replay_completed(self, ticket_id: str) -> str | None:
        now = time.time()
        with self._ticket_lock:
            self._prune_tickets(now)
            entry = self._completed.get(ticket_id)
            return entry[0] if entry else None

    def forget_completed_by_code(self, code: str) -> None:
        if not code:
            return
        digest = self.store._digest(code)
        with self._ticket_lock:
            for key, (_url, _exp, code_digest) in list(self._completed.items()):
                if code_digest == digest:
                    del self._completed[key]

    def _prune_tickets(self, now: float) -> None:
        for key, ticket in list(self._tickets.items()):
            if ticket.is_expired(now):
                del self._tickets[key]
        for key, (_url, expires_at, _digest) in list(self._completed.items()):
            if expires_at <= now:
                del self._completed[key]

    def ticket_count(self) -> int:
        with self._ticket_lock:
            return len(self._tickets)

    # -- approval actions --------------------------------------------------
    def granted_scopes(self, ticket: ApprovalTicket) -> list[str]:
        granted = {scope for scope in ticket.scopes if scope}
        granted.update(self.required_scopes)
        return sorted(granted)

    def issue_code(self, ticket: ApprovalTicket) -> str:
        return self.store.issue_authorization_code(
            client_id=ticket.client_id,
            scopes=self.granted_scopes(ticket),
            code_challenge=ticket.code_challenge,
            redirect_uri=ticket.redirect_uri,
            redirect_uri_provided_explicitly=ticket.redirect_uri_provided_explicitly,
            resource=ticket.resource or self.settings.resource_url,
            subject="owner",
        )


def _is_acceptable_redirect(url: str) -> bool:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return False
    if parts.scheme == "https":
        return True
    host = (parts.hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}
