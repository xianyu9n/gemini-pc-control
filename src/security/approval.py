"""Human-in-the-loop approval queue: desktop SSE mode + Gemini in-chat 2-phase proposals."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Mapping

from ..oauth.store import AttemptLimiter

logger = logging.getLogger("src.security.approval")

MAX_PREVIEW_CHARS = 400
MAX_PROPOSAL_PREVIEW_CHARS = 2000


@dataclass(frozen=True)
class ApprovalResult:
    approved: bool
    reason: str  # approved | rejected | timeout | cancelled
    approval_id: str


@dataclass
class PendingApproval:
    id: str
    tool: str
    arguments: dict[str, Any]
    created_at: float
    expires_at: float
    future: asyncio.Future[bool] = field(repr=False)

    def public_view(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tool": self.tool,
            "arguments": self.arguments,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
        }


@dataclass
class PendingProposal:
    """Two-phase confirmation proposal returned to Gemini chat for user review."""

    id: str
    tool: str
    arguments: dict[str, Any]
    preview_arguments: dict[str, Any]
    risk_level: str  # high_risk | critical
    requires_pin: bool
    reason: str
    payload_hash: str
    created_at: float
    expires_at: float
    action: Callable[[], Awaitable[Any]] = field(repr=False)

    def is_expired(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return now >= self.expires_at

    def public_view(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tool": self.tool,
            "arguments": self.preview_arguments,
            "risk_level": self.risk_level,
            "requires_pin": self.requires_pin,
            "reason": self.reason,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "mode": "gemini_chat",
        }


def canonical_payload_hash(tool: str, arguments: Mapping[str, Any]) -> str:
    encoded = json.dumps({"tool": tool, "arguments": dict(arguments)}, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def redact_arguments(arguments: Mapping[str, Any], *, max_chars: int = MAX_PREVIEW_CHARS) -> dict[str, Any]:
    """Trim long values so the panel card stays readable and secrets are not shown."""
    redacted: dict[str, Any] = {}
    for key, value in arguments.items():
        name = str(key)
        if any(token in name.lower() for token in ("password", "secret", "token", "key", "pin")):
            redacted[name] = "[已隐藏]"
            continue
        text = str(value)
        if len(text) > max_chars:
            text = text[:max_chars] + "…(" + str(len(str(value))) + " 字符)"
        redacted[name] = text
    return redacted


class ApprovalQueue:
    """In-memory, single-owner approval queue supporting both desktop modal & in-chat 2-phase proposals."""

    def __init__(self, *, timeout_seconds: float = 90.0, proposal_ttl_seconds: float = 180.0) -> None:
        self.timeout_seconds = timeout_seconds
        self.proposal_ttl_seconds = proposal_ttl_seconds
        self._pending: dict[str, PendingApproval] = {}
        self._proposals: dict[str, PendingProposal] = {}
        self._listeners: list[Callable[[dict[str, Any]], None]] = []
        self._closed = False
        self._session_lease_until: float = 0.0
        self.pin_limiter = AttemptLimiter(
            max_failures=5,
            lock_seconds=300.0,
            window_seconds=600.0,
            global_max_failures=10,
        )

    # -- subscriptions -----------------------------------------------------
    def subscribe(self, listener: Callable[[dict[str, Any]], None]) -> Callable[[], None]:
        self._listeners.append(listener)

        def unsubscribe() -> None:
            if listener in self._listeners:
                self._listeners.remove(listener)

        return unsubscribe

    def _notify(self, event: dict[str, Any]) -> None:
        for listener in list(self._listeners):
            try:
                listener(event)
            except Exception:  # pragma: no cover - UI listener must not break tools
                logger.exception("审批监听器执行失败")

    # -- synchronous desktop modal queue ----------------------------------
    async def request(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        timeout: float | None = None,
    ) -> ApprovalResult:
        if self._closed:
            raise RuntimeError("审批队列已关闭")
        approval_id = uuid.uuid4().hex
        now = time.time()
        timeout = self.timeout_seconds if timeout is None else timeout
        future: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        pending = PendingApproval(
            id=approval_id,
            tool=tool,
            arguments=redact_arguments(arguments),
            created_at=now,
            expires_at=now + timeout,
            future=future,
        )
        self._pending[approval_id] = pending
        self._notify({"type": "approval_request", "approval": pending.public_view()})
        logger.info("等待主人审批: %s (%s)", tool, approval_id[:8])
        try:
            approved = await asyncio.wait_for(future, timeout=timeout)
            reason = "approved" if approved else "rejected"
        except asyncio.TimeoutError:
            approved = False
            reason = "timeout"
            logger.warning("审批超时自动拒绝: %s (%s)", tool, approval_id[:8])
        except asyncio.CancelledError:
            approved = False
            reason = "cancelled"
            raise
        finally:
            self._pending.pop(approval_id, None)
            if not future.done():
                future.cancel()
        self._notify({
            "type": "approval_decision",
            "approval_id": approval_id,
            "approved": approved,
            "reason": reason,
        })
        return ApprovalResult(approved=approved, reason=reason, approval_id=approval_id)

    def resolve(self, approval_id: str, approved: bool) -> bool:
        pending = self._pending.get(approval_id)
        if pending is not None and not pending.future.done():
            pending.future.set_result(bool(approved))
            return True
        # Also allow desktop panel to reject a pending chat proposal if desired
        proposal = self._proposals.get(approval_id)
        if proposal is not None and not approved:
            self.reject_proposal(approval_id)
            return True
        return False

    def pending(self) -> list[dict[str, Any]]:
        self._prune_proposals()
        return [item.public_view() for item in self._pending.values()] + [
            item.public_view() for item in self._proposals.values()
        ]

    def pending_count(self) -> int:
        self._prune_proposals()
        return len(self._pending) + len(self._proposals)

    # -- two-phase Gemini in-chat proposals --------------------------------
    def create_proposal(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        risk_level: str,
        requires_pin: bool,
        reason: str,
        action: Callable[[], Awaitable[Any]],
        ttl: float | None = None,
    ) -> PendingProposal:
        if self._closed:
            raise RuntimeError("审批队列已关闭")
        now = time.time()
        self._prune_proposals(now)
        ttl_sec = self.proposal_ttl_seconds if ttl is None else ttl
        proposal_id = "apr_" + uuid.uuid4().hex[:12]
        args_dict = dict(arguments)
        proposal = PendingProposal(
            id=proposal_id,
            tool=tool,
            arguments=args_dict,
            preview_arguments=redact_arguments(args_dict, max_chars=MAX_PROPOSAL_PREVIEW_CHARS),
            risk_level=risk_level,
            requires_pin=requires_pin,
            reason=reason,
            payload_hash=canonical_payload_hash(tool, args_dict),
            created_at=now,
            expires_at=now + ttl_sec,
            action=action,
        )
        self._proposals[proposal_id] = proposal
        self._notify({"type": "proposal_created", "approval": proposal.public_view()})
        logger.info("已生成对话内待确认提案: %s (%s, requires_pin=%s)", tool, proposal_id, requires_pin)
        return proposal

    def get_proposal(self, proposal_id: str) -> PendingProposal | None:
        self._prune_proposals()
        return self._proposals.get(proposal_id)

    def pop_proposal(self, proposal_id: str) -> PendingProposal | None:
        self._prune_proposals()
        proposal = self._proposals.pop(proposal_id, None)
        if proposal is not None:
            self._notify({
                "type": "approval_decision",
                "approval_id": proposal_id,
                "approved": True,
                "reason": "approved_in_chat",
            })
        return proposal

    def reject_proposal(self, proposal_id: str) -> PendingProposal | None:
        self._prune_proposals()
        proposal = self._proposals.pop(proposal_id, None)
        if proposal is not None:
            self._notify({
                "type": "approval_decision",
                "approval_id": proposal_id,
                "approved": False,
                "reason": "rejected_in_chat",
            })
        return proposal

    def _prune_proposals(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        for key, item in list(self._proposals.items()):
            if item.is_expired(now):
                del self._proposals[key]

    # -- session lease (batch approval for high_risk in gemini_chat) -------
    def grant_session_lease(self, minutes: int) -> float:
        clamped = max(1, min(int(minutes), 60))
        until = time.time() + clamped * 60.0
        self._session_lease_until = max(self._session_lease_until, until)
        logger.info("已开启常规操作对话租约放行: %s 分钟", clamped)
        return self._session_lease_until

    def has_session_lease(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return now < self._session_lease_until

    def session_lease_remaining(self, now: float | None = None) -> int:
        now = time.time() if now is None else now
        return max(0, int(self._session_lease_until - now))

    def revoke_session_lease(self) -> None:
        if self._session_lease_until > 0:
            self._session_lease_until = 0.0
            logger.info("已撤销常规操作对话租约")

    async def aclose(self, reason: str = "cancelled") -> None:
        self._closed = True
        self._session_lease_until = 0.0
        for pending in list(self._pending.values()):
            if not pending.future.done():
                pending.future.set_result(False)
        self._pending.clear()
        self._proposals.clear()
        self._notify({"type": "approval_cleared", "reason": reason})
