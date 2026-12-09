"""Human-in-the-loop approval queue: desktop SSE mode, Gemini in-chat 2-phase proposals,
and fine-grained Scoped Leases with idle TTL.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import secrets
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping

from ..oauth.store import AttemptLimiter
from .sandbox import is_within

logger = logging.getLogger("src.security.approval")

MAX_PREVIEW_CHARS = 400
MAX_PROPOSAL_PREVIEW_CHARS = 2000
MAX_ACTIVE_PROPOSALS = 32
MAX_PROPOSAL_CACHE_BYTES = 32 * 1024 * 1024
DEFAULT_LEASE_IDLE_SECONDS = 600.0

VALID_LEASE_CAPABILITIES = frozenset({
    "workspace_write",
    "dev_commands",
    "background_tasks",
    "all_high_risk",
})

_WRITE_TOOLS = frozenset({"write_file", "edit_file", "write_binary_file"})
_SHELL_TOOLS = frozenset({"run_bash", "run_powershell", "run_command"})
_TASK_TOOLS = frozenset({"start_background_task", "stop_background_task"})


@dataclass(frozen=True)
class ApprovalResult:
    approved: bool
    reason: str  # approved | rejected | timeout | cancelled
    approval_id: str
    grant_lease_minutes: int = 0


@dataclass
class PendingApproval:
    id: str
    tool: str
    arguments: dict[str, Any]
    created_at: float
    expires_at: float
    future: asyncio.Future[tuple[bool, int]] = field(repr=False)

    def public_view(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tool": self.tool,
            "arguments": self.arguments,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "mode": "desktop",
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
    client_id: str | None = None
    from_desktop_timeout: bool = False
    estimated_bytes: int = 0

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


@dataclass
class ScopedLease:
    """Least-privilege temporary authorization bound to workspaces, capabilities, and idle TTL."""

    lease_id: str
    workspaces: tuple[str, ...]
    capabilities: frozenset[str]
    command_prefixes: frozenset[str]
    created_at: float
    expires_at: float
    idle_timeout_sec: float
    last_used_at: float
    client_id: str | None = None
    summary: str = ""

    def is_active(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        if now >= self.expires_at:
            return False
        if self.idle_timeout_sec > 0 and (now - self.last_used_at) >= self.idle_timeout_sec:
            return False
        return True

    def matches(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        client_id: str | None = None,
        now: float | None = None,
    ) -> bool:
        if not self.is_active(now):
            return False
        # Client isolation: if lease is bound to a client_id, require match
        if self.client_id and client_id and self.client_id != client_id:
            return False
        # Capability check
        if "all_high_risk" not in self.capabilities:
            if tool in _WRITE_TOOLS and "workspace_write" not in self.capabilities:
                return False
            elif tool in _SHELL_TOOLS and "dev_commands" not in self.capabilities:
                return False
            elif tool in _TASK_TOOLS and "background_tasks" not in self.capabilities:
                return False
            elif tool not in (_WRITE_TOOLS | _SHELL_TOOLS | _TASK_TOOLS):
                return False
        # Command prefix check (if restricted)
        if self.command_prefixes and tool in (_SHELL_TOOLS | {"start_background_task"}):
            cmd_text = str(arguments.get("command") or "").strip()
            first = cmd_text.split(None, 1)[0].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower() if cmd_text else ""
            if first.endswith(".exe"):
                first = first[:-4]
            if first not in self.command_prefixes:
                return False
        # Workspace scope check (if restricted)
        if self.workspaces:
            target_path = arguments.get("path") or arguments.get("dest_path") or arguments.get("cwd")
            if target_path:
                try:
                    resolved = Path(os.path.realpath(os.path.expanduser(str(target_path).strip())))
                except OSError:
                    return False
                if not any(is_within(resolved, ws) for ws in self.workspaces):
                    return False
        return True

    def touch(self, now: float | None = None) -> None:
        self.last_used_at = time.time() if now is None else now

    def public_view(self, now: float | None = None) -> dict[str, Any]:
        now = time.time() if now is None else now
        hard_rem = max(0, int(self.expires_at - now))
        idle_rem = max(0, int(self.idle_timeout_sec - (now - self.last_used_at))) if self.idle_timeout_sec > 0 else hard_rem
        return {
            "lease_id": self.lease_id,
            "workspaces": list(self.workspaces),
            "capabilities": sorted(self.capabilities),
            "command_prefixes": sorted(self.command_prefixes),
            "remaining_sec": min(hard_rem, idle_rem),
            "hard_remaining_sec": hard_rem,
            "summary": self.summary,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "workspaces": list(self.workspaces),
            "capabilities": sorted(self.capabilities),
            "command_prefixes": sorted(self.command_prefixes),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "idle_timeout_sec": self.idle_timeout_sec,
            "last_used_at": self.last_used_at,
            "client_id": self.client_id,
            "summary": self.summary,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ScopedLease | None":
        try:
            lease_id = str(data["lease_id"]).strip()
            if not lease_id:
                return None
            workspaces = tuple(str(w) for w in (data.get("workspaces") or []) if str(w).strip())
            raw_caps = data.get("capabilities") or []
            capabilities = frozenset(c for c in raw_caps if c in VALID_LEASE_CAPABILITIES)
            if not capabilities:
                capabilities = frozenset({"all_high_risk"})
            command_prefixes = frozenset(
                str(c).strip().lower() for c in (data.get("command_prefixes") or []) if str(c).strip()
            )
            return cls(
                lease_id=lease_id,
                workspaces=workspaces,
                capabilities=capabilities,
                command_prefixes=command_prefixes,
                created_at=float(data["created_at"]),
                expires_at=float(data["expires_at"]),
                idle_timeout_sec=float(data.get("idle_timeout_sec", DEFAULT_LEASE_IDLE_SECONDS)),
                last_used_at=float(data.get("last_used_at", data["created_at"])),
                client_id=str(data["client_id"]) if data.get("client_id") else None,
                summary=str(data.get("summary") or ""),
            )
        except (KeyError, TypeError, ValueError):
            return None


def _estimate_arguments_bytes(arguments: Mapping[str, Any]) -> int:
    total = 0
    for key, value in arguments.items():
        total += len(str(key))
        if isinstance(value, (str, bytes, bytearray)):
            total += len(value)
        else:
            total += 64
    return total


def canonical_payload_hash(tool: str, arguments: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 incrementally without duplicating giant string payloads."""
    digest = hashlib.sha256()
    digest.update(tool.encode("utf-8"))
    digest.update(b"\x00")
    for key in sorted(arguments.keys(), key=str):
        digest.update(str(key).encode("utf-8"))
        digest.update(b"=")
        val = arguments[key]
        if isinstance(val, str):
            digest.update(b"s:")
            digest.update(val.encode("utf-8", errors="surrogatepass"))
        elif isinstance(val, (bytes, bytearray)):
            digest.update(b"b:")
            digest.update(val)
        else:
            encoded = json.dumps(val, sort_keys=True, ensure_ascii=False, default=str)
            digest.update(b"j:")
            digest.update(encoded.encode("utf-8"))
        digest.update(b"\x1e")
    return digest.hexdigest()


def redact_arguments(arguments: Mapping[str, Any], *, max_chars: int = MAX_PREVIEW_CHARS) -> dict[str, Any]:
    """Trim long values so the panel card stays readable and secrets are not shown."""
    redacted: dict[str, Any] = {}
    for key, value in arguments.items():
        name = str(key)
        if any(token in name.lower() for token in ("password", "secret", "token", "key", "pin")):
            redacted[name] = "[已隐藏]"
            continue
        text = value if isinstance(value, str) else str(value)
        total_len = len(text)
        if total_len > max_chars:
            text = text[:max_chars] + "…(" + str(total_len) + " 字符)"
        redacted[name] = text
    return redacted


class ApprovalQueue:
    """In-memory, single-owner approval queue supporting desktop modals, chat proposals, and scoped leases."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 90.0,
        proposal_ttl_seconds: float = 180.0,
        state_store: Any = None,
    ) -> None:
        self.timeout_seconds = timeout_seconds
        self.proposal_ttl_seconds = proposal_ttl_seconds
        self._state_store = state_store
        self._pending: dict[str, PendingApproval] = {}
        self._proposals: dict[str, PendingProposal] = {}
        self._leases: dict[str, ScopedLease] = {}
        self._listeners: list[Callable[[dict[str, Any]], None]] = []
        self._closed = False
        self.pin_limiter = AttemptLimiter(
            max_failures=5,
            lock_seconds=300.0,
            window_seconds=600.0,
            global_max_failures=10,
        )
        self._load_persisted_leases()

    def _load_persisted_leases(self) -> None:
        if self._state_store is None or not hasattr(self._state_store, "get_leases"):
            return
        now = time.time()
        raw_leases = self._state_store.get_leases()
        dropped = False
        for item in raw_leases:
            lease = ScopedLease.from_dict(item)
            if lease is not None and lease.is_active(now):
                self._leases[lease.lease_id] = lease
            else:
                dropped = True
        if dropped:
            self._persist_leases()

    def _persist_leases(self) -> None:
        if self._state_store is None or not hasattr(self._state_store, "set_leases"):
            return
        try:
            self._state_store.set_leases([lease.to_dict() for lease in self._leases.values()])
        except OSError:  # pragma: no cover - best effort
            logger.warning("持久化作用域租约失败", exc_info=True)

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
        future: asyncio.Future[tuple[bool, int]] = asyncio.get_running_loop().create_future()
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
        grant_lease_minutes = 0
        try:
            approved, grant_lease_minutes = await asyncio.wait_for(future, timeout=timeout)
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
        return ApprovalResult(
            approved=approved,
            reason=reason,
            approval_id=approval_id,
            grant_lease_minutes=grant_lease_minutes,
        )

    def resolve(self, approval_id: str, approved: bool, *, grant_lease_minutes: int = 0) -> bool:
        pending = self._pending.get(approval_id)
        if pending is not None and not pending.future.done():
            minutes = max(0, min(int(grant_lease_minutes), 60)) if approved else 0
            pending.future.set_result((bool(approved), minutes))
            return True
        # Desktop panel can reject a pending chat proposal if desired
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
        client_id: str | None = None,
        from_desktop_timeout: bool = False,
    ) -> PendingProposal:
        if self._closed:
            raise RuntimeError("审批队列已关闭")
        now = time.time()
        self._prune_proposals(now)
        args_dict = dict(arguments)
        est_bytes = _estimate_arguments_bytes(args_dict)
        self._enforce_proposal_bounds(est_bytes)
        ttl_sec = self.proposal_ttl_seconds if ttl is None else ttl
        proposal_id = "apr_" + secrets.token_urlsafe(16)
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
            client_id=client_id,
            from_desktop_timeout=from_desktop_timeout,
            estimated_bytes=est_bytes,
        )
        self._proposals[proposal_id] = proposal
        self._notify({"type": "proposal_created", "approval": proposal.public_view()})
        logger.info("已生成对话内待确认提案: %s (%s, requires_pin=%s)", tool, proposal_id, requires_pin)
        return proposal

    def _enforce_proposal_bounds(self, incoming_bytes: int) -> None:
        while len(self._proposals) >= MAX_ACTIVE_PROPOSALS:
            oldest_key = next(iter(self._proposals))
            del self._proposals[oldest_key]
        total = sum(p.estimated_bytes for p in self._proposals.values()) + incoming_bytes
        while total > MAX_PROPOSAL_CACHE_BYTES and self._proposals:
            oldest_key = next(iter(self._proposals))
            removed = self._proposals.pop(oldest_key)
            total -= removed.estimated_bytes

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

    # -- scoped leases (least-privilege batch authorization) ---------------
    def grant_scoped_lease(
        self,
        *,
        minutes: int,
        workspaces: list[str] | tuple[str, ...] = (),
        capabilities: set[str] | frozenset[str] | list[str] = ("all_high_risk",),
        command_prefixes: set[str] | frozenset[str] | list[str] = (),
        idle_timeout_sec: float = DEFAULT_LEASE_IDLE_SECONDS,
        client_id: str | None = None,
        summary: str = "",
    ) -> ScopedLease:
        now = time.time()
        self._prune_leases(now)
        clamped = max(1, min(int(minutes), 60))
        norm_caps = frozenset(c for c in capabilities if c in VALID_LEASE_CAPABILITIES) or frozenset({"all_high_risk"})
        norm_ws = tuple(str(Path(os.path.realpath(os.path.expanduser(str(w))))) for w in workspaces if str(w).strip())
        norm_cmds = frozenset(str(c).strip().lower() for c in command_prefixes if str(c).strip())
        lease = ScopedLease(
            lease_id="lse_" + secrets.token_hex(6),
            workspaces=norm_ws,
            capabilities=norm_caps,
            command_prefixes=norm_cmds,
            created_at=now,
            expires_at=now + clamped * 60.0,
            idle_timeout_sec=max(60.0, min(float(idle_timeout_sec), clamped * 60.0)),
            last_used_at=now,
            client_id=client_id,
            summary=summary or f"{clamped} 分钟作用域租约",
        )
        self._leases[lease.lease_id] = lease
        self._persist_leases()
        self._notify({"type": "lease_updated", "leases": self.list_leases(now)})
        logger.info(
            "已签发作用域租约 %s: %s 分钟 caps=%s workspaces=%s",
            lease.lease_id, clamped, sorted(norm_caps), norm_ws or ("*",),
        )
        return lease

    def match_lease(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        client_id: str | None = None,
        now: float | None = None,
    ) -> ScopedLease | None:
        now = time.time() if now is None else now
        self._prune_leases(now)
        for lease in self._leases.values():
            if lease.matches(tool, arguments, client_id=client_id, now=now):
                prev_used = lease.last_used_at
                lease.touch(now)
                if (now - prev_used) >= 5.0:
                    self._persist_leases()
                return lease
        return None

    def list_leases(self, now: float | None = None) -> list[dict[str, Any]]:
        now = time.time() if now is None else now
        self._prune_leases(now)
        return [lease.public_view(now) for lease in self._leases.values()]

    def revoke_lease(self, lease_id: str) -> bool:
        removed = self._leases.pop(lease_id, None)
        if removed is not None:
            self._persist_leases()
            self._notify({"type": "lease_updated", "leases": self.list_leases()})
            logger.info("已撤销作用域租约 %s", lease_id)
            return True
        return False

    def revoke_all_leases(self) -> int:
        count = len(self._leases)
        if count:
            self._leases.clear()
            self._persist_leases()
            self._notify({"type": "lease_updated", "leases": []})
            logger.info("已撤销全部作用域租约 (%s 条)", count)
        return count

    def _prune_leases(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        pruned = False
        for key, lease in list(self._leases.items()):
            if not lease.is_active(now):
                del self._leases[key]
                pruned = True
        if pruned:
            self._persist_leases()

    # -- backward-compatible session lease helpers -------------------------
    def grant_session_lease(self, minutes: int, *, client_id: str | None = None) -> float:
        lease = self.grant_scoped_lease(
            minutes=minutes,
            capabilities=("all_high_risk",),
            client_id=client_id,
            summary=f"{minutes} 分钟常规操作会话租约",
        )
        return lease.expires_at

    def has_session_lease(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        self._prune_leases(now)
        return bool(self._leases)

    def session_lease_remaining(self, now: float | None = None) -> int:
        now = time.time() if now is None else now
        self._prune_leases(now)
        if not self._leases:
            return 0
        return max(lease.public_view(now)["remaining_sec"] for lease in self._leases.values())

    def revoke_session_lease(self) -> None:
        self.revoke_all_leases()

    async def aclose(self, reason: str = "cancelled") -> None:
        self._closed = True
        if reason == "reload":
            # Preserve persisted leases in state.json for the replacement worker.
            self._leases.clear()
        else:
            self.revoke_all_leases()
        for pending in list(self._pending.values()):
            if not pending.future.done():
                pending.future.set_result((False, 0))
        self._pending.clear()
        self._proposals.clear()
        self._notify({"type": "approval_cleared", "reason": reason})
