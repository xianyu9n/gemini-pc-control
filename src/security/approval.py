"""Human-in-the-loop approval queue: Gemini in-chat 2-phase proposals and Scoped Leases."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Mapping

from ..oauth.store import AttemptLimiter
from .redaction import HIDDEN, redact_inline
from .sandbox import is_within

logger = logging.getLogger("src.security.approval")

MAX_PREVIEW_CHARS = 400
MAX_PROPOSAL_PREVIEW_CHARS = 2000
MAX_ACTIVE_PROPOSALS = 32
MAX_PROPOSAL_CACHE_BYTES = 32 * 1024 * 1024
DEFAULT_LEASE_IDLE_SECONDS = 600.0

VALID_LEASE_CAPABILITIES = frozenset({
    "workspace_write",
    "workspace_script",
    "dev_commands",
    "background_tasks",
    "screen_capture",
    "all_high_risk",
})

_WRITE_TOOLS = frozenset({"write_file", "edit_file", "write_binary_file"})
_CODEMODE_TOOLS = frozenset({"run_workspace_script"})
_SHELL_TOOLS = frozenset({"run_bash", "run_powershell", "run_command"})
_TASK_TOOLS = frozenset({"start_background_task", "stop_background_task"})
_SCREEN_TOOLS = frozenset({"take_screenshot"})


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
    action_category: str = ""
    action_summary: str = ""
    estimated_bytes: int = 0

    def is_expired(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        return now >= self.expires_at

    def public_view(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tool": self.tool,
            "action_category": self.action_category,
            "action_summary": self.action_summary,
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
        if self.client_id and self.client_id != client_id:
            return False
        if tool in _SCREEN_TOOLS:
            if "screen_capture" not in self.capabilities:
                return False
        elif "all_high_risk" not in self.capabilities:
            if tool in _WRITE_TOOLS and "workspace_write" not in self.capabilities:
                return False
            elif tool in _CODEMODE_TOOLS and "workspace_script" not in self.capabilities:
                return False
            elif tool in _SHELL_TOOLS and "dev_commands" not in self.capabilities:
                return False
            elif tool in _TASK_TOOLS and "background_tasks" not in self.capabilities:
                return False
            elif tool not in (_WRITE_TOOLS | _CODEMODE_TOOLS | _SHELL_TOOLS | _TASK_TOOLS):
                return False
        if self.command_prefixes and tool in (_SHELL_TOOLS | {"start_background_task"}):
            cmd_text = str(arguments.get("command") or "").strip()
            first = cmd_text.split(None, 1)[0].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower() if cmd_text else ""
            if first.endswith(".exe"):
                first = first[:-4]
            if first not in self.command_prefixes:
                return False
        if self.workspaces:
            target_path = (
                arguments.get("path")
                or arguments.get("dest_path")
                or arguments.get("cwd")
                or arguments.get("workspace_root")
            )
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
            raw_caps = data.get("capabilities")
            if not isinstance(raw_caps, (list, tuple, set, frozenset)) or not raw_caps:
                return None
            if any(not isinstance(c, str) or c not in VALID_LEASE_CAPABILITIES for c in raw_caps):
                return None
            capabilities = frozenset(raw_caps)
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


_SENSITIVE_KEYS = ("password", "passwd", "secret", "token", "key", "pin", "authorization", "cookie", "credential")


def _preview(value: Any, limit: int, depth: int = 0) -> str:
    """Mask named fields before stringifying a container; bound recursive previews."""
    if depth > 8:
        return HIDDEN
    if isinstance(value, Mapping):
        value = _redacted_fields(value, limit, depth + 1)
    elif isinstance(value, (list, tuple)):
        value = [_preview(item, limit, depth + 1) for item in value]
    text = value if isinstance(value, str) else str(value)
    clipped = len(text) > limit
    # Never scan a multi-megabyte file just to display a short prefix.
    preview = redact_inline(text[:limit], clipped=clipped)
    return preview[:limit] + (f"…({len(text)} 字符)" if clipped else "")


def _redacted_fields(arguments: Mapping[str, Any], limit: int, depth: int) -> dict[str, Any]:
    redacted: dict[str, Any] = {}
    for key, value in arguments.items():
        name = str(key)
        sensitive = any(token in name.lower() for token in _SENSITIVE_KEYS)
        redacted[redact_inline(name)] = HIDDEN if sensitive else _preview(value, limit, depth)
    return redacted


def redact_arguments(arguments: Mapping[str, Any], *, max_chars: int = MAX_PREVIEW_CHARS) -> dict[str, Any]:
    """Return display-only previews; never change the arguments used for approval or execution."""
    return _redacted_fields(arguments, max(0, max_chars), 0)


class ApprovalQueue:
    """In-memory, single-owner approval queue for Gemini in-chat proposals and scoped leases."""

    def __init__(
        self,
        *,
        proposal_ttl_seconds: float = 180.0,
        state_store: Any = None,
    ) -> None:
        self.proposal_ttl_seconds = proposal_ttl_seconds
        self._state_store = state_store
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

    async def _async_persist_leases(self) -> None:
        if self._state_store is None:
            return
        payload = [lease.to_dict() for lease in self._leases.values()]
        try:
            if hasattr(self._state_store, "async_set_leases"):
                await self._state_store.async_set_leases(payload)
            elif hasattr(self._state_store, "set_leases"):
                await asyncio.to_thread(self._state_store.set_leases, payload)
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

    def pending(self) -> list[dict[str, Any]]:
        self._prune_proposals()
        return [item.public_view() for item in self._proposals.values()]

    def pending_count(self) -> int:
        self._prune_proposals()
        return len(self._proposals)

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
        action_category: str = "",
        action_summary: str = "",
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
            action_category=action_category,
            action_summary=action_summary,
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
    def _build_scoped_lease(
        self,
        *,
        now: float,
        minutes: int,
        workspaces: list[str] | tuple[str, ...] = (),
        capabilities: Iterable[str] = ("all_high_risk",),
        command_prefixes: Iterable[str] = (),
        idle_timeout_sec: float = DEFAULT_LEASE_IDLE_SECONDS,
        client_id: str | None = None,
        summary: str = "",
    ) -> tuple[ScopedLease, int, frozenset[str], tuple[str, ...]]:
        clamped = max(1, min(int(minutes), 60))
        raw_caps = list(capabilities)
        if not raw_caps or any(c not in VALID_LEASE_CAPABILITIES for c in raw_caps):
            raise ValueError("capabilities 不能为空且必须全部有效")
        norm_caps = frozenset(raw_caps)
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
        return lease, clamped, norm_caps, norm_ws

    def grant_scoped_lease(
        self,
        *,
        minutes: int,
        workspaces: list[str] | tuple[str, ...] = (),
        capabilities: Iterable[str] = ("all_high_risk",),
        command_prefixes: Iterable[str] = (),
        idle_timeout_sec: float = DEFAULT_LEASE_IDLE_SECONDS,
        client_id: str | None = None,
        summary: str = "",
    ) -> ScopedLease:
        now = time.time()
        lease, clamped, norm_caps, norm_ws = self._build_scoped_lease(
            now=now,
            minutes=minutes,
            workspaces=workspaces,
            capabilities=capabilities,
            command_prefixes=command_prefixes,
            idle_timeout_sec=idle_timeout_sec,
            client_id=client_id,
            summary=summary,
        )
        self._prune_leases_in_memory(now)
        self._leases[lease.lease_id] = lease
        self._persist_leases()
        self._notify({"type": "lease_updated", "leases": [item.public_view(now) for item in self._leases.values()]})
        logger.info(
            "已签发作用域租约 %s: %s 分钟 caps=%s workspaces=%s",
            lease.lease_id, clamped, sorted(norm_caps), norm_ws or ("*",),
        )
        return lease

    async def async_grant_scoped_lease(
        self,
        *,
        minutes: int,
        workspaces: list[str] | tuple[str, ...] = (),
        capabilities: Iterable[str] = ("all_high_risk",),
        command_prefixes: Iterable[str] = (),
        idle_timeout_sec: float = DEFAULT_LEASE_IDLE_SECONDS,
        client_id: str | None = None,
        summary: str = "",
    ) -> ScopedLease:
        now = time.time()
        lease, clamped, norm_caps, norm_ws = self._build_scoped_lease(
            now=now,
            minutes=minutes,
            workspaces=workspaces,
            capabilities=capabilities,
            command_prefixes=command_prefixes,
            idle_timeout_sec=idle_timeout_sec,
            client_id=client_id,
            summary=summary,
        )
        self._prune_leases_in_memory(now)
        self._leases[lease.lease_id] = lease
        await self._async_persist_leases()
        self._notify({"type": "lease_updated", "leases": [item.public_view(now) for item in self._leases.values()]})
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
        touch: bool = True,
    ) -> ScopedLease | None:
        now = time.time() if now is None else now
        pruned = self._prune_leases_in_memory(now)
        matched: ScopedLease | None = None
        touched_persist = False
        for lease in self._leases.values():
            if lease.matches(tool, arguments, client_id=client_id, now=now):
                if touch:
                    prev_used = lease.last_used_at
                    lease.touch(now)
                    if (now - prev_used) >= 5.0:
                        touched_persist = True
                matched = lease
                break
        if pruned or touched_persist:
            self._persist_leases()
        return matched

    async def async_match_lease(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        client_id: str | None = None,
        now: float | None = None,
        touch: bool = True,
    ) -> ScopedLease | None:
        now = time.time() if now is None else now
        pruned = self._prune_leases_in_memory(now)
        matched: ScopedLease | None = None
        touched_persist = False
        for lease in self._leases.values():
            if lease.matches(tool, arguments, client_id=client_id, now=now):
                if touch:
                    prev_used = lease.last_used_at
                    lease.touch(now)
                    if (now - prev_used) >= 5.0:
                        touched_persist = True
                matched = lease
                break
        if pruned or touched_persist:
            await self._async_persist_leases()
        return matched

    def match_lease_by_id(
        self,
        lease_id: str,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        client_id: str | None = None,
        now: float | None = None,
    ) -> ScopedLease | None:
        """Verify that a specific *lease_id* is active and covers *tool* / *arguments*."""
        now = time.time() if now is None else now
        pruned = self._prune_leases_in_memory(now)
        lease = self._leases.get(lease_id)
        matched: ScopedLease | None = None
        touched_persist = False
        if lease is not None and lease.matches(tool, arguments, client_id=client_id, now=now):
            prev_used = lease.last_used_at
            lease.touch(now)
            if (now - prev_used) >= 5.0:
                touched_persist = True
            matched = lease
        if pruned or touched_persist:
            self._persist_leases()
        return matched

    async def async_match_lease_by_id(
        self,
        lease_id: str,
        tool: str,
        arguments: Mapping[str, Any],
        *,
        client_id: str | None = None,
        now: float | None = None,
    ) -> ScopedLease | None:
        """Async variant of match_lease_by_id that persists off the event loop."""
        now = time.time() if now is None else now
        pruned = self._prune_leases_in_memory(now)
        lease = self._leases.get(lease_id)
        matched: ScopedLease | None = None
        touched_persist = False
        if lease is not None and lease.matches(tool, arguments, client_id=client_id, now=now):
            prev_used = lease.last_used_at
            lease.touch(now)
            if (now - prev_used) >= 5.0:
                touched_persist = True
            matched = lease
        if pruned or touched_persist:
            await self._async_persist_leases()
        return matched

    def list_leases(self, now: float | None = None) -> list[dict[str, Any]]:
        now = time.time() if now is None else now
        self._prune_leases(now)
        return [lease.public_view(now) for lease in self._leases.values()]

    async def async_list_leases(self, now: float | None = None) -> list[dict[str, Any]]:
        now = time.time() if now is None else now
        await self._async_prune_leases(now)
        return [lease.public_view(now) for lease in self._leases.values()]

    def revoke_lease(self, lease_id: str) -> bool:
        removed = self._leases.pop(lease_id, None)
        if removed is not None:
            self._persist_leases()
            self._notify({"type": "lease_updated", "leases": self.list_leases()})
            logger.info("已撤销作用域租约 %s", lease_id)
            return True
        return False

    async def async_revoke_lease(self, lease_id: str) -> bool:
        removed = self._leases.pop(lease_id, None)
        if removed is not None:
            await self._async_persist_leases()
            self._notify({"type": "lease_updated", "leases": await self.async_list_leases()})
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

    async def async_revoke_all_leases(self) -> int:
        count = len(self._leases)
        if count:
            self._leases.clear()
            await self._async_persist_leases()
            self._notify({"type": "lease_updated", "leases": []})
            logger.info("已撤销全部作用域租约 (%s 条)", count)
        return count

    def _prune_leases_in_memory(self, now: float) -> bool:
        pruned = False
        for key, lease in list(self._leases.items()):
            if not lease.is_active(now):
                del self._leases[key]
                pruned = True
        return pruned

    def _prune_leases(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        if self._prune_leases_in_memory(now):
            self._persist_leases()

    async def _async_prune_leases(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        if self._prune_leases_in_memory(now):
            await self._async_persist_leases()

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
            await self.async_revoke_all_leases()
        self._proposals.clear()
        self._notify({"type": "approval_cleared", "reason": reason})
