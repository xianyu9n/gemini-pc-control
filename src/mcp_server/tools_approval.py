"""MCP tool for two-phase in-chat confirmation (gemini_chat approval mode)."""

from __future__ import annotations

import hmac
import logging
import time
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from ..security.approval import canonical_payload_hash, redact_arguments
from ..security.gate import _current_client
from ..security.sandbox import SecurityError
from .common import ToolDeps

logger = logging.getLogger("src.mcp.approval")


async def confirm_pending_action(
    deps: ToolDeps,
    approval_id: str,
    approved: bool = True,
    pin: str | None = None,
    allow_session_minutes: int = 0,
) -> Any:
    """Confirm or reject a pending two-phase proposal created in gemini_chat mode."""
    started = time.perf_counter()
    client_id, subject = _current_client()
    snapshot = deps.state.snapshot()

    if snapshot["emergency_stop"]:
        raise ToolError("Emergency stop is active")

    proposal = deps.approvals.get_proposal(approval_id)
    if proposal is None:
        raise ToolError("待确认提案不存在或已过期: " + approval_id)

    if not approved:
        deps.approvals.reject_proposal(approval_id)
        deps.audit.approval(
            tool=proposal.tool,
            ok=False,
            approval="rejected_in_chat",
            arguments=redact_arguments(proposal.arguments),
            client_id=client_id,
            subject=subject,
            detail={"approval_id": approval_id},
        )
        return {"status": "rejected", "approval_id": approval_id, "tool": proposal.tool}

    if proposal.requires_pin:
        limiter_key = client_id or "chat"
        remaining = deps.approvals.pin_limiter.remaining_lock(limiter_key)
        if remaining > 0:
            raise ToolError(f"PIN 连续输入错误次数过多，已锁定 {int(remaining)} 秒")
        expected_pin = deps.settings.approval_pin_value
        provided_pin = (pin or "").strip()
        if not expected_pin or not hmac.compare_digest(provided_pin, expected_pin):
            lock_for = deps.approvals.pin_limiter.record_failure(limiter_key)
            deps.audit.approval(
                tool=proposal.tool,
                ok=False,
                approval="pin_failed",
                arguments=redact_arguments(proposal.arguments),
                client_id=client_id,
                subject=subject,
                detail={"approval_id": approval_id, "locked_sec": lock_for},
            )
            if lock_for > 0:
                raise ToolError(f"PIN 不正确，已锁定 {int(lock_for)} 秒")
            raise ToolError("审批 PIN 不正确，请向用户重新确认 PIN")
        deps.approvals.pin_limiter.record_success(limiter_key)

    # Re-verify emergency_stop & tool switch right before execution
    latest = deps.state.snapshot()
    if latest["emergency_stop"]:
        raise ToolError("Emergency stop is active")
    if not latest["tool_switches"].get(proposal.tool, True):
        raise ToolError("工具已在桌面面板关闭: " + proposal.tool)

    # Verify payload integrity
    actual_hash = canonical_payload_hash(proposal.tool, proposal.arguments)
    if not hmac.compare_digest(actual_hash, proposal.payload_hash):
        deps.approvals.reject_proposal(approval_id)
        raise ToolError("提案参数完整性校验失败，已取消")

    popped = deps.approvals.pop_proposal(approval_id)
    if popped is None:
        raise ToolError("待确认提案不存在或已过期: " + approval_id)

    if allow_session_minutes > 0:
        deps.approvals.grant_session_lease(allow_session_minutes)

    deps.audit.approval(
        tool=popped.tool,
        ok=True,
        approval="approved_in_chat",
        arguments=redact_arguments(popped.arguments),
        client_id=client_id,
        subject=subject,
        detail={
            "approval_id": approval_id,
            "requires_pin": popped.requires_pin,
            "allow_session_minutes": allow_session_minutes if allow_session_minutes > 0 else None,
        },
    )

    try:
        result = await popped.action()
    except ToolError as exc:
        deps.audit.tool_call(
            tool=popped.tool,
            ok=False,
            error=str(exc),
            duration_ms=(time.perf_counter() - started) * 1000.0,
            arguments=redact_arguments(popped.arguments),
            client_id=client_id,
            subject=subject,
            approval="approved_in_chat",
        )
        raise
    except SecurityError as exc:
        deps.audit.tool_call(
            tool=popped.tool,
            ok=False,
            error=str(exc),
            duration_ms=(time.perf_counter() - started) * 1000.0,
            arguments=redact_arguments(popped.arguments),
            client_id=client_id,
            subject=subject,
            approval="approved_in_chat",
        )
        raise ToolError(str(exc)) from exc
    except Exception as exc:
        logger.exception("确认执行工具 %s 失败", popped.tool)
        message = "工具执行失败: " + type(exc).__name__ + ": " + str(exc)
        deps.audit.tool_call(
            tool=popped.tool,
            ok=False,
            error=message,
            duration_ms=(time.perf_counter() - started) * 1000.0,
            arguments=redact_arguments(popped.arguments),
            client_id=client_id,
            subject=subject,
            approval="approved_in_chat",
        )
        raise ToolError(message) from exc

    deps.audit.tool_call(
        tool=popped.tool,
        ok=True,
        duration_ms=(time.perf_counter() - started) * 1000.0,
        arguments=redact_arguments(popped.arguments),
        client_id=client_id,
        subject=subject,
        approval="approved_in_chat",
    )
    return result


def register(server: MCPServer, deps: ToolDeps) -> None:
    @server.tool(name="confirm_pending_action")
    async def tool_confirm_pending_action(
        approval_id: str,
        approved: bool = True,
        pin: str | None = None,
        allow_session_minutes: int = 0,
    ) -> Any:
        """在 gemini_chat 模式下确认或拒绝待执行提案；极高危提案需用户提供审批 PIN。仅当用户明确要求连续免确认时可设 allow_session_minutes（1-60）自动放行后续常规工作区变更（极高危操作仍需 PIN）。"""
        return await confirm_pending_action(
            deps,
            approval_id,
            approved=approved,
            pin=pin,
            allow_session_minutes=allow_session_minutes,
        )
