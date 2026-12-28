"""MCP tools for two-phase in-chat confirmation and upfront Scoped Work Leases."""

from __future__ import annotations

import hmac
import logging
import time
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import TextContent, ToolAnnotations

from ..security.action_summarizer import summarize_action
from ..security.approval import VALID_LEASE_CAPABILITIES, async_canonical_payload_hash, redact_arguments
from ..security.audit import async_build_io_metrics
from ..security.gate import _current_client
from ..security.sandbox import SecurityError
from .common import ToolDeps, compact_json_text, compact_tool_result

logger = logging.getLogger("src.mcp.approval")


def _verify_pin(
    deps: ToolDeps,
    *,
    pin: str | None,
    tool: str,
    approval_id: str,
    arguments: dict[str, Any],
    client_id: str | None,
    subject: str | None,
    action_category: str | None = None,
    action_summary: str | None = None,
) -> None:
    limiter_key = client_id or "chat"
    remaining = deps.approvals.pin_limiter.remaining_lock(limiter_key)
    if remaining > 0:
        raise ToolError(f"PIN 连续输入错误次数过多，已锁定 {int(remaining)} 秒")
    expected_pin = deps.settings.approval_pin_value
    provided_pin = (pin or "").strip()
    if not expected_pin or not hmac.compare_digest(provided_pin, expected_pin):
        lock_for = deps.approvals.pin_limiter.record_failure(limiter_key)
        deps.audit.approval(
            tool=tool,
            ok=False,
            approval="pin_failed",
            arguments=redact_arguments(arguments),
            client_id=client_id,
            subject=subject,
            action_category=action_category,
            action_summary=action_summary,
            detail={"approval_id": approval_id, "locked_sec": lock_for},
        )
        if lock_for > 0:
            raise ToolError(f"PIN 不正确，已锁定 {int(lock_for)} 秒")
        raise ToolError("审批 PIN 不正确，请向用户重新确认 PIN")
    deps.approvals.pin_limiter.record_success(limiter_key)


async def confirm_pending_action(
    deps: ToolDeps,
    approval_id: str,
    approved: bool = True,
    pin: str | None = None,
    allow_session_minutes: int = 0,
) -> Any:
    """Confirm or reject a pending two-phase proposal in Gemini chat."""
    started = time.perf_counter()
    client_id, subject = _current_client()
    snapshot = deps.state.snapshot()

    if snapshot["emergency_stop"]:
        raise ToolError("Emergency stop is active")

    proposal = deps.approvals.get_proposal(approval_id)
    if proposal is None:
        raise ToolError("待确认提案不存在或已过期: " + approval_id)

    if proposal.client_id and proposal.client_id != client_id:
        raise ToolError("无权确认其他客户端发起的待确认提案")

    if not approved:
        deps.approvals.reject_proposal(approval_id)
        deps.audit.approval(
            tool=proposal.tool,
            ok=False,
            approval="rejected_in_chat",
            arguments=redact_arguments(proposal.arguments),
            client_id=client_id,
            subject=subject,
            action_category=proposal.action_category or None,
            action_summary=proposal.action_summary or None,
            detail={"approval_id": approval_id},
        )
        return {"status": "rejected", "approval_id": approval_id, "tool": proposal.tool}

    clamped_minutes = max(1, min(int(allow_session_minutes), 60)) if allow_session_minutes > 0 else 0
    needs_pin = proposal.requires_pin or clamped_minutes > 0
    if needs_pin:
        _verify_pin(
            deps,
            pin=pin,
            tool=proposal.tool,
            approval_id=approval_id,
            arguments=proposal.arguments,
            client_id=client_id,
            subject=subject,
            action_category=proposal.action_category or None,
            action_summary=proposal.action_summary or None,
        )

    latest = deps.state.snapshot()
    if latest["emergency_stop"]:
        raise ToolError("Emergency stop is active")
    if proposal.tool != "request_work_lease" and not latest["tool_switches"].get(proposal.tool, True):
        raise ToolError("工具已在桌面面板关闭: " + proposal.tool)

    actual_hash = await async_canonical_payload_hash(proposal.tool, proposal.arguments)
    if not hmac.compare_digest(actual_hash, proposal.payload_hash):
        deps.approvals.reject_proposal(approval_id)
        raise ToolError("提案参数完整性校验失败，已取消")

    latest = deps.state.snapshot()
    if latest["emergency_stop"]:
        raise ToolError("Emergency stop is active")
    if proposal.tool != "request_work_lease" and not latest["tool_switches"].get(proposal.tool, True):
        raise ToolError("工具已在桌面面板关闭: " + proposal.tool)

    popped = deps.approvals.pop_proposal(approval_id)
    if popped is None:
        raise ToolError("待确认提案不存在或已过期: " + approval_id)

    granted_lease_id: str | None = None
    if clamped_minutes > 0:
        if popped.tool == "take_screenshot":
            lease = deps.approvals.grant_scoped_lease(
                minutes=clamped_minutes,
                workspaces=(),
                capabilities=("screen_capture",),
                client_id=client_id,
                summary=f"对话内 PIN 授权 {clamped_minutes} 分钟截屏租约",
            )
        else:
            lease = deps.approvals.grant_scoped_lease(
                minutes=clamped_minutes,
                workspaces=latest.get("workspaces") or [],
                capabilities=("all_high_risk",),
                client_id=client_id,
                summary=f"对话内 PIN 授权 {clamped_minutes} 分钟常规工作区租约",
            )
        granted_lease_id = lease.lease_id

    deps.audit.approval(
        tool=popped.tool,
        ok=True,
        approval="approved_in_chat",
        arguments=redact_arguments(popped.arguments),
        client_id=client_id,
        subject=subject,
        action_category=popped.action_category or None,
        action_summary=popped.action_summary or None,
        detail={
            "approval_id": approval_id,
            "requires_pin": needs_pin,
            "allow_session_minutes": clamped_minutes if clamped_minutes > 0 else None,
            "lease_id": granted_lease_id,
        },
    )

    try:
        result = await popped.action()
    except ToolError as exc:
        detail = await async_build_io_metrics(popped.arguments, str(exc))
        deps.audit.tool_call(
            tool=popped.tool,
            ok=False,
            error=str(exc),
            duration_ms=(time.perf_counter() - started) * 1000.0,
            arguments=redact_arguments(popped.arguments),
            client_id=client_id,
            subject=subject,
            approval="approved_in_chat",
            action_category=popped.action_category or None,
            action_summary=popped.action_summary or None,
            detail=detail,
        )
        raise
    except SecurityError as exc:
        detail = await async_build_io_metrics(popped.arguments, str(exc))
        deps.audit.tool_call(
            tool=popped.tool,
            ok=False,
            error=str(exc),
            duration_ms=(time.perf_counter() - started) * 1000.0,
            arguments=redact_arguments(popped.arguments),
            client_id=client_id,
            subject=subject,
            approval="approved_in_chat",
            action_category=popped.action_category or None,
            action_summary=popped.action_summary or None,
            detail=detail,
        )
        raise ToolError(str(exc)) from exc
    except Exception as exc:
        logger.exception("确认执行工具 %s 失败", popped.tool)
        message = "工具执行失败: " + type(exc).__name__ + ": " + str(exc)
        detail = await async_build_io_metrics(popped.arguments, message)
        deps.audit.tool_call(
            tool=popped.tool,
            ok=False,
            error=message,
            duration_ms=(time.perf_counter() - started) * 1000.0,
            arguments=redact_arguments(popped.arguments),
            client_id=client_id,
            subject=subject,
            approval="approved_in_chat",
            action_category=popped.action_category or None,
            action_summary=popped.action_summary or None,
            detail=detail,
        )
        raise ToolError(message) from exc

    detail = await async_build_io_metrics(popped.arguments, result)
    deps.audit.tool_call(
        tool=popped.tool,
        ok=True,
        duration_ms=(time.perf_counter() - started) * 1000.0,
        arguments=redact_arguments(popped.arguments),
        client_id=client_id,
        subject=subject,
        approval="approved_in_chat",
        action_category=popped.action_category or None,
        action_summary=popped.action_summary or None,
        detail=detail,
    )
    return result


async def request_work_lease(
    deps: ToolDeps,
    workspace: str | None = None,
    capabilities: list[str] | None = None,
    minutes: int = 20,
    command_prefixes: list[str] | None = None,
    summary: str = "",
) -> dict[str, Any]:
    """Request an upfront least-privilege Scoped Lease (confirmed with 1 PIN)."""
    client_id, subject = _current_client()
    snapshot = deps.state.snapshot()
    if snapshot["emergency_stop"]:
        raise ToolError("Emergency stop is active")

    clamped_minutes = max(1, min(int(minutes), 60))
    raw_caps = capabilities if capabilities is not None else ["workspace_write", "dev_commands"]
    if not raw_caps:
        raise ToolError("capabilities 不能为空，可选: " + ", ".join(sorted(VALID_LEASE_CAPABILITIES)))
    unknown_caps = [c for c in raw_caps if c not in VALID_LEASE_CAPABILITIES]
    if unknown_caps:
        raise ToolError(
            "capabilities 包含无效项: " + ", ".join(unknown_caps)
            + "；可选: " + ", ".join(sorted(VALID_LEASE_CAPABILITIES))
        )
    valid_caps = list(dict.fromkeys(raw_caps))

    target_workspaces: list[str] = []
    if workspace:
        resolved = deps.sandbox.check_write(workspace)
        target_workspaces = [str(resolved)]
    elif set(valid_caps) != {"screen_capture"}:
        target_workspaces = list(snapshot.get("workspaces") or [])

    prefixes = [p.strip().lower() for p in (command_prefixes or []) if p and p.strip()]
    lease_summary = summary or f"申请 {clamped_minutes} 分钟工作区开发租约"
    lease_args = {
        "workspaces": target_workspaces,
        "capabilities": valid_caps,
        "minutes": clamped_minutes,
        "command_prefixes": prefixes,
        "summary": lease_summary,
    }
    action_sum = summarize_action("request_work_lease", lease_args, workspaces=snapshot.get("workspaces") or ())

    async def _grant() -> dict[str, Any]:
        lease = deps.approvals.grant_scoped_lease(
            minutes=clamped_minutes,
            workspaces=target_workspaces,
            capabilities=valid_caps,
            command_prefixes=prefixes,
            client_id=client_id,
            summary=lease_summary,
        )
        return {"status": "lease_granted", "lease": lease.public_view()}

    proposal = deps.approvals.create_proposal(
        "request_work_lease",
        lease_args,
        risk_level="critical",
        requires_pin=True,
        reason="签发作用域免确认租约需验证 1 次审批 PIN（极高危操作仍始终需 PIN）",
        action=_grant,
        client_id=client_id,
        action_category=action_sum.category,
        action_summary=action_sum.summary,
    )
    deps.audit.approval(
        tool="request_work_lease",
        ok=None,
        approval="pending_in_chat",
        arguments=redact_arguments(lease_args),
        client_id=client_id,
        subject=subject,
        action_category=action_sum.category,
        action_summary=action_sum.summary,
        detail={"approval_id": proposal.id, "requires_pin": True},
    )
    return {
        "status": "approval_required",
        "approval_id": proposal.id,
        "tool": "request_work_lease",
        "action_category": action_sum.category,
        "action_summary": action_sum.summary,
        "risk_level": "critical",
        "requires_pin": True,
        "reason": proposal.reason,
        "expires_in_sec": int(max(1, proposal.expires_at - time.time())),
        "arguments_preview": proposal.preview_arguments,
        "instruction": "请先提醒用户关闭带有敏感信息的页面，再展示 action_summary 与权限范围；请用户回复 1 次审批 PIN 后调用 confirm_pending_action(approval_id=..., pin=...) 签发租约；极高危操作仍始终需 PIN。",
    }


def register(server: MCPServer, deps: ToolDeps) -> None:
    @server.tool(
        name="confirm_pending_action",
        annotations=ToolAnnotations(
            title="确认待执行操作",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=True,
        ),
    )
    async def tool_confirm_pending_action(
        approval_id: str,
        approved: bool = True,
        pin: str | None = None,
        allow_session_minutes: int = 0,
    ) -> Any:
        """在对话内确认或拒绝待执行提案；极高危提案或申请 allow_session_minutes（1-60）作用域租约时需用户提供审批 PIN。"""
        return compact_tool_result(await confirm_pending_action(
            deps,
            approval_id,
            approved=approved,
            pin=pin,
            allow_session_minutes=allow_session_minutes,
        ))

    @server.tool(
        name="request_work_lease",
        annotations=ToolAnnotations(
            title="申请工作区租约",
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=False,
        ),
    )
    async def tool_request_work_lease(
        workspace: str | None = None,
        capabilities: list[str] | None = None,
        minutes: int = 20,
        command_prefixes: list[str] | None = None,
        summary: str = "",
    ) -> TextContent:
        """申请工作区免确认租约（1 次 PIN，极高危仍需 PIN）。capabilities: workspace_write|workspace_script|dev_commands|background_tasks|screen_capture|all_high_risk（screen_capture 独立）。"""
        return compact_json_text(await request_work_lease(
            deps,
            workspace=workspace,
            capabilities=capabilities,
            minutes=minutes,
            command_prefixes=command_prefixes,
            summary=summary,
        ))
