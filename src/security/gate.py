"""Unified tool execution pipeline.

Every tool runs through ToolGuard.run, in this order:

    emergency stop -> tool switch -> dynamic risk check ->
    L0/L1/L2 engineering-guarded auto / L3 critical in-chat PIN proposal -> execute -> audit

SecurityError from the sandbox / command guard is converted into ToolError so
the SDK never hides it inside a generic UnexpectedToolError.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Awaitable, Callable, Literal, Mapping

from mcp.server.mcpserver.exceptions import ToolError

from ..config import Settings, StateStore
from .action_summarizer import ActionSummary, summarize_action
from .approval import ApprovalQueue, redact_arguments
from .audit import AuditLog
from .sandbox import SecurityError

logger = logging.getLogger("src.security.gate")

Risk = Literal["read_only", "reversible_write", "high_risk", "critical"]
DynamicRiskFn = Callable[[], tuple[Risk, str]]
APPROVAL_REJECTED_MESSAGE = "Approval timed out or rejected by user"


class ToolGuard:
    def __init__(
        self,
        settings: Settings,
        state: StateStore,
        *,
        audit: AuditLog,
        approvals: ApprovalQueue,
    ) -> None:
        self.settings = settings
        self.state = state
        self.audit = audit
        self.approvals = approvals

    async def run(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        risk: Risk,
        action: Callable[[], Awaitable[Any]],
        *,
        dynamic_risk_fn: DynamicRiskFn | None = None,
    ) -> Any:
        started = time.perf_counter()
        arguments = dict(arguments)
        client_id, subject = _current_client()
        snapshot = self.state.snapshot()
        summary = summarize_action(tool, arguments, workspaces=snapshot.get("workspaces") or ())

        if snapshot["emergency_stop"]:
            self._audit_failure(tool, arguments, "Emergency stop is active", client_id, subject, started, summary=summary)
            raise ToolError("Emergency stop is active")

        if not snapshot["tool_switches"].get(tool, True):
            message = "工具已在桌面面板关闭: " + tool
            self._audit_failure(tool, arguments, message, client_id, subject, started, summary=summary)
            raise ToolError(message)

        effective_risk: Risk = risk
        risk_reason = ""
        if dynamic_risk_fn is not None:
            try:
                effective_risk, risk_reason = dynamic_risk_fn()
            except SecurityError as exc:
                self._audit_failure(tool, arguments, str(exc), client_id, subject, started, summary=summary)
                raise ToolError(str(exc)) from exc

        if effective_risk == "critical":
            return self._build_chat_proposal(
                tool=tool,
                arguments=arguments,
                effective_risk=effective_risk,
                risk_reason=risk_reason,
                action=action,
                client_id=client_id,
                subject=subject,
                summary=summary,
            )

        if effective_risk == "read_only":
            approval_reason = "auto_readonly"
        elif effective_risk == "reversible_write":
            approval_reason = "auto_reversible"
        else:
            approval_reason = "auto_guarded"

        try:
            value = await action()
        except ToolError as exc:
            self._audit_failure(tool, arguments, str(exc), client_id, subject, started, approval_reason, summary=summary)
            raise
        except SecurityError as exc:
            self._audit_failure(tool, arguments, str(exc), client_id, subject, started, approval_reason, summary=summary)
            raise ToolError(str(exc)) from exc
        except asyncio.CancelledError:
            self._audit_failure(tool, arguments, "cancelled", client_id, subject, started, approval_reason, summary=summary)
            raise
        except Exception as exc:
            logger.exception("工具 %s 执行失败", tool)
            message = "工具执行失败: " + type(exc).__name__ + ": " + str(exc)
            self._audit_failure(tool, arguments, message, client_id, subject, started, approval_reason, summary=summary)
            raise ToolError(message) from exc

        self.audit.tool_call(
            tool=tool,
            ok=True,
            duration_ms=_elapsed_ms(started),
            arguments=redact_arguments(arguments),
            client_id=client_id,
            subject=subject,
            approval=approval_reason,
            action_category=summary.category,
            action_summary=summary.summary,
        )
        return value

    def _build_chat_proposal(
        self,
        *,
        tool: str,
        arguments: Mapping[str, Any],
        effective_risk: Risk,
        risk_reason: str,
        action: Callable[[], Awaitable[Any]],
        client_id: str | None,
        subject: str | None,
        summary: ActionSummary,
    ) -> dict[str, Any]:
        requires_pin = effective_risk == "critical"
        proposal = self.approvals.create_proposal(
            tool,
            arguments,
            risk_level=effective_risk,
            requires_pin=requires_pin,
            reason=risk_reason or "极高危操作需在对话内验证审批 PIN",
            action=action,
            client_id=client_id,
            action_category=summary.category,
            action_summary=summary.summary,
        )
        self.audit.approval(
            tool=tool,
            ok=None,
            approval="pending_in_chat",
            arguments=redact_arguments(arguments),
            client_id=client_id,
            subject=subject,
            action_category=summary.category,
            action_summary=summary.summary,
            detail={
                "approval_id": proposal.id,
                "risk_level": effective_risk,
                "requires_pin": requires_pin,
            },
        )
        instruction = (
            "此操作属于极高危级别，请优先向用户展示 action_summary 及核心参数（目标路径/完整命令/风险原因），"
            "请用户回复审批 PIN 后调用 confirm_pending_action(approval_id=..., pin=...) 执行。"
        )
        return {
            "status": "approval_required",
            "approval_id": proposal.id,
            "tool": tool,
            "action_category": summary.category,
            "action_summary": summary.summary,
            "risk_level": effective_risk,
            "requires_pin": requires_pin,
            "reason": proposal.reason,
            "expires_in_sec": int(max(1, proposal.expires_at - time.time())),
            "arguments_preview": proposal.preview_arguments,
            "instruction": instruction,
        }

    def policy_summary(self) -> dict[str, Any]:
        """Return a read-only, non-sensitive summary of workspace and approval policies."""
        snapshot = self.state.snapshot()
        active_leases = self.approvals.list_leases()
        return {
            "sandbox_mode": snapshot["sandbox_mode"],
            "allowed_workspaces": list(snapshot["workspaces"]),
            "approval_mode": snapshot["approval_mode"],
            "reversible_write_auto": True,
            "risk_policy": {
                "read_only": "auto_readonly",
                "reversible_write": "auto_reversible",
                "high_risk": "auto_guarded",
                "critical": "in_chat_pin",
            },
            "leases": {
                "active": bool(active_leases),
                "count": len(active_leases),
                "max_remaining_sec": max((item["remaining_sec"] for item in active_leases), default=0),
                "items": active_leases,
            },
        }

    # -- helpers -----------------------------------------------------------
    def _audit_failure(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        error: str,
        client_id: str | None,
        subject: str | None,
        started: float,
        approval: str | None = None,
        *,
        summary: ActionSummary | None = None,
    ) -> None:
        self.audit.tool_call(
            tool=tool,
            ok=False,
            error=error,
            duration_ms=_elapsed_ms(started),
            arguments=redact_arguments(arguments),
            client_id=client_id,
            subject=subject,
            approval=approval,
            action_category=summary.category if summary else None,
            action_summary=summary.summary if summary else None,
        )


def _elapsed_ms(started: float) -> float:
    return (time.perf_counter() - started) * 1000.0


def _current_client() -> tuple[str | None, str | None]:
    """Read the authenticated principal from the MCP auth contextvar, if any."""
    try:
        from mcp.server.auth.middleware.auth_context import get_access_token

        token = get_access_token()
    except Exception:  # pragma: no cover - auth not installed (direct unit calls)
        return None, None
    if token is None:
        return None, None
    return token.client_id, token.subject
