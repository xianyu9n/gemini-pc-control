"""Unified tool execution pipeline.

Every tool runs through ToolGuard.run, in this order:

    emergency stop -> tool switch -> dynamic risk check ->
    L0/L1 auto / Scoped Lease / approval (mode based) -> execute -> audit

SecurityError from the sandbox / command guard is converted into ToolError so
the SDK never hides it inside a generic UnexpectedToolError.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Literal, Mapping

from mcp.server.mcpserver.exceptions import ToolError

from ..config import Settings, StateStore
from .approval import ApprovalQueue, redact_arguments
from .audit import AuditLog
from .sandbox import SecurityError

logger = logging.getLogger("src.security.gate")

Risk = Literal["read_only", "reversible_write", "high_risk", "critical"]
DynamicRiskFn = Callable[[], tuple[Risk, str]]
APPROVAL_REJECTED_MESSAGE = "Approval timed out or rejected by user"

_TOOL_CAPABILITY_MAP = {
    "write_file": "workspace_write",
    "edit_file": "workspace_write",
    "write_binary_file": "workspace_write",
    "run_bash": "dev_commands",
    "run_powershell": "dev_commands",
    "run_command": "dev_commands",
    "start_background_task": "background_tasks",
    "stop_background_task": "background_tasks",
}


def _infer_lease_scope(tool: str, arguments: Mapping[str, Any], workspaces: list[str]) -> tuple[list[str], set[str], set[str]]:
    cap = _TOOL_CAPABILITY_MAP.get(tool, "all_high_risk")
    scope_ws: list[str] = []
    raw_path = arguments.get("path") or arguments.get("dest_path") or arguments.get("cwd")
    if raw_path:
        try:
            resolved = Path(os.path.realpath(os.path.expanduser(str(raw_path).strip())))
            for ws in workspaces:
                if os.path.normcase(str(resolved)).startswith(os.path.normcase(ws).rstrip("\\/")):
                    scope_ws.append(ws)
                    break
        except OSError:
            pass
    if not scope_ws and workspaces:
        scope_ws = list(workspaces)
    prefixes: set[str] = set()
    if tool in {"run_bash", "run_powershell", "run_command", "start_background_task"}:
        cmd_text = str(arguments.get("command") or "").strip()
        if cmd_text:
            first = cmd_text.split(None, 1)[0].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
            if first.endswith(".exe"):
                first = first[:-4]
            if first:
                prefixes.add(first)
    return scope_ws, {cap}, prefixes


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

        if snapshot["emergency_stop"]:
            self._audit_failure(tool, arguments, "Emergency stop is active", client_id, subject, started)
            raise ToolError("Emergency stop is active")

        if not snapshot["tool_switches"].get(tool, True):
            message = "工具已在桌面面板关闭: " + tool
            self._audit_failure(tool, arguments, message, client_id, subject, started)
            raise ToolError(message)

        effective_risk: Risk = risk
        risk_reason = ""
        if dynamic_risk_fn is not None:
            try:
                effective_risk, risk_reason = dynamic_risk_fn()
            except SecurityError as exc:
                self._audit_failure(tool, arguments, str(exc), client_id, subject, started)
                raise ToolError(str(exc)) from exc

        approval_reason: str | None = "auto_readonly" if effective_risk == "read_only" else None
        mode = snapshot["approval_mode"]

        # L1: reversible workspace text edit -> auto-allow if reversible_workspace_auto is on
        if effective_risk == "reversible_write":
            if snapshot.get("reversible_workspace_auto", False):
                approval_reason = "reversible_auto"
            else:
                effective_risk = "high_risk"

        if effective_risk in {"high_risk", "critical"}:
            # Scoped lease can cover L2 (high_risk), NEVER L3 (critical)
            matched_lease = (
                self.approvals.match_lease(tool, arguments, client_id=client_id)
                if effective_risk == "high_risk"
                else None
            )
            if matched_lease is not None and mode in {"gemini_chat", "high_risk"}:
                approval_reason = "scoped_lease:" + matched_lease.lease_id
            elif mode == "gemini_chat":
                return self._build_chat_proposal(
                    tool=tool,
                    arguments=arguments,
                    effective_risk=effective_risk,
                    risk_reason=risk_reason,
                    action=action,
                    client_id=client_id,
                    subject=subject,
                    from_desktop_timeout=False,
                )
            elif mode == "high_risk":
                outcome = await self.approvals.request(
                    tool, arguments, timeout=self.settings.approval_timeout_seconds
                )
                approval_reason = outcome.reason
                self.audit.approval(
                    tool=tool,
                    ok=outcome.approved,
                    approval=outcome.reason,
                    arguments=redact_arguments(arguments),
                    client_id=client_id,
                    subject=subject,
                    detail={"approval_id": outcome.approval_id, "grant_lease_minutes": outcome.grant_lease_minutes or None},
                )
                if not outcome.approved:
                    if (
                        outcome.reason == "timeout"
                        and snapshot.get("desktop_timeout_fallback_to_chat", True)
                    ):
                        return self._build_chat_proposal(
                            tool=tool,
                            arguments=arguments,
                            effective_risk=effective_risk,
                            risk_reason=(risk_reason or "桌面审批超时，已自动转为对话内确认"),
                            action=action,
                            client_id=client_id,
                            subject=subject,
                            from_desktop_timeout=True,
                        )
                    self._audit_failure(tool, arguments, APPROVAL_REJECTED_MESSAGE, client_id, subject, started, approval_reason)
                    raise ToolError(APPROVAL_REJECTED_MESSAGE)
                if outcome.grant_lease_minutes > 0 and effective_risk == "high_risk":
                    scope_ws, caps, prefixes = _infer_lease_scope(tool, arguments, snapshot.get("workspaces") or [])
                    self.approvals.grant_scoped_lease(
                        minutes=outcome.grant_lease_minutes,
                        workspaces=scope_ws,
                        capabilities=caps,
                        command_prefixes=prefixes,
                        client_id=client_id,
                        summary=f"桌面端授权 {outcome.grant_lease_minutes} 分钟同类放行 ({tool})",
                    )
                # Re-verify emergency_stop and tool_switches after waiting for approval
                latest = self.state.snapshot()
                if latest["emergency_stop"]:
                    self._audit_failure(tool, arguments, "Emergency stop is active", client_id, subject, started, approval_reason)
                    raise ToolError("Emergency stop is active")
                if not latest["tool_switches"].get(tool, True):
                    message = "工具已在桌面面板关闭: " + tool
                    self._audit_failure(tool, arguments, message, client_id, subject, started, approval_reason)
                    raise ToolError(message)

        try:
            value = await action()
        except ToolError as exc:
            self._audit_failure(tool, arguments, str(exc), client_id, subject, started, approval_reason)
            raise
        except SecurityError as exc:
            self._audit_failure(tool, arguments, str(exc), client_id, subject, started, approval_reason)
            raise ToolError(str(exc)) from exc
        except asyncio.CancelledError:
            self._audit_failure(tool, arguments, "cancelled", client_id, subject, started, approval_reason)
            raise
        except Exception as exc:
            logger.exception("工具 %s 执行失败", tool)
            message = "工具执行失败: " + type(exc).__name__ + ": " + str(exc)
            self._audit_failure(tool, arguments, message, client_id, subject, started, approval_reason)
            raise ToolError(message) from exc

        self.audit.tool_call(
            tool=tool,
            ok=True,
            duration_ms=_elapsed_ms(started),
            arguments=redact_arguments(arguments),
            client_id=client_id,
            subject=subject,
            approval=approval_reason,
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
        from_desktop_timeout: bool,
    ) -> dict[str, Any]:
        requires_pin = effective_risk == "critical"
        proposal = self.approvals.create_proposal(
            tool,
            arguments,
            risk_level=effective_risk,
            requires_pin=requires_pin,
            reason=risk_reason or ("极高危操作需 PIN 确认" if requires_pin else "变更操作需对话确认"),
            action=action,
            client_id=client_id,
            from_desktop_timeout=from_desktop_timeout,
        )
        self.audit.approval(
            tool=tool,
            ok=None,
            approval="fallback_in_chat" if from_desktop_timeout else "pending_in_chat",
            arguments=redact_arguments(arguments),
            client_id=client_id,
            subject=subject,
            detail={
                "approval_id": proposal.id,
                "risk_level": effective_risk,
                "requires_pin": requires_pin,
                "from_desktop_timeout": from_desktop_timeout,
            },
        )
        pin_hint = (
            "此操作属于极高危级别，请向用户展示详情并要求提供审批 PIN，随后调用 confirm_pending_action(approval_id=..., pin=...)。"
            if requires_pin
            else "请向用户展示以下操作详情，待用户确认同意后调用 confirm_pending_action(approval_id=...) 执行；若需连续免确认批量操作，可要求用户提供审批 PIN 并附带 allow_session_minutes=15（或提前调用 request_work_lease）。"
        )
        return {
            "status": "approval_required",
            "approval_id": proposal.id,
            "tool": tool,
            "risk_level": effective_risk,
            "requires_pin": requires_pin,
            "reason": proposal.reason,
            "from_desktop_timeout": from_desktop_timeout,
            "expires_in_sec": int(max(1, proposal.expires_at - time.time())),
            "arguments_preview": proposal.preview_arguments,
            "instruction": pin_hint,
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
