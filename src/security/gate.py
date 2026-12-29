"""Unified tool execution pipeline.

Every tool runs through ToolGuard.run, in this order:

    emergency stop -> tool switch -> dynamic risk check ->
    L0/L1 local / optional L2 advisory / L3 critical in-chat PIN proposal -> execute -> audit

SecurityError from the sandbox / command guard is converted into ToolError so
the SDK never hides it inside a generic UnexpectedToolError.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Literal, Mapping, Sequence

from mcp.server.mcpserver.exceptions import ToolError

from ..config import Settings, StateStore
from .action_summarizer import (
    _UTF8_CHUNK_CHARS,
    ActionSummary,
    ResolvedWorkspace,
    _sanitize_snippet,
    _summary_target_path,
    async_measure_write_content,
    resolve_workspaces,
    summarize_action,
)
from .approval import ApprovalQueue, redact_arguments
from .audit import AuditLog, async_build_io_metrics, build_io_metrics
from .decision import Reviewer, ReviewRequest, local_mock, review
from .sandbox import SecurityError

logger = logging.getLogger("src.security.gate")

Risk = Literal["read_only", "reversible_write", "high_risk", "critical"]
DynamicRiskFn = Callable[[], tuple[Risk, str]]
APPROVAL_REJECTED_MESSAGE = "Approval timed out or rejected by user"
MAX_AUDIT_ERROR_PREVIEW = 200


class ToolGuard:
    def __init__(
        self,
        settings: Settings,
        state: StateStore,
        *,
        audit: AuditLog,
        approvals: ApprovalQueue,
        reviewer: Reviewer = local_mock,
    ) -> None:
        self.settings = settings
        self.state = state
        self.audit = audit
        self.approvals = approvals
        self._reviewer = reviewer
        self._workspace_cache_key: tuple[str, ...] | None = None
        self._resolved_workspaces: tuple[ResolvedWorkspace, ...] = ()
        self._sorted_workspaces: tuple[tuple[str, str], ...] = ()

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
        workspaces: Sequence[str] = snapshot.get("workspaces") or ()
        ws_key = tuple(str(w) for w in workspaces)
        ws_cache_hit = ws_key == self._workspace_cache_key
        resolved_workspaces = self._resolved_workspaces if ws_cache_hit else ()
        sorted_workspaces = self._sorted_workspaces if ws_cache_hit else ()
        resolved_paths: dict[str, Path | None] = {}

        need_ws_resolve = not ws_cache_hit and bool(ws_key)
        target_text = _summary_target_path(tool, arguments)
        need_exists = tool == "write_file" and target_text is not None
        content_stats: tuple[int, int] | None = None
        if tool == "write_file":
            raw_content = arguments.get("content")
            if isinstance(raw_content, str) and len(raw_content) > _UTF8_CHUNK_CHARS:
                content_stats = await async_measure_write_content(raw_content)

        if need_ws_resolve or target_text is not None:
            def _prepare_io() -> tuple[
                tuple[ResolvedWorkspace, ...],
                tuple[tuple[str, str], ...],
                bool | None,
            ]:
                if need_ws_resolve:
                    r_ws = resolve_workspaces(ws_key)
                    s_ws = tuple(
                        sorted(
                            ((norm_ws, str(ws_path)) for norm_ws, ws_path in r_ws),
                            key=lambda item: len(item[0]),
                            reverse=True,
                        )
                    )
                else:
                    r_ws = resolved_workspaces
                    s_ws = sorted_workspaces
                t_exists: bool | None = None
                if target_text is not None:
                    expanded = os.path.expanduser(target_text)
                    try:
                        resolved_paths[target_text] = Path(os.path.realpath(expanded))
                    except OSError:
                        resolved_paths[target_text] = None
                    if need_exists:
                        try:
                            t_exists = os.path.exists(expanded)
                        except OSError:
                            t_exists = False
                elif tool == "write_file":
                    t_exists = False
                return r_ws, s_ws, t_exists

            resolved_workspaces, sorted_workspaces, target_exists = await asyncio.to_thread(_prepare_io)
            if not ws_cache_hit:
                self._workspace_cache_key = ws_key
                self._resolved_workspaces = resolved_workspaces
                self._sorted_workspaces = sorted_workspaces
            summary = summarize_action(
                tool,
                arguments,
                workspaces=workspaces,
                resolved_workspaces=resolved_workspaces,
                resolved_paths=resolved_paths,
                target_exists=target_exists,
                content_stats=content_stats,
            )
        else:
            if not ws_cache_hit:
                self._workspace_cache_key = ws_key
                self._resolved_workspaces = ()
                self._sorted_workspaces = ()
            summary = summarize_action(
                tool,
                arguments,
                workspaces=workspaces,
                resolved_workspaces=resolved_workspaces,
                resolved_paths=resolved_paths,
                target_exists=False if tool == "write_file" else None,
                content_stats=content_stats,
            )

        if snapshot["emergency_stop"]:
            await self._audit_failure(
                tool, arguments, "Emergency stop is active", client_id, subject, started,
                summary=summary, workspaces=workspaces,
                sorted_workspaces=sorted_workspaces, resolved_paths=resolved_paths,
            )
            raise ToolError("Emergency stop is active")

        if not snapshot["tool_switches"].get(tool, True):
            message = "工具已在桌面面板关闭: " + tool
            await self._audit_failure(
                tool, arguments, message, client_id, subject, started,
                summary=summary, workspaces=workspaces,
                sorted_workspaces=sorted_workspaces, resolved_paths=resolved_paths,
            )
            raise ToolError(message)

        effective_risk: Risk = risk
        risk_reason = ""
        if dynamic_risk_fn is not None:
            try:
                effective_risk, risk_reason = dynamic_risk_fn()
            except SecurityError as exc:
                await self._audit_failure(
                    tool, arguments, str(exc), client_id, subject, started,
                    summary=summary, workspaces=workspaces,
                    sorted_workspaces=sorted_workspaces, resolved_paths=resolved_paths,
                )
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

        # L3 was handled above. An advisory can only add friction to the ordinary
        # local L2 route; an "allow" response never grants a lease or changes risk.
        if effective_risk == "high_risk" and snapshot["gemini_decision_enabled"]:
            request = ReviewRequest.for_action(tool, summary.category)
            result = await review(
                request, self._reviewer,
                timeout_ms=snapshot["gemini_decision_timeout_ms"],
                threshold=snapshot["gemini_decision_threshold"],
            )
            self.audit.record(
                "decision_review",
                tool=request.tool,
                approval="offline_review_" + result.decision,
                detail={
                    "mode": "offline",
                    "local_risk": request.local_risk,
                    "effect": request.effect,
                    "decision": result.decision,
                    "reason": result.reason,
                    "confidence": result.confidence,
                },
            )
            if result.decision == "deny":
                message = "本地复核拒绝了本次操作"
                await self._audit_failure(
                    tool, arguments, message, client_id, subject, started, "offline_review_deny",
                    summary=summary, workspaces=workspaces,
                    sorted_workspaces=sorted_workspaces, resolved_paths=resolved_paths,
                )
                raise ToolError(message)

            # Recheck at the point of use, including delayed in-chat confirmations.
            # A changed policy must never reuse the earlier classification.
            def _assert_current() -> None:
                if self.state.snapshot() != snapshot:
                    raise ToolError("复核期间安全策略已变化，请重新发起操作")
                if dynamic_risk_fn is not None:
                    try:
                        current, _ = dynamic_risk_fn()
                    except SecurityError as exc:
                        raise ToolError(str(exc)) from exc
                    if current != "high_risk":
                        raise ToolError("复核期间风险等级已变化，请重新发起操作")

            _assert_current()
            if result.decision == "require_user":
                async def _confirmed_action() -> Any:
                    _assert_current()
                    return await action()

                return self._build_chat_proposal(
                    tool=tool, arguments=arguments, effective_risk=effective_risk,
                    risk_reason="本地模拟复核需要人工确认：" + result.reason,
                    action=_confirmed_action, client_id=client_id, subject=subject, summary=summary,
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
            await self._audit_failure(
                tool, arguments, str(exc), client_id, subject, started, approval_reason,
                summary=summary, workspaces=workspaces,
                sorted_workspaces=sorted_workspaces, resolved_paths=resolved_paths,
            )
            raise
        except SecurityError as exc:
            await self._audit_failure(
                tool, arguments, str(exc), client_id, subject, started, approval_reason,
                summary=summary, workspaces=workspaces,
                sorted_workspaces=sorted_workspaces, resolved_paths=resolved_paths,
            )
            raise ToolError(str(exc)) from exc
        except asyncio.CancelledError:
            self._audit_failure_sync(
                tool, arguments, "cancelled", client_id, subject, started, approval_reason,
                summary=summary, workspaces=workspaces,
                sorted_workspaces=sorted_workspaces, resolved_paths=resolved_paths,
            )
            raise
        except Exception as exc:
            logger.exception("工具 %s 执行失败", tool)
            message = "工具执行失败: " + type(exc).__name__ + ": " + str(exc)
            await self._audit_failure(
                tool, arguments, message, client_id, subject, started, approval_reason,
                summary=summary, workspaces=workspaces,
                sorted_workspaces=sorted_workspaces, resolved_paths=resolved_paths,
            )
            raise ToolError(message) from exc

        detail = await _build_tool_call_detail(
            arguments,
            value,
            workspaces,
            sorted_workspaces=sorted_workspaces,
            resolved_paths=resolved_paths,
        )
        if approval_reason == "auto_guarded" and risk_reason.startswith("已匹配有效截屏租约 "):
            detail["lease_id"] = risk_reason.split()[-1]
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
            detail=detail,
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
        if tool == "take_screenshot" and requires_pin:
            instruction = (
                "此操作属于隐私敏感截屏，请先提醒用户关闭带有敏感信息的页面，并展示 action_summary 与风险原因；"
                "请用户回复审批 PIN 后调用 confirm_pending_action(approval_id=..., pin=...) 执行"
                "（如需限时免重复 PIN，可同时传 allow_session_minutes=1..60 签发仅含 screen_capture 的截屏租约）。"
            )
        if not requires_pin:
            instruction = (
                "请先向用户展示操作摘要和复核原因，得到用户明确同意后再调用 "
                "confirm_pending_action(approval_id=..., approved=True)。"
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
                "high_risk": "offline_review" if snapshot["gemini_decision_enabled"] else "auto_guarded",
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
    def _record_failure(
        self,
        tool: str,
        arguments: Mapping[str, Any],
        error: str,
        client_id: str | None,
        subject: str | None,
        started: float,
        approval: str | None,
        detail: dict[str, Any],
        *,
        summary: ActionSummary | None = None,
        workspaces: Sequence[str] = (),
        workspace: str | None = None,
        workspace_resolved: bool = False,
        sorted_workspaces: Sequence[tuple[str, str]] | None = None,
        resolved_paths: dict[str, Path | None] | None = None,
    ) -> None:
        if not workspace_resolved:
            workspace = _match_workspace(
                workspaces,
                (
                    arguments.get("cwd"),
                    arguments.get("workspace_root"),
                    arguments.get("path"),
                    arguments.get("dest_path"),
                ),
                sorted_workspaces=sorted_workspaces,
                resolved_paths=resolved_paths,
            )
        if workspace is not None:
            detail["workspace"] = workspace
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
            detail=detail,
        )

    def _audit_failure_sync(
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
        workspaces: Sequence[str] = (),
        sorted_workspaces: Sequence[tuple[str, str]] | None = None,
        resolved_paths: dict[str, Path | None] | None = None,
    ) -> None:
        detail: dict[str, Any] = build_io_metrics(arguments, error)
        self._record_failure(
            tool, arguments, error, client_id, subject, started, approval, detail,
            summary=summary, workspaces=workspaces,
            sorted_workspaces=sorted_workspaces, resolved_paths=resolved_paths,
        )

    async def _audit_failure(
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
        workspaces: Sequence[str] = (),
        sorted_workspaces: Sequence[tuple[str, str]] | None = None,
        resolved_paths: dict[str, Path | None] | None = None,
    ) -> None:
        detail: dict[str, Any] = await async_build_io_metrics(arguments, error)
        candidates = (
            arguments.get("cwd"),
            arguments.get("workspace_root"),
            arguments.get("path"),
            arguments.get("dest_path"),
        )
        workspace = await _async_match_workspace(
            workspaces,
            candidates,
            sorted_workspaces=sorted_workspaces,
            resolved_paths=resolved_paths,
        )
        self._record_failure(
            tool, arguments, error, client_id, subject, started, approval, detail,
            summary=summary, workspaces=workspaces, workspace=workspace, workspace_resolved=True,
        )


def _extract_error_preview(
    value: Mapping[str, Any],
    *,
    max_len: int = MAX_AUDIT_ERROR_PREVIEW,
) -> str | None:
    """Extract a concise, secret-redacted failure preview from a command result mapping."""
    raw = ""
    for field in ("stderr", "stdout", "tail"):
        candidate = value.get(field)
        if isinstance(candidate, str) and candidate.strip():
            raw = candidate.strip()
            break
    if not raw:
        return None
    tail_window = raw[-(max_len * 4) :] if len(raw) > max_len * 4 else raw
    sanitized = _sanitize_snippet(tail_window, max_len=max_len * 4)
    if len(sanitized) > max_len:
        return "…" + sanitized[-(max_len - 1) :]
    return sanitized


def _has_uncached_candidate(
    candidates: Sequence[Any],
    resolved_paths: dict[str, Path | None] | None,
) -> bool:
    for raw_candidate in candidates:
        if not isinstance(raw_candidate, str):
            continue
        text = raw_candidate.strip()
        if not text:
            continue
        if resolved_paths is None or text not in resolved_paths:
            return True
    return False


def _match_workspace(
    workspaces: Sequence[str],
    candidates: Sequence[Any],
    *,
    sorted_workspaces: Sequence[tuple[str, str]] | None = None,
    resolved_paths: dict[str, Path | None] | None = None,
) -> str | None:
    """Resolve the most specific whitelisted workspace covering any candidate path."""
    if sorted_workspaces is not None:
        normalized_workspaces: Sequence[tuple[str, str]] = sorted_workspaces
    else:
        entries = [
            (norm_ws, str(ws_resolved))
            for norm_ws, ws_resolved in resolve_workspaces(workspaces)
        ]
        entries.sort(key=lambda item: len(item[0]), reverse=True)
        normalized_workspaces = entries
    if not normalized_workspaces:
        return None

    for raw_candidate in candidates:
        if not isinstance(raw_candidate, str):
            continue
        text = raw_candidate.strip()
        if not text:
            continue
        if resolved_paths is not None and text in resolved_paths:
            resolved = resolved_paths[text]
            if resolved is None:
                continue
        else:
            try:
                resolved = Path(os.path.realpath(os.path.expanduser(text)))
            except OSError:
                if resolved_paths is not None:
                    resolved_paths[text] = None
                continue
            if resolved_paths is not None:
                resolved_paths[text] = resolved
        norm_target = os.path.normcase(str(resolved)).rstrip("\\/")
        for norm_ws, ws_str in normalized_workspaces:
            if norm_target == norm_ws or norm_target.startswith(norm_ws + os.sep):
                return ws_str
    return None


async def _async_match_workspace(
    workspaces: Sequence[str],
    candidates: Sequence[Any],
    *,
    sorted_workspaces: Sequence[tuple[str, str]] | None = None,
    resolved_paths: dict[str, Path | None] | None = None,
) -> str | None:
    if sorted_workspaces is not None and not sorted_workspaces:
        return None
    if sorted_workspaces is None or _has_uncached_candidate(candidates, resolved_paths):
        return await asyncio.to_thread(
            _match_workspace,
            workspaces,
            candidates,
            sorted_workspaces=sorted_workspaces,
            resolved_paths=resolved_paths,
        )
    return _match_workspace(
        workspaces,
        candidates,
        sorted_workspaces=sorted_workspaces,
        resolved_paths=resolved_paths,
    )


async def _build_tool_call_detail(
    arguments: Mapping[str, Any],
    value: Any,
    workspaces: Sequence[str],
    *,
    sorted_workspaces: Sequence[tuple[str, str]] | None = None,
    resolved_paths: dict[str, Path | None] | None = None,
) -> dict[str, Any]:
    """Build structured observability detail for successful tool_call audit entries."""
    detail: dict[str, Any] = await async_build_io_metrics(arguments, value)
    candidates: list[Any] = []

    if isinstance(value, Mapping):
        if "exit_code" in value or "timed_out" in value:
            exit_code = value.get("exit_code")
            if exit_code is not None:
                detail["exit_code"] = exit_code
            if "timed_out" in value and value.get("timed_out") is not None:
                detail["timed_out"] = bool(value["timed_out"])
            cwd_val = value.get("cwd")
            if isinstance(cwd_val, str) and cwd_val.strip():
                detail["cwd"] = cwd_val.strip()
            if (exit_code is not None and exit_code != 0) or bool(value.get("timed_out")):
                preview = _extract_error_preview(value)
                if preview:
                    detail["error_preview"] = preview
        candidates.extend((value.get("cwd"), value.get("workspace_root")))

    candidates.extend(
        (
            arguments.get("cwd"),
            arguments.get("workspace_root"),
            arguments.get("path"),
            arguments.get("dest_path"),
        )
    )
    workspace = await _async_match_workspace(
        workspaces,
        candidates,
        sorted_workspaces=sorted_workspaces,
        resolved_paths=resolved_paths,
    )
    if workspace is not None:
        detail["workspace"] = workspace

    return detail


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
