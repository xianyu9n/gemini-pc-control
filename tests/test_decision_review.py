"""Issue #3: run the local review through the real state, approval, audit and MCP interfaces."""

from __future__ import annotations

import asyncio
import json
from dataclasses import asdict
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import ValidationError

from src.config import Settings, StateStore
from src.desktop.ui_routes import build_admin_routes
from src.main_server import create_admin_app
from src.mcp_server.common import ToolDeps
from src.mcp_server.server import build_service
from src.mcp_server.tools_approval import confirm_pending_action
from src.security.command_classifier import classify_command
from src.security.decision import ReviewRequest
from src.security.gate import ToolGuard

ALLOW = {"decision": "allow", "confidence": 0.95, "reason": "policy_unchanged"}


@pytest.fixture
def deps(settings: Settings, store: StateStore) -> ToolDeps:
    return ToolDeps.build(settings, store)


def install(deps: ToolDeps, reviewer: AsyncMock) -> ToolGuard:
    deps.guard = ToolGuard(deps.settings, deps.state, audit=deps.audit, approvals=deps.approvals, reviewer=reviewer)
    return deps.guard


async def test_disabled_is_legacy_and_does_not_call_reviewer(deps: ToolDeps) -> None:
    reviewer = AsyncMock()
    guard = install(deps, reviewer)
    action = AsyncMock(return_value="done")
    assert guard.policy_summary()["risk_policy"]["high_risk"] == "auto_guarded"
    assert await guard.run("run_bash", {"command": "pytest"}, "high_risk", action) == "done"
    reviewer.assert_not_called()
    assert [row["approval"] for row in deps.audit.tail(10)] == ["auto_guarded"]


@pytest.mark.parametrize("risk", ["read_only", "reversible_write", "critical"])
async def test_non_l2_bypasses_simulator_even_after_dynamic_check(deps: ToolDeps, risk: str) -> None:
    deps.state.set(gemini_decision_enabled=True)
    reviewer = AsyncMock(return_value=ALLOW)
    guard = install(deps, reviewer)
    action = AsyncMock(return_value="done")
    result = await guard.run("run_bash", {"command": "demo"}, "high_risk", action, dynamic_risk_fn=lambda: (risk, "policy"))
    reviewer.assert_not_called()
    if risk == "critical":
        action.assert_not_called()
        assert result["requires_pin"] is True
        with pytest.raises(ToolError):
            await confirm_pending_action(deps, result["approval_id"], approved=True)
        action.assert_not_called()
    else:
        assert result == "done"
        action.assert_awaited_once()


async def test_allow_does_not_relabel_authority_or_leak_details(deps: ToolDeps) -> None:
    deps.state.set(gemini_decision_enabled=True)
    reviewer = AsyncMock(return_value=ALLOW)
    guard = install(deps, reviewer)
    action = AsyncMock(return_value={"ok": True})
    await guard.run("run_bash", {"command": "pytest private_name", "cwd": "private_path"}, "high_risk", action)
    reviewer.assert_awaited_once()
    req = reviewer.await_args.args[0]
    assert asdict(req) == {"tool": "run_bash", "effect": "project_code", "local_risk": "high_risk"}
    assert ReviewRequest.for_action("private_name", "private_name").tool == "unknown"
    audit, call = deps.audit.tail(2)
    assert audit["event"] == "decision_review"
    assert "private_" not in json.dumps(audit)
    assert audit["detail"]["reason"] == "policy_unchanged"
    assert call["approval"] == "auto_guarded"
    assert not deps.approvals.list_leases()


@pytest.mark.parametrize(("answer", "why"), [
    ({**ALLOW, "confidence": 0.6}, "low_confidence"),
    ({**ALLOW, "confidence": 2}, "invalid_response"),
    ({**ALLOW, "confidence": float("nan")}, "invalid_response"),
    ({**ALLOW, "confidence": True}, "invalid_response"),
    ({**ALLOW, "decision": "unexpected"}, "invalid_response"),
    ({**ALLOW, "reason": "private_reason"}, "invalid_response"),
    ({**ALLOW, "reason": "policy_denied"}, "invalid_response"),
    ({**ALLOW, "extra": "private_value"}, "invalid_response"),
    ("not an object", "invalid_response"),
    (None, "invalid_response"),
    (OSError("private_error"), "unavailable"),
    (TimeoutError("private_timeout"), "timeout"),
])
async def test_bad_reply_goes_to_owner_not_action(deps: ToolDeps, answer: object, why: str) -> None:
    deps.state.set(gemini_decision_enabled=True)
    reviewer = AsyncMock(side_effect=answer) if isinstance(answer, Exception) else AsyncMock(return_value=answer)
    guard = install(deps, reviewer)
    action = AsyncMock()
    pending = await guard.run("run_command", {}, "high_risk", action)
    assert pending["status"] == "approval_required"
    assert pending["risk_level"] == "high_risk"
    assert pending["requires_pin"] is False
    assert why in pending["reason"]
    assert "private_" not in json.dumps(deps.audit.tail(10))
    action.assert_not_called()
    assert (await confirm_pending_action(deps, pending["approval_id"], approved=False))["status"] == "rejected"
    action.assert_not_called()


async def test_timeout_cancels_reviewer_and_waits_for_human(deps: ToolDeps) -> None:
    cancelled = asyncio.Event()

    async def slow(_: ReviewRequest) -> dict:
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    deps.state.set(gemini_decision_enabled=True, gemini_decision_timeout_ms=20)
    guard = install(deps, AsyncMock(side_effect=slow))
    action = AsyncMock(return_value={"ok": True})
    pending = await guard.run("run_command", {}, "high_risk", action)
    assert cancelled.is_set()
    assert "timeout" in pending["reason"]
    action.assert_not_called()
    await confirm_pending_action(deps, pending["approval_id"], approved=True)
    action.assert_awaited_once()
    with pytest.raises(ToolError):
        await confirm_pending_action(deps, pending["approval_id"], approved=True)
    action.assert_awaited_once()


async def test_deny_never_executes(deps: ToolDeps) -> None:
    deps.state.set(gemini_decision_enabled=True)
    guard = install(deps, AsyncMock(return_value={"decision": "deny", "confidence": 1, "reason": "policy_denied"}))
    action = AsyncMock()
    with pytest.raises(ToolError):
        await guard.run("run_command", {}, "high_risk", action)
    action.assert_not_called()
    assert deps.approvals.pending_count() == 0
    assert deps.audit.tail(1)[0]["approval"] == "offline_review_deny"


@pytest.mark.parametrize("stop", [True, False])
async def test_stop_or_switch_change_during_review_aborts(deps: ToolDeps, stop: bool) -> None:
    async def paused(_: ReviewRequest) -> dict:
        deps.state.patch({"emergency_stop": True} if stop else {"tool_switches": {"run_command": False}})
        return ALLOW

    deps.state.set(gemini_decision_enabled=True)
    guard = install(deps, AsyncMock(side_effect=paused))
    action = AsyncMock()
    with pytest.raises(ToolError):
        await guard.run("run_command", {}, "high_risk", action)
    action.assert_not_called()


async def test_reclassification_at_confirmation_aborts(deps: ToolDeps) -> None:
    deps.state.set(gemini_decision_enabled=True)
    risk = "high_risk"
    action = AsyncMock()
    pending = await deps.guard.run("run_bash", {}, "high_risk", action, dynamic_risk_fn=lambda: (risk, ""))
    risk = "critical"
    with pytest.raises(ToolError):
        await confirm_pending_action(deps, pending["approval_id"], approved=True)
    action.assert_not_called()


@pytest.mark.parametrize("invalid", [
    {"gemini_decision_enabled": "yes"},
    {"gemini_decision_timeout_ms": 0},
    {"gemini_decision_threshold": 0.1},
    {"gemini_decision_threshold": float("inf")},
])
def test_bad_settings_do_not_modify_state(store: StateStore, invalid: dict) -> None:
    before = store.snapshot()
    with pytest.raises(ValidationError):
        store.patch(invalid)
    assert store.snapshot() == before


async def test_desktop_controls_mcp_l2_without_sending_or_executing(settings: Settings, store: StateStore, monkeypatch: pytest.MonkeyPatch) -> None:
    service = build_service(settings, store)
    shell = AsyncMock(return_value={"exit_code": 0})
    monkeypatch.setattr("src.mcp_server.tools_shell.run_shell", shell)
    routes = build_admin_routes(settings, store, service.deps, Mock(), service)
    app = create_admin_app(settings, store, extra_routes=routes)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1",
        headers={"X-Admin-Token": settings.admin_token_value},
        trust_env=False,
    ) as client:
        panel = (await client.get("/ui")).text
        assert 'id="decision-enabled"' in panel
        assert 'id="decision-threshold"' in panel
        enabled = {"gemini_decision_enabled": True, "gemini_decision_threshold": 0.85, "gemini_decision_timeout_ms": 200}
        assert (await client.patch("/api/state", json=enabled)).status_code == 200
        assert (await client.patch("/api/state", json={"gemini_decision_threshold": 2})).status_code == 400
        assert (await client.get("/api/state")).json()["state"]["gemini_decision_threshold"] == 0.85
        snapshot = StateStore.create(store.path).snapshot()
        assert all(snapshot[key] == value for key, value in enabled.items())
        assert service.deps.guard.policy_summary()["risk_policy"]["high_risk"] == "offline_review"
        await service.server.call_tool("run_bash", {"command": "pytest"})
        shell.assert_not_called()
        assert service.deps.approvals.pending_count() == 1
        assert (await client.patch("/api/state", json={"gemini_decision_enabled": False})).status_code == 200
        await service.server.call_tool("run_bash", {"command": "pytest"})
        shell.assert_awaited_once()


@pytest.mark.parametrize("command", [
    "git --version",
    "sed -n '1,5p' note.txt",
    "echo done && grep abc note.txt && sed -n '1p' note.txt",
])
def test_simple_local_reads(deps: ToolDeps, command: str) -> None:
    cwd = Path(deps.settings.default_workspaces[0])
    (cwd / "note.txt").write_text("abc", encoding="utf-8")
    assert classify_command(command, "git_bash", deps.sandbox, cwd=cwd)[0] == "read_only"


@pytest.mark.parametrize("command", [
    "git diff src/a.py src/b.py",
    "git diff -- src/a.py src/b.py",
    "pytest", ".venv/Scripts/pytest.exe", "gh issue list", "gh issue comment",
    "sed -n '1p' missing.txt", "sed -n '1p' .env", "sed -n '1p' note.txt other.txt",
    "sed -i 's/a/b/' note.txt", "sed -n '1p' note.txt && pytest",
])
def test_non_read_work_is_not_reclassified(deps: ToolDeps, command: str) -> None:
    cwd = Path(deps.settings.default_workspaces[0])
    (cwd / "note.txt").write_text("abc", encoding="utf-8")
    assert classify_command(command, "git_bash", deps.sandbox, cwd=cwd)[0] != "read_only"
