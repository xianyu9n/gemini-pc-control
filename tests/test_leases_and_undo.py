"""Phase 2 & Issue #1 tests: engineering-guarded auto mode, UndoStore, ScopedLease, work lease, and legacy state migration."""

from __future__ import annotations

import json
import time
from pathlib import Path

from src.config import Settings, StateStore
from src.security.approval import ApprovalQueue
from src.security.sandbox import Sandbox
from src.security.undo import UndoStore
from tests.test_tools import McpEnv, call_tool, mcp, text_of  # noqa: F401


def test_corrupt_state_json_fails_safe_with_emergency_stop(tmp_path: Path) -> None:
    state_file = tmp_path / "state.json"
    state_file.write_text("{broken json", encoding="utf-8")
    store = StateStore.create(state_file, [str(tmp_path / "ws")])
    assert store.get("emergency_stop") is True


def test_legacy_state_json_migrates_approval_mode_and_drops_old_fields(tmp_path: Path) -> None:
    for legacy_mode in ("high_risk", "auto"):
        state_file = tmp_path / f"state_{legacy_mode}.json"
        state_file.write_text(
            json.dumps({
                "version": 1,
                "workspaces": [str(tmp_path)],
                "approval_mode": legacy_mode,
                "reversible_workspace_auto": False,
                "desktop_timeout_fallback_to_chat": False,
            }),
            encoding="utf-8",
        )
        store = StateStore.create(state_file)
        snap = store.snapshot()
        assert snap["approval_mode"] == "gemini_chat"
        assert "reversible_workspace_auto" not in snap
        assert "desktop_timeout_fallback_to_chat" not in snap


def test_undo_store_snapshots_and_restores_modified_and_created_files(
    tmp_path: Path, settings: Settings, store: StateStore
) -> None:
    ws = Path(settings.default_workspaces[0])
    ws.mkdir(parents=True, exist_ok=True)
    sandbox = Sandbox(settings, store)
    undo = UndoStore(tmp_path / "undo")

    existing = ws / "app.py"
    existing.write_text("v1 = True\n", encoding="utf-8")
    snap1 = undo.snapshot_before_write(existing, tool="edit_file")
    assert snap1 is not None
    existing.write_text("v2 = False\n", encoding="utf-8")

    restored = undo.restore(snap1.id, sandbox)
    assert restored["action"] == "restored"
    assert existing.read_text(encoding="utf-8") == "v1 = True\n"

    created = ws / "new_file.txt"
    snap2 = undo.snapshot_before_write(created, tool="write_file")
    assert snap2 is not None
    created.write_text("hello", encoding="utf-8")
    restored2 = undo.restore(snap2.id, sandbox)
    assert restored2["action"] == "deleted_created_file"
    assert not created.exists()


def test_scoped_lease_enforces_workspace_capability_and_idle_ttl(tmp_path: Path) -> None:
    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    ws_a.mkdir()
    ws_b.mkdir()
    queue = ApprovalQueue()
    lease = queue.grant_scoped_lease(
        minutes=20,
        workspaces=[str(ws_a)],
        capabilities={"workspace_write"},
        idle_timeout_sec=120.0,
        client_id="client-1",
    )
    now = time.time()
    assert queue.match_lease("write_file", {"path": str(ws_a / "a.txt")}, client_id="client-1", now=now) is not None
    assert queue.match_lease("write_file", {"path": str(ws_b / "b.txt")}, client_id="client-1", now=now) is None
    assert queue.match_lease("run_bash", {"command": "echo hi", "cwd": str(ws_a)}, client_id="client-1", now=now) is None
    assert queue.match_lease("write_file", {"path": str(ws_a / "a.txt")}, client_id="client-2", now=now) is None
    assert queue.match_lease("write_file", {"path": str(ws_a / "a.txt")}, client_id="client-1", now=now + 125.0) is None
    assert lease.lease_id not in {item["lease_id"] for item in queue.list_leases(now + 125.0)}


async def test_engineering_guarded_auto_and_undo_flow(mcp: McpEnv) -> None:  # noqa: F811
    target = mcp.workspace / "auto_note.txt"
    target.write_text("before", encoding="utf-8")

    # L1 reversible edit executes directly with automatic pre-write snapshot
    res = await call_tool(mcp, "edit_file", {"path": str(target), "old_text": "before", "new_text": "after"})
    assert res["isError"] is False
    payload = json.loads(text_of(res))
    assert target.read_text(encoding="utf-8") == "after"
    assert "undo_id" in payload

    # One-click rollback via UndoStore restores original content
    mcp.deps.undo.restore(payload["undo_id"], mcp.deps.sandbox)
    assert target.read_text(encoding="utf-8") == "before"

    # L3 critical (.ps1) STILL requires PIN in Gemini chat and includes semantic summary
    ps1 = mcp.workspace / "script.ps1"
    crit = json.loads(text_of(await call_tool(mcp, "write_file", {"path": str(ps1), "content": "Write-Output 1"})))
    assert crit["status"] == "approval_required"
    assert crit["requires_pin"] is True
    assert crit["action_category"] == "文件写入"
    assert "script.ps1" in crit["action_summary"]


async def test_request_work_lease_upfront_flow(mcp: McpEnv) -> None:  # noqa: F811
    proposal_res = await call_tool(
        mcp,
        "request_work_lease",
        {
            "workspace": str(mcp.workspace),
            "capabilities": ["workspace_write", "dev_commands"],
            "minutes": 15,
            "summary": "重构并测试模块",
        },
    )
    assert proposal_res["isError"] is False
    proposal = json.loads(text_of(proposal_res))
    assert proposal["status"] == "approval_required"
    assert proposal["requires_pin"] is True
    assert proposal["action_category"] == "申请租约"
    assert "15 分钟" in proposal["action_summary"]

    # Confirm with PIN -> lease granted
    granted_res = await call_tool(
        mcp,
        "confirm_pending_action",
        {"approval_id": proposal["approval_id"], "pin": "2580"},
    )
    assert granted_res["isError"] is False
    granted = json.loads(text_of(granted_res))
    assert granted["status"] == "lease_granted"

    # Critical command STILL demands PIN
    crit = json.loads(text_of(await call_tool(mcp, "run_bash", {"command": "rm -f lease_1.txt"})))
    assert crit["status"] == "approval_required"
    assert crit["requires_pin"] is True
    assert crit["action_category"] == "文件删除/移动"
    assert "lease_1.txt" in crit["action_summary"]
