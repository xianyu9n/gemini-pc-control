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


def test_screen_capture_lease_is_strictly_isolated_from_all_high_risk(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    queue = ApprovalQueue()
    now = time.time()

    dev_lease = queue.grant_scoped_lease(
        minutes=20,
        workspaces=[str(ws)],
        capabilities={"all_high_risk"},
        client_id="client-1",
    )
    assert queue.match_lease("write_file", {"path": str(ws / "a.txt")}, client_id="client-1", now=now) is not None
    assert queue.match_lease("take_screenshot", {"monitor": 0}, client_id="client-1", now=now) is None
    assert not dev_lease.matches("take_screenshot", {"monitor": 0}, client_id="client-1", now=now)

    screen_lease = queue.grant_scoped_lease(
        minutes=10,
        workspaces=(),
        capabilities={"screen_capture"},
        idle_timeout_sec=120.0,
        client_id="client-1",
    )
    assert queue.match_lease("take_screenshot", {"monitor": 0}, client_id="client-1", now=now) is not None
    assert queue.match_lease("take_screenshot", {"monitor": 0}, client_id="client-2", now=now) is None
    assert queue.match_lease("take_screenshot", {"monitor": 0}, client_id=None, now=now) is None
    assert not screen_lease.matches("write_file", {"path": str(ws / "a.txt")}, client_id="client-1", now=now)
    assert not screen_lease.matches("run_bash", {"command": "echo hi"}, client_id="client-1", now=now)
    assert not screen_lease.matches("run_workspace_script", {"workspace_root": str(ws)}, client_id="client-1", now=now)

    # touch=False does not refresh last_used_at
    prev_used = screen_lease.last_used_at
    assert queue.match_lease("take_screenshot", {"monitor": 0}, client_id="client-1", now=now + 30.0, touch=False) is not None
    assert screen_lease.last_used_at == prev_used

    # Round-trip persistence keeps isolation and rejects empty/unknown capabilities (no fail-open).
    from src.security.approval import ScopedLease

    reloaded = ScopedLease.from_dict(screen_lease.to_dict())
    assert reloaded is not None
    assert reloaded.capabilities == frozenset({"screen_capture"})
    assert reloaded.matches("take_screenshot", {"monitor": 0}, client_id="client-1", now=now)
    assert not reloaded.matches("write_file", {"path": str(ws / "a.txt")}, client_id="client-1", now=now)

    bad_empty = screen_lease.to_dict() | {"capabilities": []}
    bad_unknown = screen_lease.to_dict() | {"capabilities": ["screen_cap"]}
    bad_mixed = screen_lease.to_dict() | {"capabilities": ["screen_capture", "unknown_cap"]}
    assert ScopedLease.from_dict(bad_empty) is None
    assert ScopedLease.from_dict(bad_unknown) is None
    assert ScopedLease.from_dict(bad_mixed) is None

    import pytest

    with pytest.raises(ValueError, match="capabilities"):
        queue.grant_scoped_lease(minutes=10, capabilities=())
    with pytest.raises(ValueError, match="capabilities"):
        queue.grant_scoped_lease(minutes=10, capabilities=("unknown_cap",))
    with pytest.raises(ValueError, match="capabilities"):
        queue.grant_scoped_lease(minutes=10, capabilities=("screen_capture", "unknown_cap"))

    # Idle expiry
    assert queue.match_lease("take_screenshot", {"monitor": 0}, client_id="client-1", now=now + 125.0) is None
    assert screen_lease.lease_id not in {item["lease_id"] for item in queue.list_leases(now + 125.0)}


async def test_take_screenshot_lease_confirm_allow_and_revoke(mcp: McpEnv, monkeypatch) -> None:  # noqa: F811
    from mcp.types import TextContent

    from src.mcp_server import tools_system

    def _fake_shot(
        deps,
        monitor: int = 0,
        max_width: int = 1600,
        quality: int = 75,
        include_base64: bool = False,
    ):
        return [TextContent(type="text", text=json.dumps({"format": "jpeg", "monitor": monitor}))]

    monkeypatch.setattr(tools_system, "take_screenshot", _fake_shot)

    # Even with an active all_high_risk lease, take_screenshot remains critical + requires PIN.
    mcp.deps.approvals.grant_scoped_lease(
        minutes=15,
        workspaces=[str(mcp.workspace)],
        capabilities={"all_high_risk"},
    )
    prop1 = json.loads(text_of(await call_tool(mcp, "take_screenshot", {})))
    assert prop1["status"] == "approval_required"
    assert prop1["risk_level"] == "critical"
    assert prop1["requires_pin"] is True
    assert "关闭带有敏感信息的页面" in prop1["instruction"]
    assert "关闭带有敏感信息的页面" in prop1["reason"]

    # Confirming take_screenshot with allow_session_minutes issues a screen_capture-only lease.
    confirm_res = await call_tool(
        mcp,
        "confirm_pending_action",
        {"approval_id": prop1["approval_id"], "pin": "2580", "allow_session_minutes": 10},
    )
    assert confirm_res["isError"] is False
    leases = mcp.deps.approvals.list_leases()
    screen_leases = [item for item in leases if item["capabilities"] == ["screen_capture"]]
    assert len(screen_leases) == 1
    assert screen_leases[0]["workspaces"] == []
    lease_id = screen_leases[0]["lease_id"]

    # Subsequent take_screenshot is downgraded to high_risk and auto-allowed with audit record (including lease_id).
    auto_res = await call_tool(mcp, "take_screenshot", {})
    assert auto_res["isError"] is False
    assert json.loads(text_of(auto_res))["monitor"] == 0
    recent = mcp.deps.audit.tail(10)
    assert any(
        row.get("tool") == "take_screenshot"
        and row.get("event") == "tool_call"
        and row.get("approval") == "auto_guarded"
        and row.get("ok") is True
        and (row.get("detail") or {}).get("lease_id") == lease_id
        for row in recent
    )

    # Revoking the screen_capture lease immediately restores the critical PIN gate.
    assert mcp.deps.approvals.revoke_lease(lease_id) is True
    prop2 = json.loads(text_of(await call_tool(mcp, "take_screenshot", {})))
    assert prop2["status"] == "approval_required"
    assert prop2["risk_level"] == "critical"
    assert prop2["requires_pin"] is True


async def test_take_screenshot_lease_expiry_restores_critical_and_request_work_lease_notice(
    mcp: McpEnv,  # noqa: F811
    monkeypatch,
) -> None:
    from mcp.types import TextContent

    from src.mcp_server import tools_system

    def _fake_shot(
        deps,
        monitor: int = 0,
        max_width: int = 1600,
        quality: int = 75,
        include_base64: bool = False,
    ):
        return [TextContent(type="text", text=json.dumps({"format": "jpeg", "monitor": monitor}))]

    monkeypatch.setattr(tools_system, "take_screenshot", _fake_shot)

    # Mixed/unknown capabilities must be rejected rather than silently stripped.
    bad_req = await call_tool(
        mcp,
        "request_work_lease",
        {"capabilities": ["screen_capture", "unknown_cap"], "minutes": 5},
    )
    assert bad_req["isError"] is True

    req_res = await call_tool(
        mcp,
        "request_work_lease",
        {"capabilities": ["screen_capture"], "minutes": 5, "summary": "UI 调试截屏"},
    )
    assert req_res["isError"] is False
    req = json.loads(text_of(req_res))
    assert req["status"] == "approval_required"
    assert "关闭带有敏感信息的页面" in req["instruction"]

    granted_res = await call_tool(
        mcp,
        "confirm_pending_action",
        {"approval_id": req["approval_id"], "pin": "2580"},
    )
    assert granted_res["isError"] is False
    granted = json.loads(text_of(granted_res))
    assert granted["status"] == "lease_granted"
    assert granted["lease"]["capabilities"] == ["screen_capture"]
    assert granted["lease"]["workspaces"] == []

    # Active lease allows screenshot automatically.
    assert (await call_tool(mcp, "take_screenshot", {}))["isError"] is False

    # Force hard expiration -> reverts to critical PIN required.
    lease_id = granted["lease"]["lease_id"]
    mcp.deps.approvals._leases[lease_id].expires_at = time.time() - 1.0
    prop = json.loads(text_of(await call_tool(mcp, "take_screenshot", {})))
    assert prop["status"] == "approval_required"
    assert prop["risk_level"] == "critical"
    assert prop["requires_pin"] is True

    # allow_session_minutes > 60 is clamped to 60 in both lease summary and audit detail.
    confirm_clamped = await call_tool(
        mcp,
        "confirm_pending_action",
        {"approval_id": prop["approval_id"], "pin": "2580", "allow_session_minutes": 120},
    )
    assert confirm_clamped["isError"] is False
    clamped_leases = [item for item in mcp.deps.approvals.list_leases() if item["capabilities"] == ["screen_capture"]]
    assert len(clamped_leases) == 1
    assert "60 分钟" in clamped_leases[0]["summary"]
    approval_rows = [
        row
        for row in mcp.deps.audit.tail(10)
        if row.get("event") == "approval" and (row.get("detail") or {}).get("approval_id") == prop["approval_id"]
    ]
    assert any((row.get("detail") or {}).get("allow_session_minutes") == 60 for row in approval_rows)


def test_snapshot_before_write_reads_source_at_most_once_and_preserves_metadata(
    tmp_path: Path, monkeypatch,
) -> None:
    import builtins
    import hashlib
    import os

    undo = UndoStore(tmp_path / "undo")
    target = tmp_path / "sample.txt"
    payload = b"hello streaming snapshot\n" * 1024
    target.write_bytes(payload)
    expected_sha = hashlib.sha256(payload).hexdigest()
    orig_mtime = time.time() - 60.0
    os.utime(target, (orig_mtime, orig_mtime))
    target_stat = os.lstat(target)

    read_paths: list[str] = []
    real_open = builtins.open

    def tracking_open(file, mode="r", *args, **kwargs):
        if "r" in mode and "w" not in mode and "+" not in mode:
            read_paths.append(str(Path(file).resolve(strict=False)))
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", tracking_open)

    # 1. Disk streaming path: reads target exactly once and never re-reads .bak.
    entry = undo.snapshot_before_write(target, tool="write_file", staged=True)
    assert entry is not None and entry.backup_path is not None
    assert entry.sha256_before == expected_sha
    assert read_paths == [str(target.resolve(strict=False))]
    assert abs(Path(entry.backup_path).stat().st_mtime - target_stat.st_mtime) < 1.0
    undo.discard(entry)

    # 2. Verified-memory path: reads target zero times from disk and preserves metadata.
    read_paths.clear()
    mem_entry = undo.snapshot_before_write(
        target,
        tool="edit_file",
        staged=True,
        preimage_bytes=payload,
        preimage_sha256=expected_sha,
        preimage_stat=target_stat,
    )
    assert mem_entry is not None and mem_entry.backup_path is not None
    assert mem_entry.sha256_before == expected_sha
    assert read_paths == []
    assert Path(mem_entry.backup_path).read_bytes() == payload
    assert abs(Path(mem_entry.backup_path).stat().st_mtime - target_stat.st_mtime) < 1.0
    undo.discard(mem_entry)


def test_undo_restore_single_pass_verification_and_external_edit_rejection(
    tmp_path: Path, settings: Settings, store: StateStore, monkeypatch,
) -> None:
    import hashlib
    import os

    import pytest

    from src.mcp_server.tools_fs import _atomic_write_text
    from src.security import undo as undo_mod

    ws = Path(settings.default_workspaces[0])
    ws.mkdir(parents=True, exist_ok=True)
    sandbox = Sandbox(settings, store)
    undo = UndoStore(tmp_path / "undo")

    target = ws / "tracked.txt"
    before = b"before-content-0001\n"
    after = b"after--content-0002\n"
    after_sha = hashlib.sha256(after).hexdigest()

    sha_calls = 0
    real_file_sha256 = undo_mod._file_sha256

    def counting_sha(path: Path) -> str:
        nonlocal sha_calls
        sha_calls += 1
        return real_file_sha256(path)

    monkeypatch.setattr(undo_mod, "_file_sha256", counting_sha)

    # 1. Uncached/fresh timestamp: _file_sha256 is called at most once.
    target.write_bytes(before)
    with undo.staged_write(target, tool="write_file", sha256_after=after_sha) as entry_uncached:
        _atomic_write_text(target, after)
    assert entry_uncached is not None
    assert entry_uncached.postimage_stat is not None
    assert entry_uncached.size_after == len(after)

    monkeypatch.setattr(undo_mod, "_is_mtime_safe", lambda _mtime, _now=None: False)
    sha_calls = 0
    res = undo.restore(entry_uncached.id, sandbox)
    assert res["action"] == "restored"
    assert target.read_bytes() == before
    assert sha_calls == 1

    # 2. Mtime-safe postimage_stat fast path: _file_sha256 is called zero times.
    with undo.staged_write(target, tool="write_file", sha256_after=after_sha) as entry_safe:
        _atomic_write_text(target, after)
    assert entry_safe is not None
    old_mtime = time.time() - 60.0
    os.utime(target, (old_mtime, old_mtime))
    entry_safe.postimage_stat = undo_mod._stat_signature(os.lstat(target))

    monkeypatch.setattr(undo_mod, "_is_mtime_safe", undo_mod._is_mtime_safe)
    monkeypatch.undo()
    monkeypatch.setattr(undo_mod, "_file_sha256", counting_sha)
    sha_calls = 0
    res_safe = undo.restore(entry_safe.id, sandbox)
    assert res_safe["action"] == "restored"
    assert target.read_bytes() == before
    assert sha_calls == 0

    # 3. External size-changing edit before restore fails fast without copying backup or hashing.
    with undo.staged_write(target, tool="write_file", sha256_after=after_sha) as entry_size_edit:
        _atomic_write_text(target, after)
    assert entry_size_edit is not None
    target.write_bytes(b"externally resized content!!!")

    copy_calls = 0
    real_copy = undo_mod._copy_and_sha256

    def counting_copy(src, dst):
        nonlocal copy_calls
        copy_calls += 1
        return real_copy(src, dst)

    monkeypatch.setattr(undo_mod, "_copy_and_sha256", counting_copy)
    sha_calls = 0
    with pytest.raises(ValueError, match="变化"):
        undo.restore(entry_size_edit.id, sandbox)
    assert copy_calls == 0
    assert sha_calls == 0
    assert target.read_bytes() == b"externally resized content!!!"

    # 4. External same-size edit before restore is rejected even when size_after matches.
    monkeypatch.setattr(undo_mod, "_copy_and_sha256", real_copy)
    target.write_bytes(before)
    with undo.staged_write(target, tool="write_file", sha256_after=after_sha) as entry_same_size:
        _atomic_write_text(target, after)
    assert entry_same_size is not None
    same_size_ext = b"EXTER--content-9999\n"
    assert len(same_size_ext) == len(after)
    target.write_bytes(same_size_ext)
    sha_calls = 0
    with pytest.raises(ValueError, match="变化"):
        undo.restore(entry_same_size.id, sandbox)
    assert sha_calls <= 1
    assert target.read_bytes() == same_size_ext
    assert not list(ws.glob(".undo-restore-*.tmp"))

    # 5. External edit arriving during backup copy is rejected before os.replace().
    target.write_bytes(before)
    with undo.staged_write(target, tool="write_file", sha256_after=after_sha) as entry_during_copy:
        _atomic_write_text(target, after)
    assert entry_during_copy is not None
    during_ext = b"MIDCP--content-7777\n"
    assert len(during_ext) == len(after)

    def mutating_copy(src, dst):
        result = real_copy(src, dst)
        target.write_bytes(during_ext)
        return result

    monkeypatch.setattr(undo_mod, "_copy_and_sha256", mutating_copy)
    with pytest.raises(ValueError, match="变化"):
        undo.restore(entry_during_copy.id, sandbox)
    assert target.read_bytes() == during_ext
    assert not list(ws.glob(".undo-restore-*.tmp"))


def test_undo_list_entries_unblocked_during_slow_io_and_restoring_guard(
    tmp_path: Path, settings: Settings, store: StateStore, monkeypatch,
) -> None:
    import hashlib
    import threading

    import pytest

    from src.codemode.transaction import WriteJournal
    from src.mcp_server.tools_fs import _atomic_write_text
    from src.security import undo as undo_mod

    ws = Path(settings.default_workspaces[0])
    ws.mkdir(parents=True, exist_ok=True)
    sandbox = Sandbox(settings, store)
    undo = UndoStore(tmp_path / "undo", max_entries=2)

    # 1. Slow staged_write() does not block list_entries().
    f1 = ws / "f1.txt"
    f1.write_bytes(b"v0")
    after_v1 = b"v1"
    entered_write = threading.Event()
    release_write = threading.Event()

    def slow_staged_write() -> None:
        with undo.staged_write(f1, tool="write_file", sha256_after=hashlib.sha256(after_v1).hexdigest()):
            entered_write.set()
            assert release_write.wait(timeout=5.0)
            _atomic_write_text(f1, after_v1)

    t_write = threading.Thread(target=slow_staged_write)
    t_write.start()
    try:
        assert entered_write.wait(timeout=5.0)
        t0 = time.perf_counter()
        entries = undo.list_entries(30)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 5.0
        assert entries == []
    finally:
        release_write.set()
        t_write.join(timeout=5.0)

    listed = undo.list_entries(30)
    assert len(listed) == 1
    entry_id = listed[0]["id"]
    orig_backup = Path(undo._entries[0].backup_path or "")
    assert orig_backup.exists()

    # 2. Slow restore(): list_entries() < 5 ms, duplicate restore raises ValueError,
    #    and eviction while restoring skips unlinking .bak until restore finishes.
    entered_restore = threading.Event()
    release_restore = threading.Event()
    real_copy = undo_mod._copy_and_sha256
    restore_result: dict[str, object] = {}
    restore_error: list[BaseException] = []

    def blocking_copy(src, dst):
        if str(src) == str(orig_backup):
            entered_restore.set()
            assert release_restore.wait(timeout=5.0)
        return real_copy(src, dst)

    monkeypatch.setattr(undo_mod, "_copy_and_sha256", blocking_copy)

    def run_restore() -> None:
        try:
            restore_result.update(undo.restore(entry_id, sandbox))
        except BaseException as exc:  # noqa: BLE001
            restore_error.append(exc)

    t_restore = threading.Thread(target=run_restore)
    t_restore.start()
    try:
        assert entered_restore.wait(timeout=5.0)
        t0 = time.perf_counter()
        cur = undo.list_entries(30)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 5.0
        assert any(item["id"] == entry_id for item in cur)

        # Concurrent restore of same entry_id fails immediately with ValueError.
        with pytest.raises(ValueError, match="正在撤销"):
            undo.restore(entry_id, sandbox)

        # Publishing 2 more entries evicts entry_id (max_entries=2), but its .bak stays intact.
        for idx in range(2):
            extra = ws / f"extra_{idx}.txt"
            extra.write_text(f"e{idx}", encoding="utf-8")
            snap = undo.snapshot_before_write(extra, tool="write_file", staged=True)
            assert snap is not None
            undo.publish([snap])
        assert orig_backup.exists()
    finally:
        release_restore.set()
        t_restore.join(timeout=5.0)

    assert not restore_error
    assert restore_result.get("action") == "restored"
    assert f1.read_bytes() == b"v0"
    # Once restore completes, the evicted backup is cleaned up.
    assert not orig_backup.exists()

    # 3. Slow WriteJournal.finish(rollback=True) does not block list_entries().
    monkeypatch.setattr(undo_mod, "_copy_and_sha256", real_copy)
    rb_file = ws / "rb.txt"
    rb_file.write_text("before-rb", encoding="utf-8")
    journal = WriteJournal(sandbox, undo, ws)
    journal.write(rb_file, b"before-rb", "after-rb", "\n")

    entered_rb = threading.Event()
    release_rb = threading.Event()
    real_journal_restore = WriteJournal._restore

    def blocking_journal_restore(self, change):
        entered_rb.set()
        assert release_rb.wait(timeout=5.0)
        return real_journal_restore(self, change)

    monkeypatch.setattr(WriteJournal, "_restore", blocking_journal_restore)

    rb_out: dict[str, object] = {}

    def run_rollback() -> None:
        rb_out.update(journal.finish(rollback=True))

    t_rb = threading.Thread(target=run_rollback)
    t_rb.start()
    try:
        assert entered_rb.wait(timeout=5.0)
        t0 = time.perf_counter()
        _ = undo.list_entries(30)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 5.0
    finally:
        release_rb.set()
        t_rb.join(timeout=5.0)

    assert rb_out.get("status") == "rolled_back"
    assert rb_file.read_text(encoding="utf-8") == "before-rb"


