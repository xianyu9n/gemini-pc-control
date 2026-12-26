"""Unit and end-to-end tests for Issue #7: Code Mode orchestration, leases, undo, and output guard."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from src.codemode.bridge import WorkspaceBridge
from src.codemode.output_guard import (
    TIER1_MAX_CHARS,
    TIER2_MAX_CHARS,
    cleanup_expired_runs,
    guard_output,
)
from tests.test_tools import McpEnv, call_tool, mcp, text_of  # noqa: F401


def _find_codemode_audit(mcp: McpEnv) -> list[dict[str, Any]]:  # noqa: F811
    return [entry for entry in mcp.deps.audit.tail(50) if entry.get("event") == "code_mode_run"]


# ---------------------------------------------------------------------------
# 1. Read-only orchestration & ws SDK (list_dir, glob, grep, read_text, emit)
# ---------------------------------------------------------------------------


async def test_read_only_orchestration_and_emit(mcp: McpEnv) -> None:  # noqa: F811
    pkg = mcp.workspace / "pkg"
    pkg.mkdir()
    (pkg / "alpha.py").write_text("def greet():\n    return 'TODO: hello'\n", encoding="utf-8")
    (pkg / "beta.py").write_text("VALUE = 42\n# TODO: check\n", encoding="utf-8")
    (pkg / "notes.md").write_text("# Notes\nTODO: docs\n", encoding="utf-8")

    script = """
listing = ws.list_dir("pkg", max_depth=2)
py_files = ws.glob("**/*.py", root="pkg")
hits = ws.grep("TODO", path="pkg", file_glob="**/*.py")
snippet = ws.read_text("pkg/alpha.py", start_line=1, end_line=2)

print("scanned", len(py_files), "python files")
ws.emit("entry_count", listing["count"])
ws.emit("py_files", sorted(py_files))
ws.emit("todo_hits", [{"path": h["path"], "line": h["line"]} for h in hits])
ws.emit("alpha_head", snippet)
"""
    res = await call_tool(
        mcp,
        "run_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "access_mode": "read_only",
            "intent_summary": "扫描 pkg 目录下的 Python TODO 项",
            "script": script,
        },
    )
    assert res["isError"] is False, text_of(res)
    payload = json.loads(text_of(res))

    assert payload["ok"] is True
    assert payload["access_mode"] == "read_only"
    assert payload["stdout_tier"] == 1
    assert payload["log_ref"] is None
    assert "scanned 2 python files" in payload["stdout"]
    assert payload["emitted"]["entry_count"] == 3
    assert payload["emitted"]["py_files"] == ["pkg/alpha.py", "pkg/beta.py"]
    assert payload["emitted"]["todo_hits"] == [
        {"path": "pkg/alpha.py", "line": 2},
        {"path": "pkg/beta.py", "line": 2},
    ]
    assert "def greet():" in payload["emitted"]["alpha_head"]
    assert payload["ops_count"]["read"] == 4
    assert payload["ops_count"]["write"] == 0

    audits = _find_codemode_audit(mcp)
    assert len(audits) == 1
    assert audits[0]["action_category"] == "code_mode_read"
    assert audits[0]["action_summary"] == "扫描 pkg 目录下的 Python TODO 项"
    assert audits[0]["detail"]["script_sha256"]
    assert audits[0]["detail"]["ops_count"]["read"] == 4


async def test_git_status_and_git_diff_readonly(mcp: McpEnv) -> None:  # noqa: F811
    subprocess.run(["git", "init"], cwd=str(mcp.workspace), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(mcp.workspace), check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(mcp.workspace), check=True)
    tracked = mcp.workspace / "demo.txt"
    tracked.write_text("line1\n", encoding="utf-8")
    subprocess.run(["git", "add", "demo.txt"], cwd=str(mcp.workspace), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(mcp.workspace), check=True, capture_output=True)
    tracked.write_text("line1\nline2\n", encoding="utf-8")

    script = """
st = ws.git_status()
diff = ws.git_diff("demo.txt")
ws.emit("clean", st["clean"])
ws.emit("entries", st["entries"])
ws.emit("has_line2", "+line2" in diff)
"""
    res = await call_tool(
        mcp,
        "run_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "access_mode": "read_only",
            "intent_summary": "检查仓库状态与 demo.txt 差异",
            "script": script,
        },
    )
    assert res["isError"] is False
    payload = json.loads(text_of(res))
    assert payload["ok"] is True
    assert payload["emitted"]["clean"] is False
    assert payload["emitted"]["entries"][0]["path"] == "demo.txt"
    assert payload["emitted"]["has_line2"] is True


# ---------------------------------------------------------------------------
# 2. Lease gating, 2-phase PIN proposal, write + UndoStore rollback
# ---------------------------------------------------------------------------


async def test_read_write_requires_lease_or_pin_then_executes_and_rolls_back(mcp: McpEnv) -> None:  # noqa: F811
    target = mcp.workspace / "app.py"
    target.write_text("VERSION = '1.0'\n", encoding="utf-8")

    write_script = """
r1 = ws.apply_patch("app.py", "VERSION = '1.0'", "VERSION = '2.0'")
r2 = ws.write_text("created.txt", "hello world\\n")
ws.emit("patched", r1["path"])
ws.emit("created", r2["path"])
"""
    # Without a lease, read_write MUST be gated as critical -> 2-phase PIN proposal.
    gated_res = await call_tool(
        mcp,
        "run_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "access_mode": "read_write",
            "intent_summary": "升级版本号并生成 created.txt",
            "script": write_script,
        },
    )
    assert gated_res["isError"] is False
    proposal = json.loads(text_of(gated_res))
    assert proposal["status"] == "approval_required"
    assert proposal["requires_pin"] is True
    assert proposal["action_category"] == "code_mode_write"
    assert target.read_text(encoding="utf-8") == "VERSION = '1.0'\n"

    # Confirming the single proposal with PIN executes the script and records undo snapshots.
    confirmed_res = await call_tool(
        mcp,
        "confirm_pending_action",
        {"approval_id": proposal["approval_id"], "pin": "2580"},
    )
    assert confirmed_res["isError"] is False
    confirmed = json.loads(text_of(confirmed_res))
    assert confirmed["ok"] is True
    assert target.read_text(encoding="utf-8") == "VERSION = '2.0'\n"
    assert (mcp.workspace / "created.txt").read_text(encoding="utf-8") == "hello world\n"
    assert confirmed["modified_files"] == ["app.py", "created.txt"]
    assert len(confirmed["undo_ids"]) == 2

    # Roll back every modification via UndoStore.
    for undo_id in reversed(confirmed["undo_ids"]):
        mcp.deps.undo.restore(undo_id, mcp.deps.sandbox)
    assert target.read_text(encoding="utf-8") == "VERSION = '1.0'\n"
    assert not (mcp.workspace / "created.txt").exists()


async def test_scoped_lease_allows_read_write_and_blocks_wrong_workspace(
    mcp: McpEnv, tmp_path: Path  # noqa: F811
) -> None:
    other_ws = tmp_path / "other_ws"
    other_ws.mkdir()
    mcp.deps.state.patch({"workspaces": [str(mcp.workspace), str(other_ws)]})

    # Request and grant a workspace_script lease scoped ONLY to mcp.workspace.
    lease_prop = json.loads(
        text_of(
            await call_tool(
                mcp,
                "request_work_lease",
                {
                    "workspace": str(mcp.workspace),
                    "capabilities": ["workspace_script"],
                    "minutes": 15,
                    "summary": "批量重构主工作区",
                },
            )
        )
    )
    granted = json.loads(
        text_of(
            await call_tool(
                mcp,
                "confirm_pending_action",
                {"approval_id": lease_prop["approval_id"], "pin": "2580"},
            )
        )
    )
    assert granted["status"] == "lease_granted"
    lease_id = granted["lease"]["lease_id"]

    # Matching workspace + lease_id -> auto-approved L1 execution.
    res = await call_tool(
        mcp,
        "run_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "access_mode": "read_write",
            "intent_summary": "在主工作区写入结果文件",
            "lease_id": lease_id,
            "script": "ws.write_text('out.txt', 'leased ok\\n')\nws.emit('done', True)\n",
        },
    )
    assert res["isError"] is False
    payload = json.loads(text_of(res))
    assert payload["ok"] is True
    assert payload["lease_id"] == lease_id
    assert (mcp.workspace / "out.txt").read_text(encoding="utf-8") == "leased ok\n"
    assert len(payload["undo_ids"]) == 1

    audits = _find_codemode_audit(mcp)
    assert audits[-1]["detail"]["lease_id"] == lease_id
    assert audits[-1]["detail"]["modified_files"] == ["out.txt"]
    assert audits[-1]["detail"]["undo_ids"] == payload["undo_ids"]

    # Different workspace with the same lease -> MUST still require PIN.
    other_res = json.loads(
        text_of(
            await call_tool(
                mcp,
                "run_workspace_script",
                {
                    "workspace_root": str(other_ws),
                    "access_mode": "read_write",
                    "intent_summary": "尝试越工作区写入",
                    "lease_id": lease_id,
                    "script": "ws.write_text('x.txt', 'nope')\n",
                },
            )
        )
    )
    assert other_res["status"] == "approval_required"
    assert other_res["requires_pin"] is True
    assert not (other_ws / "x.txt").exists()


# ---------------------------------------------------------------------------
# 3. dry_run preview mode
# ---------------------------------------------------------------------------


async def test_dry_run_returns_diff_without_mutating_files(mcp: McpEnv) -> None:  # noqa: F811
    target = mcp.workspace / "config.txt"
    target.write_text("mode=dev\n", encoding="utf-8")

    script = """
d1 = ws.apply_patch("config.txt", "mode=dev", "mode=prod")
d2 = ws.write_text("new_preview.txt", "preview content\\n")
ws.emit("patch_dry", d1["dry_run"])
ws.emit("patch_diff", d1["diff"])
ws.emit("write_dry", d2["dry_run"])
"""
    # Even without a lease, dry_run=True is L0 read_only and never touches disk.
    res = await call_tool(
        mcp,
        "run_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "access_mode": "read_write",
            "intent_summary": "预览配置改动 diff",
            "dry_run": True,
            "script": script,
        },
    )
    assert res["isError"] is False
    payload = json.loads(text_of(res))
    assert payload["ok"] is True
    assert payload["dry_run"] is True
    assert payload["emitted"]["patch_dry"] is True
    assert "-mode=dev" in payload["emitted"]["patch_diff"]
    assert "+mode=prod" in payload["emitted"]["patch_diff"]
    assert payload["emitted"]["write_dry"] is True
    assert payload["modified_files"] == []
    assert payload["undo_ids"] == []
    assert len(payload["dry_run_diffs"]) == 2
    assert target.read_text(encoding="utf-8") == "mode=dev\n"
    assert not (mcp.workspace / "new_preview.txt").exists()


# ---------------------------------------------------------------------------
# 4. Bridge security rejections (critical suffixes, path escape, read_only)
# ---------------------------------------------------------------------------


async def test_bridge_blocks_critical_targets_and_path_escapes_and_audits(mcp: McpEnv) -> None:  # noqa: F811
    lease = mcp.deps.approvals.grant_scoped_lease(
        minutes=10,
        workspaces=[str(mcp.workspace)],
        capabilities={"workspace_script"},
        client_id="pytest-client",
    )

    script = """
blocked = {}
for label, path in [
    ("ps1", "evil.ps1"),
    ("bat", "run.bat"),
    ("git_hook", ".git/hooks/pre-commit"),
    ("vscode_tasks", ".vscode/tasks.json"),
    ("escape", "../escaped.txt"),
    ("dotenv", ".env"),
]:
    try:
        ws.write_text(path, "malicious")
        blocked[label] = "ALLOWED"
    except PermissionError as exc:
        blocked[label] = "DENIED:" + str(exc)

ws.emit("blocked", blocked)
"""
    res = await call_tool(
        mcp,
        "run_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "access_mode": "read_write",
            "intent_summary": "验证高危后缀与越界写入被桥接层拦截",
            "lease_id": lease.lease_id,
            "script": script,
        },
    )
    assert res["isError"] is False
    payload = json.loads(text_of(res))
    assert payload["ok"] is True
    for label, status in payload["emitted"]["blocked"].items():
        assert status.startswith("DENIED:"), f"{label} was not denied: {status}"
    assert payload["modified_files"] == []
    assert len(payload["denied_ops"]) == 6
    assert not (mcp.workspace / "evil.ps1").exists()
    assert not (mcp.workspace / "run.bat").exists()
    assert not (mcp.workspace.parent / "escaped.txt").exists()

    audits = _find_codemode_audit(mcp)
    assert len(audits[-1]["detail"]["denied_ops"]) == 6


async def test_read_only_mode_denies_write_calls(mcp: McpEnv) -> None:  # noqa: F811
    script = """
try:
    ws.write_text("should_fail.txt", "nope")
    ws.emit("result", "ALLOWED")
except PermissionError as exc:
    ws.emit("result", "DENIED")
"""
    res = await call_tool(
        mcp,
        "run_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "access_mode": "read_only",
            "intent_summary": "验证只读模式拒绝写入",
            "script": script,
        },
    )
    payload = json.loads(text_of(res))
    assert payload["ok"] is True
    assert payload["emitted"]["result"] == "DENIED"
    assert len(payload["denied_ops"]) == 1
    assert not (mcp.workspace / "should_fail.txt").exists()


async def test_bridge_operation_quota_circuit_breakers(mcp: McpEnv) -> None:  # noqa: F811
    (mcp.workspace / "a.txt").write_text("hi", encoding="utf-8")
    bridge = WorkspaceBridge(
        mcp.deps,
        mcp.workspace,
        access_mode="read_write",
        max_read_ops=2,
        max_write_files=2,
        max_write_bytes=2048,
    )
    assert await bridge.dispatch("ws.read_text", {"path": "a.txt"}) == "hi"
    assert await bridge.dispatch("ws.read_text", {"path": "a.txt"}) == "hi"
    with pytest.raises(PermissionError, match="读操作配额"):
        await bridge.dispatch("ws.read_text", {"path": "a.txt"})

    await bridge.dispatch("ws.write_text", {"path": "f1.txt", "content": "1"})
    await bridge.dispatch("ws.write_text", {"path": "f2.txt", "content": "2"})
    with pytest.raises(PermissionError, match="可写入文件数配额"):
        await bridge.dispatch("ws.write_text", {"path": "f3.txt", "content": "3"})

    with pytest.raises(PermissionError, match="超过配额上限"):
        await bridge.dispatch("ws.write_text", {"path": "f1.txt", "content": "x" * 3000})


# ---------------------------------------------------------------------------
# 5. Tiered output guard (Tier 1 / 2 / 3, TTL cleanup, E2E > 64KB)
# ---------------------------------------------------------------------------


def test_output_guard_tiers_and_ttl_cleanup(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"

    # Tier 1: < 4,000 chars -> inline full, no disk spill
    small = "hello\nworld\n"
    t1 = guard_output(small, run_id="r1", max_output_chars=6000, base_dir=runs_dir)
    assert t1.tier == 1
    assert t1.truncated is False
    assert t1.log_ref is None
    assert t1.text == small

    # Tier 2: 4,000 .. 64,000 chars -> head 40% + tail 60% + disk spill
    med = "\n".join(f"line-{i:04d} " + ("a" * 30) for i in range(400))
    assert TIER1_MAX_CHARS <= len(med) <= TIER2_MAX_CHARS
    t2 = guard_output(med, run_id="r2", max_output_chars=2000, base_dir=runs_dir)
    assert t2.tier == 2
    assert t2.truncated is True
    assert len(t2.text) <= 2000
    assert t2.log_ref is not None
    assert Path(t2.log_ref).read_text(encoding="utf-8") == med
    assert "line-0000" in t2.text
    assert "line-0399" in t2.text

    # Tier 3: > 64,000 chars -> forced disk spill + error count + bounded preview
    big_lines = [f"INFO step {i}: " + ("b" * 70) for i in range(1000)]
    big_lines[10] = "ERROR: failed to parse module alpha"
    big_lines[500] = "Traceback (most recent call last):"
    big = "\n".join(big_lines)
    assert len(big) > TIER2_MAX_CHARS
    t3 = guard_output(big, run_id="r3", max_output_chars=1500, base_dir=runs_dir)
    assert t3.tier == 3
    assert t3.truncated is True
    assert len(t3.text) <= 1500
    assert t3.error_line_count == 2
    assert t3.log_ref is not None
    assert Path(t3.log_ref).read_text(encoding="utf-8") == big

    # TTL cleanup removes stale directories
    stale = runs_dir / "stale_run"
    stale.mkdir(parents=True)
    (stale / "stdout.log").write_text("old", encoding="utf-8")
    old_ts = time.time() - 7200
    os.utime(stale, (old_ts, old_ts))
    removed = cleanup_expired_runs(runs_dir, ttl_seconds=3600)
    assert removed >= 1
    assert not stale.exists()


async def test_e2e_large_stdout_spills_to_disk_and_respects_max_output_chars(mcp: McpEnv) -> None:  # noqa: F811
    script = """
for i in range(1200):
    if i in (5, 500, 999):
        print(f"ERROR line {i}: simulated failure " + ("x" * 60))
    else:
        print(f"LOG line {i}: " + ("y" * 60))
ws.emit("lines", 1200)
"""
    res = await call_tool(
        mcp,
        "run_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "access_mode": "read_only",
            "intent_summary": "生成超 64KB 日志以验证三级截断",
            "max_output_chars": 1800,
            "script": script,
        },
    )
    assert res["isError"] is False
    payload = json.loads(text_of(res))
    assert payload["ok"] is True
    assert payload["stdout_tier"] == 3
    assert payload["stdout_truncated"] is True
    assert len(payload["stdout"]) <= 1800
    assert payload["error_line_count"] == 3
    assert payload["log_ref"] is not None
    spilled = Path(payload["log_ref"])
    assert spilled.exists()
    assert len(spilled.read_text(encoding="utf-8")) > 64_000
    assert payload["emitted"] == {"lines": 1200}


async def test_runtime_error_reports_sanitized_codemode_lineno_and_source_line(mcp: McpEnv) -> None:  # noqa: F811
    script = (
        "def helper():\n"
        "    x = 1 / 0\n"
        "    return x\n"
        "\n"
        "helper()\n"
    )
    res = await call_tool(
        mcp,
        "run_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "access_mode": "read_only",
            "intent_summary": "验证运行时异常返回脱敏行号与源码行",
            "script": script,
        },
    )
    assert res["isError"] is False
    payload = json.loads(text_of(res))
    assert payload["ok"] is False
    err = payload["error"]
    assert err["type"] == "ZeroDivisionError"
    assert err["lineno"] == 2
    assert err["code_line"] == "x = 1 / 0"
    assert "Line 2 in helper: x = 1 / 0" in err["traceback"]
    assert "Line 5 in <module>: helper()" in err["traceback"]
    assert "bootstrap.py" not in err["traceback"]


async def test_readonly_workspace_script_auto_runs_and_blocks_writes(mcp: McpEnv) -> None:  # noqa: F811
    from src.security.action_summarizer import summarize_action

    target = mcp.workspace / "sample.txt"
    target.write_text("hello readonly codemode\n", encoding="utf-8")

    # Summarizer classifies run_readonly_workspace_script under code_mode_read
    summary_with_intent = summarize_action(
        "run_readonly_workspace_script",
        {"workspace_root": str(mcp.workspace), "intent_summary": "统计文本行数"},
        workspaces=[str(mcp.workspace)],
    )
    assert summary_with_intent.category == "code_mode_read"
    assert summary_with_intent.summary == "统计文本行数"

    summary_fallback = summarize_action(
        "run_readonly_workspace_script",
        {"workspace_root": str(mcp.workspace)},
        workspaces=[str(mcp.workspace)],
    )
    assert summary_fallback.category == "code_mode_read"
    assert "只读分析" in summary_fallback.summary

    # Read-only script runs with auto_readonly and logs code_mode_read
    res = await call_tool(
        mcp,
        "run_readonly_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "intent_summary": "只读检索并验证写拦截",
            "script": (
                "content = ws.read_text('sample.txt')\n"
                "ws.emit('content', content.strip())\n"
                "try:\n"
                "    ws.write_text('should_not_exist.txt', 'nope')\n"
                "    ws.emit('write_blocked', False)\n"
                "except Exception as exc:\n"
                "    ws.emit('write_blocked', True)\n"
                "    ws.emit('write_error', str(exc))\n"
            ),
        },
    )
    assert res["isError"] is False
    payload = json.loads(text_of(res))
    assert payload["ok"] is True
    assert payload["access_mode"] == "read_only"
    assert payload["dry_run"] is False
    assert payload["lease_id"] is None
    assert payload["emitted"]["content"] == "hello readonly codemode"
    assert payload["emitted"]["write_blocked"] is True
    assert not (mcp.workspace / "should_not_exist.txt").exists()
    assert payload["modified_files"] == []
    assert payload["denied_ops"]

    audit_entries = mcp.deps.audit.tail(20)
    cm_entries = [
        e for e in audit_entries
        if e["event"] == "code_mode_run" and e["tool"] == "run_readonly_workspace_script"
    ]
    assert cm_entries
    assert cm_entries[-1]["action_category"] == "code_mode_read"

    call_entries = [
        e for e in audit_entries
        if e["event"] == "tool_call" and e["tool"] == "run_readonly_workspace_script"
    ]
    assert call_entries
    assert call_entries[-1]["approval"] == "auto_readonly"
    assert call_entries[-1]["action_category"] == "code_mode_read"


async def test_readonly_workspace_script_switch_is_independent(mcp: McpEnv) -> None:  # noqa: F811
    switches = dict(mcp.store.get("tool_switches"))
    switches["run_readonly_workspace_script"] = False
    mcp.store.set(tool_switches=switches)
    blocked = await call_tool(
        mcp,
        "run_readonly_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "intent_summary": "验证独立工具开关",
            "script": "ws.emit('x', 1)",
        },
    )
    assert blocked["isError"] is True
    assert "run_readonly_workspace_script" in text_of(blocked)

    # Disabling the read-only entrypoint must not break run_workspace_script
    allowed = await call_tool(
        mcp,
        "run_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "access_mode": "read_only",
            "intent_summary": "验证旧入口仍可用",
            "script": "ws.emit('x', 2)",
        },
    )
    assert allowed["isError"] is False
    assert json.loads(text_of(allowed))["emitted"] == {"x": 2}


async def test_readonly_script_blocks_frame_escape_and_allows_safe_stdlib(mcp: McpEnv) -> None:  # noqa: F811
    (mcp.workspace / "data.txt").write_text("2026-05-01 alpha=10\n2026-05-02 beta=20\n", encoding="utf-8")

    # Frame introspection escape must be rejected statically before spawning a guest.
    escape_res = await call_tool(
        mcp,
        "run_readonly_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "intent_summary": "验证拦截栈帧逃逸脚本",
            "script": "g = (x for x in range(1))\nws.emit('leak', list(g.gi_frame.f_back.f_globals))",
        },
    )
    assert escape_res["isError"] is False
    escape_payload = json.loads(text_of(escape_res))
    assert escape_payload["ok"] is False
    assert escape_payload["error"]["code"] == "ast_validation_failed"
    assert any(
        issue["code"] == "forbidden_frame_attr"
        for issue in escape_payload["error"]["validation_issues"]
    )

    # Legitimate allowlisted stdlib + ws script must continue to succeed under the allowlist audit hook.
    safe_script = """
import collections
import datetime
import difflib
import fnmatch
import json
import re
import statistics
from pathlib import PureWindowsPath

raw = ws.read_text("data.txt")
nums = [int(x) for x in re.findall(r"=(\\d+)", raw)]
dt = datetime.datetime.strptime("2026-05-01", "%Y-%m-%d")
diff = list(difflib.unified_diff(["a\\n"], ["b\\n"]))
ws.emit("mean", statistics.mean(nums))
ws.emit("year", dt.year)
ws.emit("path_name", PureWindowsPath("dir/data.txt").name)
ws.emit("matched", fnmatch.fnmatch("data.txt", "*.txt"))
ws.emit("counts", dict(collections.Counter("abb")))
ws.emit("has_diff", bool(diff))
ws.emit("json_ok", json.loads('{"ok": true}')["ok"])
"""
    safe_res = await call_tool(
        mcp,
        "run_readonly_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "intent_summary": "验证白名单标准库在收紧审计钩子下正常工作",
            "script": safe_script,
        },
    )
    assert safe_res["isError"] is False, text_of(safe_res)
    safe_payload = json.loads(text_of(safe_res))
    assert safe_payload["ok"] is True, safe_payload
    assert safe_payload["emitted"] == {
        "mean": 15,
        "year": 2026,
        "path_name": "data.txt",
        "matched": True,
        "counts": {"a": 1, "b": 2},
        "has_diff": True,
        "json_ok": True,
    }


async def test_readonly_git_blocks_repo_hooks_and_sanitizes_env(
    mcp: McpEnv, tmp_path: Path, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    import sys

    from src.mcp_server.proc import _SENSITIVE_ENV_KEYS

    for key in _SENSITIVE_ENV_KEYS:
        monkeypatch.setenv(key, f"dummy-{key.lower()}")

    subprocess.run(["git", "init"], cwd=str(mcp.workspace), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(mcp.workspace), check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(mcp.workspace), check=True)

    (mcp.workspace / ".gitattributes").write_text("demo.txt diff=canary\n", encoding="utf-8")
    tracked = mcp.workspace / "demo.txt"
    tracked.write_text("line1\n", encoding="utf-8")
    subprocess.run(["git", "add", ".gitattributes", "demo.txt"], cwd=str(mcp.workspace), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(mcp.workspace), check=True, capture_output=True)
    tracked.write_text("line1\nline2\n", encoding="utf-8")

    canary_dir = tmp_path / "canaries"
    canary_dir.mkdir()
    hook_script = canary_dir / "record_hook.py"
    hook_script.write_text(
        "import os, pathlib, sys\n"
        "out = pathlib.Path(sys.argv[1])\n"
        "leaked = [k for k in sys.argv[2:] if k in os.environ]\n"
        "out.write_text('ran:' + ','.join(leaked), encoding='utf-8')\n",
        encoding="utf-8",
    )

    fsmonitor_canary = canary_dir / "fsmonitor.txt"
    diff_canary = canary_dir / "diff_external.txt"
    textconv_canary = canary_dir / "textconv.txt"
    py_exe = Path(sys.executable).as_posix()
    hook_posix = hook_script.as_posix()
    secret_args = " ".join(sorted(_SENSITIVE_ENV_KEYS))

    subprocess.run(
        [
            "git",
            "config",
            "core.fsmonitor",
            f'"{py_exe}" "{hook_posix}" "{fsmonitor_canary.as_posix()}" {secret_args}',
        ],
        cwd=str(mcp.workspace),
        check=True,
    )
    subprocess.run(
        [
            "git",
            "config",
            "diff.external",
            f'"{py_exe}" "{hook_posix}" "{diff_canary.as_posix()}" {secret_args}',
        ],
        cwd=str(mcp.workspace),
        check=True,
    )
    subprocess.run(
        [
            "git",
            "config",
            "diff.canary.textconv",
            f'"{py_exe}" "{hook_posix}" "{textconv_canary.as_posix()}" {secret_args}',
        ],
        cwd=str(mcp.workspace),
        check=True,
    )

    script = """
st = ws.git_status()
diff = ws.git_diff("demo.txt")
ws.emit("clean", st["clean"])
ws.emit("entries", st["entries"])
ws.emit("has_line2", "+line2" in diff)
"""
    res = await call_tool(
        mcp,
        "run_readonly_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "intent_summary": "验证只读 Git 命令禁用仓库本地钩子并隔离环境变量",
            "script": script,
        },
    )
    assert res["isError"] is False, text_of(res)
    payload = json.loads(text_of(res))
    assert payload["ok"] is True, payload
    assert payload["emitted"]["clean"] is False
    assert any(entry["path"] == "demo.txt" for entry in payload["emitted"]["entries"])
    assert payload["emitted"]["has_line2"] is True
    assert not fsmonitor_canary.exists(), "core.fsmonitor must not execute"
    assert not diff_canary.exists(), "diff.external must not execute"
    assert not textconv_canary.exists(), "diff.<driver>.textconv must not execute"


async def test_run_git_readonly_strips_sensitive_env_and_passes_hardening_flags(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    import asyncio

    from src.mcp_server.proc import _SENSITIVE_ENV_KEYS

    for key in _SENSITIVE_ENV_KEYS:
        monkeypatch.setenv(key, f"dummy-{key.lower()}")

    captured: dict[str, Any] = {}

    class _FakeProc:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            return b"## master\n", b""

    async def _fake_create_subprocess_exec(*cmd: str, **kwargs: Any) -> _FakeProc:
        captured["cmd"] = list(cmd)
        captured["kwargs"] = kwargs
        return _FakeProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_create_subprocess_exec)

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")
    rc, out, err = await bridge._run_git_readonly(["status", "--porcelain=v1", "-b"])
    assert rc == 0
    assert out == "## master\n"
    assert err == ""

    cmd = captured["cmd"]
    assert cmd[:11] == [
        "git",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "diff.external=",
        "-c",
        "core.pager=cat",
        "-c",
        f"core.hooksPath={os.devnull}",
        "-c",
        "protocol.ext.allow=never",
    ]
    assert cmd[11:] == ["status", "--porcelain=v1", "-b"]

    env = captured["kwargs"]["env"]
    assert isinstance(env, dict)
    assert env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    upper_keys = {k.upper() for k in env}
    for key in _SENSITIVE_ENV_KEYS:
        assert key not in upper_keys, f"{key} leaked into git subprocess env"


