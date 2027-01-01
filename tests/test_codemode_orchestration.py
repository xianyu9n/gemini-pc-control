"""Unit and end-to-end tests for Issue #7: Code Mode orchestration, leases, undo, and output guard."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from src.codemode import output_guard as output_guard_mod
from src.codemode.bridge import WorkspaceBridge
from src.codemode.output_guard import (
    DEFAULT_CLEANUP_COOLDOWN_SECONDS,
    TIER1_MAX_CHARS,
    TIER2_MAX_CHARS,
    _count_error_lines,
    _write_run_log,
    cleanup_expired_runs,
    guard_output,
)
from src.codemode.runner import IsolatedRunner, RunResult
from src.codemode.transaction import WriteJournal
from src.mcp_server import tools_codemode as tools_codemode_mod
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


async def test_list_dir_include_metadata_forwarding(mcp: McpEnv) -> None:  # noqa: F811
    pkg = mcp.workspace / "pkg"
    (pkg / "sub").mkdir(parents=True)
    alpha = pkg / "alpha.py"
    alpha.write_text("x = 1\n", encoding="utf-8", newline="\n")

    script = """
compact = ws.list_dir("pkg", max_depth=2, include_metadata=False)
detailed = ws.list_dir("pkg", max_depth=2)
assert detailed["entries"] == ws.list_dir("pkg", include_metadata=True)["entries"]
help_info = ws.help("list_dir")
ws.emit("compact_dirs", compact.get("dirs"))
ws.emit("compact_has_entries", "entries" in compact)
ws.emit("detailed_entries", detailed.get("entries"))
ws.emit("detailed_has_dirs", "dirs" in detailed)
ws.emit("help", help_info)
"""
    res = await call_tool(
        mcp,
        "run_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "access_mode": "read_only",
            "intent_summary": "验证 ws.list_dir 分组输出与 include_metadata 透传",
            "script": script,
        },
    )
    assert res["isError"] is False, text_of(res)
    payload = json.loads(text_of(res))
    assert payload["ok"] is True
    emitted = payload["emitted"]
    assert emitted["compact_has_entries"] is False
    assert emitted["compact_dirs"] == {"": ["alpha.py", "sub/"]}
    assert emitted["detailed_has_dirs"] is False
    by_path = {entry["path"]: entry for entry in emitted["detailed_entries"]}
    assert by_path["alpha.py"]["type"] == "file"
    assert by_path["alpha.py"]["size"] == alpha.stat().st_size == 6
    assert "modified" in by_path["alpha.py"]
    assert by_path["sub"]["type"] == "dir"
    assert by_path["sub"]["size"] is None
    assert "include_metadata=True" in emitted["help"]["list_dir"]
    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")
    assert bridge._op_list_dir({"path": "pkg"})["entries"] == emitted["detailed_entries"]


def test_op_glob_output_parity_root_and_nested_zero_relpath(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    ws = mcp.workspace
    (ws / "root.py").write_text("x = 1\n", encoding="utf-8")
    (ws / "root.txt").write_text("ignore\n", encoding="utf-8")

    pkg = ws / "pkg"
    pkg.mkdir()
    (pkg / "alpha.py").write_text("a = 1\n", encoding="utf-8")
    (pkg / "notes.md").write_text("# notes\n", encoding="utf-8")

    sub = pkg / "sub"
    sub.mkdir()
    (sub / "beta.py").write_text("b = 2\n", encoding="utf-8")
    (sub / "data.json").write_text("{}\n", encoding="utf-8")

    pycache = pkg / "__pycache__"
    pycache.mkdir()
    (pycache / "cached.py").write_text("c = 3\n", encoding="utf-8")

    other = ws / "other"
    other.mkdir()
    (other / "gamma.py").write_text("g = 4\n", encoding="utf-8")

    bridge = WorkspaceBridge(mcp.deps, ws, access_mode="read_only")

    counts = {"stat": 0, "relpath": 0}
    orig_scandir = os.scandir
    orig_relpath = os.path.relpath

    class _EntryProxy:
        def __init__(self, entry: os.DirEntry[str]) -> None:
            self._entry = entry
            self.name = entry.name
            self.path = entry.path

        def is_symlink(self) -> bool:
            return self._entry.is_symlink()

        def is_dir(self, *, follow_symlinks: bool = True) -> bool:
            return self._entry.is_dir(follow_symlinks=follow_symlinks)

        def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
            counts["stat"] += 1
            return self._entry.stat(follow_symlinks=follow_symlinks)

    class _ScandirProxy:
        def __init__(self, path: os.PathLike[str] | str) -> None:
            self._cm = orig_scandir(path)

        def __enter__(self) -> list[_EntryProxy]:
            return [_EntryProxy(e) for e in self._cm.__enter__()]

        def __exit__(self, *args: object) -> None:
            self._cm.__exit__(*args)

    def spy_relpath(*args: object, **kwargs: object) -> str:
        counts["relpath"] += 1
        return orig_relpath(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "scandir", _ScandirProxy)
    monkeypatch.setattr(os.path, "relpath", spy_relpath)

    # root="." returns POSIX paths relative to workspace root in BFS + case-insensitive order
    root_matches = bridge._op_glob({"pattern": "**/*.py", "root": "."})
    assert root_matches == ["root.py", "other/gamma.py", "pkg/alpha.py", "pkg/sub/beta.py"]
    assert counts["relpath"] == 0
    # 3 non-skipped dirs (other, pkg, pkg/sub) + 4 matching .py files = 7 stat() calls
    assert counts["stat"] == 7

    # Nested root="pkg" matches against root_prefix while returning workspace-relative paths
    counts["stat"] = 0
    counts["relpath"] = 0
    pkg_matches = bridge._op_glob({"pattern": "**/*.py", "root": "pkg"})
    assert pkg_matches == ["pkg/alpha.py", "pkg/sub/beta.py"]
    assert counts["relpath"] == 0
    # 1 non-skipped dir (pkg/sub) + 2 matching .py files = 3 stat() calls
    assert counts["stat"] == 3

    # Relative pattern under nested root="pkg" matches against root_prefix ("sub/*.py"), not "pkg/sub/*.py"
    counts["stat"] = 0
    counts["relpath"] = 0
    sub_matches = bridge._op_glob({"pattern": "sub/*.py", "root": "pkg"})
    assert sub_matches == ["pkg/sub/beta.py"]
    assert counts["relpath"] == 0
    assert counts["stat"] == 2  # directory + matching file for a suffix search
    counts["stat"] = 0
    assert bridge._op_glob({"pattern": "/sub/*.py", "root": "pkg"}) == sub_matches
    assert counts["relpath"] == 0
    # Explicit prefix pruning jumps directly to pkg/sub.
    assert counts["stat"] == 1

    # Deeper nested root="pkg/sub"
    counts["stat"] = 0
    counts["relpath"] = 0
    deep_matches = bridge._op_glob({"pattern": "*.py", "root": "pkg/sub"})
    assert deep_matches == ["pkg/sub/beta.py"]
    assert counts["relpath"] == 0
    assert counts["stat"] == 1


@pytest.mark.parametrize("root", [".", "src"])
@pytest.mark.parametrize("api", ["glob", "grep"])
def test_literal_glob_keeps_suffix_matches_when_top_level_changes(
    mcp: McpEnv, root: str, api: str,  # noqa: F811
) -> None:
    base = mcp.workspace / root
    nested = base / "pkg/sub/a.py"
    nested.parent.mkdir(parents=True)
    nested.write_text("hello", encoding="utf-8")
    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")

    def search() -> list[str]:
        if api == "glob":
            return bridge._op_glob({"root": root, "pattern": "sub/*.py"})
        hits = bridge._op_grep({"path": root, "pattern": "hello", "file_glob": "sub/*.py"})
        return [hit["path"] for hit in hits]

    nested_name = nested.relative_to(mcp.workspace).as_posix()
    assert search() == [nested_name]
    direct = base / "sub/B.py"
    direct.parent.mkdir()
    assert search() == [nested_name]
    direct.write_text("hello", encoding="utf-8")
    assert search() == [direct.relative_to(mcp.workspace).as_posix(), nested_name]


@pytest.mark.parametrize("root", [".", "src"])
@pytest.mark.parametrize("api", ["glob", "grep"])
def test_literal_glob_paths_use_disk_case(mcp: McpEnv, root: str, api: str) -> None:  # noqa: F811
    target = mcp.workspace / root / "sub/B.py"
    target.parent.mkdir(parents=True)
    target.write_text("hello", encoding="utf-8")
    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")
    pattern = "SUB/*.py" if os.name == "nt" else "sub/*.py"
    if api == "glob":
        matches = bridge._op_glob({"root": root, "pattern": pattern})
    else:
        hits = bridge._op_grep({"path": root, "pattern": "hello", "file_glob": pattern})
        matches = [hit["path"] for hit in hits]
    assert matches == [target.relative_to(mcp.workspace).as_posix()]
    assert bridge._op_glob({"root": root, "pattern": "/" + pattern}) == matches
    anchored = bridge._op_grep({"path": root, "pattern": "hello", "file_glob": "/" + pattern})
    assert [hit["path"] for hit in anchored] == matches


def test_op_glob_and_grep_literal_prefix_pruning_skips_siblings_and_avoids_truncation(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    import src.codemode.bridge as bridge_mod

    ws = mcp.workspace
    for idx in range(5):
        sib = ws / f"a_sibling_{idx:02d}"
        sib.mkdir()
        for f_idx in range(4):
            (sib / f"file_{f_idx}.py").write_text("NEEDLE_PREFIX_TEST\n", encoding="utf-8")

    target_sub = ws / "z_target" / "sub"
    target_sub.mkdir(parents=True)
    for f_idx in range(3):
        (target_sub / f"mod_{f_idx}.py").write_text("NEEDLE_PREFIX_TEST\n", encoding="utf-8")
    (target_sub / "readme.txt").write_text("NEEDLE_PREFIX_TEST\n", encoding="utf-8")

    bridge = WorkspaceBridge(mcp.deps, ws, access_mode="read_only")

    scanned_dirs: list[Path] = []
    orig_scandir = os.scandir

    def spy_scandir(path: os.PathLike[str] | str) -> Any:
        scanned_dirs.append(Path(path).resolve())
        return orig_scandir(path)

    monkeypatch.setattr(os, "scandir", spy_scandir)

    # 1. ws.glob on literal prefix visits only z_target/sub and never calls os.scandir on siblings
    glob_matches = bridge._op_glob({"pattern": "/z_target/sub/*.py", "root": "."})
    assert glob_matches == [
        "z_target/sub/mod_0.py",
        "z_target/sub/mod_1.py",
        "z_target/sub/mod_2.py",
    ]
    assert scanned_dirs == [target_sub.resolve()]

    # 2. An anchored file_glob visits only z_target/sub
    scanned_dirs.clear()
    grep_matches = bridge._op_grep({
        "pattern": "NEEDLE_PREFIX_TEST",
        "path": ".",
        "file_glob": "/z_target/sub/*.py",
    })
    assert [m["path"] for m in grep_matches] == [
        "z_target/sub/mod_0.py",
        "z_target/sub/mod_1.py",
        "z_target/sub/mod_2.py",
    ]
    assert scanned_dirs == [target_sub.resolve()]

    # 3. The anchor is relative to the nested search root.
    scanned_dirs.clear()
    nested_grep = bridge._op_grep({
        "pattern": "NEEDLE_PREFIX_TEST",
        "path": "z_target",
        "file_glob": "/sub/*.py",
    })
    assert [m["path"] for m in nested_grep] == [
        "z_target/sub/mod_0.py",
        "z_target/sub/mod_1.py",
        "z_target/sub/mod_2.py",
    ]
    assert scanned_dirs == [target_sub.resolve()]

    # Relative patterns must search every eligible parent, including with a nested path.
    scanned_dirs.clear()
    assert bridge._op_glob({"pattern": "z_target/sub/*.py", "root": "."}) == glob_matches
    assert scanned_dirs == [ws, ws / "z_target", target_sub, *(ws / f"a_sibling_{i:02d}" for i in range(5))]
    for root in (".", "z_target"):
        assert bridge._op_grep({
            "path": root, "pattern": "NEEDLE_PREFIX_TEST", "file_glob": "z_target/sub/*.py",
        }) == grep_matches

    # 4. A right-anchored suffix "sub/*.py" still matches
    scanned_dirs.clear()
    fallback_glob = bridge._op_glob({"pattern": "sub/*.py", "root": "."})
    assert fallback_glob == [
        "z_target/sub/mod_0.py",
        "z_target/sub/mod_1.py",
        "z_target/sub/mod_2.py",
    ]
    assert ws.resolve() in scanned_dirs

    # 5. Prefix pruning avoids false truncation when sibling files exceed MAX_SEARCH_FILES
    monkeypatch.setattr(bridge_mod, "MAX_SEARCH_FILES", 10)
    scanned_dirs.clear()
    untruncated = bridge._op_glob({"pattern": "/z_target/sub/*.py", "root": "."})
    assert untruncated == [
        "z_target/sub/mod_0.py",
        "z_target/sub/mod_1.py",
        "z_target/sub/mod_2.py",
    ]
    assert scanned_dirs == [target_sub.resolve()]
    scanned_dirs.clear()
    assert bridge._op_glob({"pattern": "z_target/sub/*.py", "root": "."}) == untruncated
    assert scanned_dirs == [ws, ws / "z_target", target_sub, ws / "a_sibling_00", ws / "a_sibling_01"]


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


# ---------------------------------------------------------------------------
# 6. Output guard optimization & async offloading regression tests
# ---------------------------------------------------------------------------


def _reference_count_error_lines(text: str, *, max_samples: int = 3) -> tuple[int, tuple[str, ...]]:
    count = 0
    samples: list[str] = []
    for raw_line in text.splitlines():
        if output_guard_mod._ERROR_LINE_RE.search(raw_line):
            count += 1
            if len(samples) < max_samples:
                trimmed = raw_line.strip()
                if len(trimmed) > 120:
                    trimmed = trimmed[:119] + "…"
                samples.append(trimmed)
    return count, tuple(samples)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "all good\nstill good\n",
        "ERROR: first\ninfo\nFAILED: second\nFATAL: third\nException: fourth\n",
        "  ERROR: crlf line 1  \r\nok\r\nTraceback (most recent call last):\r\nAssertionError: boom\r\n",
        "bare cr error 1\rok line\rbare cr fatal 2\rPermissionError denied\rerrno=13",
        "ERROR failed fatal exception traceback on one line\nnext line ok\nerror twice error",
        "   " + ("ERROR " + "x" * 150) + "   \r\n" + ("   " + "FAILED " + "y" * 130 + "   "),
        "error",
        "prefix\r\n\r\nerror\r\rFAILED\n\nerrno",
        "İstanbul\nERROR after dotted I\nFAILED again\r\n",
    ],
)
@pytest.mark.parametrize("max_samples", [0, 1, 3, 5])
def test_count_error_lines_matches_splitlines_parity(text: str, max_samples: int) -> None:
    expected = _reference_count_error_lines(text, max_samples=max_samples)
    actual = _count_error_lines(text, max_samples=max_samples)
    assert actual == expected


def test_write_run_log_cleanup_throttling_and_direct_cleanup_unthrottled(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dir_a = tmp_path / "runs_a"
    dir_b = tmp_path / "runs_b"
    dir_a.mkdir()
    dir_b.mkdir()
    (dir_a / "not_a_dir.txt").write_text("keep", encoding="utf-8")

    # Seed expired runs in both directories
    old_ts = time.time() - 7200
    stale_a = dir_a / "stale_a"
    stale_a.mkdir()
    os.utime(stale_a, (old_ts, old_ts))
    stale_b = dir_b / "stale_b"
    stale_b.mkdir()
    os.utime(stale_b, (old_ts, old_ts))

    fake_now = [1000.0]
    monkeypatch.setattr(output_guard_mod.time, "monotonic", lambda: fake_now[0])
    cleanup_calls: list[Path] = []
    real_cleanup = output_guard_mod.cleanup_expired_runs

    def spy_cleanup(
        base_dir: Path,
        *,
        ttl_seconds: float = output_guard_mod.DEFAULT_LOG_TTL_SECONDS,
        max_runs: int = output_guard_mod.DEFAULT_MAX_SAVED_RUNS,
        now: float | None = None,
    ) -> int:
        cleanup_calls.append(base_dir)
        return real_cleanup(base_dir, ttl_seconds=ttl_seconds, max_runs=max_runs, now=now)

    monkeypatch.setattr(output_guard_mod, "cleanup_expired_runs", spy_cleanup)

    # First write to dir_a triggers cleanup.
    _write_run_log("log1", run_id="r1", base_dir=dir_a, filename="stdout.log", ttl_seconds=3600, max_runs=100)
    assert cleanup_calls == [dir_a]
    assert not stale_a.exists()
    assert (dir_a / "not_a_dir.txt").exists()

    # Immediate second write to dir_a within cooldown skips cleanup.
    fake_now[0] += 10.0
    _write_run_log("log2", run_id="r2", base_dir=dir_a, filename="stdout.log", ttl_seconds=3600, max_runs=100)
    assert cleanup_calls == [dir_a]

    # Write to a different directory dir_b has an independent cooldown and runs cleanup.
    _write_run_log("log3", run_id="r3", base_dir=dir_b, filename="stdout.log", ttl_seconds=3600, max_runs=100)
    assert cleanup_calls == [dir_a, dir_b]
    assert not stale_b.exists()

    # Advancing monotonic clock past cooldown allows dir_a cleanup again.
    fake_now[0] += DEFAULT_CLEANUP_COOLDOWN_SECONDS
    _write_run_log("log4", run_id="r4", base_dir=dir_a, filename="stdout.log", ttl_seconds=3600, max_runs=100)
    assert cleanup_calls == [dir_a, dir_b, dir_a]

    # Direct cleanup_expired_runs is always unthrottled (even immediately after _write_run_log).
    stale_a2 = dir_a / "stale_a2"
    stale_a2.mkdir()
    os.utime(stale_a2, (old_ts, old_ts))
    removed = cleanup_expired_runs(dir_a, ttl_seconds=3600)
    assert removed >= 1
    assert not stale_a2.exists()
    assert cleanup_expired_runs(tmp_path / "does_not_exist", ttl_seconds=3600) == 0


async def test_journal_finish_commit_runs_off_event_loop_thread(
    mcp: McpEnv,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lease = mcp.deps.approvals.grant_scoped_lease(
        minutes=10,
        workspaces=[str(mcp.workspace)],
        capabilities={"workspace_script"},
        client_id="pytest-client",
    )
    loop_thread_id = threading.get_ident()
    finish_calls: list[tuple[bool, int]] = []
    real_finish = WriteJournal.finish

    def spy_finish(self: WriteJournal, *, rollback: bool) -> dict[str, Any]:
        finish_calls.append((rollback, threading.get_ident()))
        return real_finish(self, rollback=rollback)

    monkeypatch.setattr(WriteJournal, "finish", spy_finish)

    res = await call_tool(
        mcp,
        "run_workspace_script",
        {
            "workspace_root": str(mcp.workspace),
            "access_mode": "read_write",
            "atomic": True,
            "lease_id": lease.lease_id,
            "intent_summary": "验证事务提交在后台线程执行",
            "script": "ws.write_text('atomic_ok.txt', 'committed\\n')\nws.emit('ok', True)\n",
        },
    )
    assert res["isError"] is False, text_of(res)
    payload = json.loads(text_of(res))
    assert payload["ok"] is True
    assert payload["transaction"]["status"] == "committed"
    assert (mcp.workspace / "atomic_ok.txt").read_text(encoding="utf-8") == "committed\n"
    assert len(finish_calls) == 1
    rollback_flag, finish_thread_id = finish_calls[0]
    assert rollback_flag is False
    assert finish_thread_id != loop_thread_id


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


async def test_tier3_stdout_and_stderr_offloaded_with_low_event_loop_lag(
    mcp: McpEnv,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runs_dir = mcp.deps.settings.data_dir.parent / ".runtime" / "codemode_runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    for idx in range(110):
        d = runs_dir / f"existing_run_{idx:03d}"
        d.mkdir(exist_ok=True)
        (d / "stdout.log").write_text("seed\n", encoding="utf-8")

    loop_thread_id = threading.get_ident()
    guard_threads: list[tuple[str, int]] = []
    real_guard_output = tools_codemode_mod.guard_output

    def spy_guard_output(*args: Any, **kwargs: Any) -> Any:
        guard_threads.append((str(kwargs.get("filename", "")), threading.get_ident()))
        return real_guard_output(*args, **kwargs)

    monkeypatch.setattr(tools_codemode_mod, "guard_output", spy_guard_output)

    # Run a real guest script that emits Tier 3 stdout, and attach Tier 3 stderr
    # to the returned RunResult so both stdout and stderr Tier 3 guard paths run.
    real_runner_run = IsolatedRunner.run
    tier3_stderr = "\n".join(
        f"STDERR ERROR line {i}: " + ("e" * 70) if i % 250 == 0 else f"stderr trace {i}: " + ("s" * 70)
        for i in range(4000)
    )

    async def runner_with_tier3_stderr(self: IsolatedRunner, *args: Any, **kwargs: Any) -> RunResult:
        res = await real_runner_run(self, *args, **kwargs)
        res.stderr = tier3_stderr
        return res

    monkeypatch.setattr(IsolatedRunner, "run", runner_with_tier3_stderr)

    script = (
        "lines = [\n"
        "    f'ERROR line {i}: ' + ('x' * 70) if i % 500 == 0 else f'INFO line {i}: ' + ('y' * 70)\n"
        "    for i in range(4000)\n"
        "]\n"
        "print('\\n'.join(lines))\n"
        "ws.emit('generated', len(lines))\n"
    )

    tick_interval = 0.005
    max_lag_ms = 0.0
    ticks = 0
    stop_ticker = asyncio.Event()

    async def ticker() -> None:
        nonlocal max_lag_ms, ticks
        prev = time.perf_counter()
        while not stop_ticker.is_set():
            await asyncio.sleep(tick_interval)
            now = time.perf_counter()
            lag_ms = max(0.0, (now - prev - tick_interval) * 1000.0)
            if lag_ms > max_lag_ms:
                max_lag_ms = lag_ms
            ticks += 1
            prev = now

    ticker_task = asyncio.create_task(ticker())
    try:
        res = await call_tool(
            mcp,
            "run_readonly_workspace_script",
            {
                "workspace_root": str(mcp.workspace),
                "intent_summary": "验证 Tier 3 stdout/stderr 后台线程卸载与事件循环低延迟",
                "max_output_chars": 2000,
                "script": script,
            },
        )
    finally:
        stop_ticker.set()
        await ticker_task

    assert res["isError"] is False, text_of(res)
    payload = json.loads(text_of(res))
    assert payload["ok"] is True
    assert payload["stdout_tier"] == 3
    assert payload["error_line_count"] == 8
    assert payload["log_ref"] is not None
    assert payload["stderr_log_ref"] is not None
    assert Path(payload["log_ref"]).exists()
    assert Path(payload["stderr_log_ref"]).exists()
    assert payload["emitted"] == {"generated": 4000}

    assert [name for name, _tid in guard_threads] == ["stdout.log", "stderr.log"]
    assert all(tid != loop_thread_id for _name, tid in guard_threads)
    assert ticks >= 3
    assert max_lag_ms < 120.0, f"Event loop stalled for {max_lag_ms:.2f} ms"


async def test_run_git_readonly_strips_sensitive_env_and_passes_hardening_flags(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    import asyncio

    from src.codemode import bridge as bridge_mod
    from src.mcp_server.proc import _SENSITIVE_ENV_KEYS

    for key in _SENSITIVE_ENV_KEYS:
        monkeypatch.setenv(key, f"dummy-{key.lower()}")

    captured_calls: list[tuple[list[str], dict[str, Any]]] = []

    class _FakeTransport:
        def __init__(self) -> None:
            self.closed = False

        def close(self) -> None:
            self.closed = True

    class _FakeProc:
        pid = 12345

        def __init__(self, stdout: bytes, returncode: int = 0) -> None:
            self.returncode = returncode
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_data(stdout)
            self.stdout.feed_eof()
            self.stderr = asyncio.StreamReader()
            self.stderr.feed_eof()
            self._transport = _FakeTransport()

        async def wait(self) -> int:
            return self.returncode

    cfg_proc = _FakeProc(b"filter.probe.clean\ndiff.probe.textconv\n", returncode=0)
    status_proc = _FakeProc(b"## master\n", returncode=0)

    async def _fake_create_subprocess_exec(*cmd: str, **kwargs: Any) -> _FakeProc:
        captured_calls.append((list(cmd), kwargs))
        if len(captured_calls) == 1:
            return cfg_proc
        return status_proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_create_subprocess_exec)
    monkeypatch.setattr(bridge_mod, "attach_cleanup_job", lambda _pid: None)

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")
    rc, out, err, truncated = await bridge._run_git_readonly(["status", "--porcelain=v1", "-b"])
    assert rc == 0
    assert out == "## master\n"
    assert err == ""
    assert truncated is False
    assert len(captured_calls) == 2
    assert cfg_proc._transport.closed is True
    assert status_proc._transport.closed is True

    cfg_cmd, cfg_kwargs = captured_calls[0]
    assert cfg_cmd == [
        "git",
        "--no-pager",
        "config",
        "--includes",
        "--name-only",
        "--get-regexp",
        r"^(filter|diff)\.",
    ]

    cmd, kwargs = captured_calls[1]
    assert cmd == [
        "git",
        "--no-pager",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "diff.external=",
        "-c",
        "core.pager=cat",
        "-c",
        "core.sshCommand=",
        "-c",
        f"core.hooksPath={os.devnull}",
        "-c",
        f"core.attributesFile={os.devnull}",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "filter.probe.clean=",
        "-c",
        "diff.probe.textconv=",
        "-c",
        "filter.probe.required=false",
        "status",
        "--porcelain=v1",
        "-b",
    ]

    for call_kwargs in (cfg_kwargs, kwargs):
        env = call_kwargs["env"]
        assert isinstance(env, dict)
        assert env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert env["GIT_CONFIG_GLOBAL"] == os.devnull
        assert env["GIT_TERMINAL_PROMPT"] == "0"
        upper_keys = {k.upper() for k in env}
        for key in _SENSITIVE_ENV_KEYS:
            assert key not in upper_keys, f"{key} leaked into git subprocess env"


# ---------------------------------------------------------------------------
# 6. Streamed sliced read_text parity, edge cases, and early stop
# ---------------------------------------------------------------------------


async def test_bridge_read_text_sliced_line_endings_encodings_and_ranges(mcp: McpEnv) -> None:  # noqa: F811
    from src.codemode import bridge as bridge_mod

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")

    # 1. LF, CRLF, lone CR, and mixed line endings match full-file splitlines() parity
    for name, raw in [
        ("lf.txt", b"a\nb\nc\nd\n"),
        ("lf_no_trail.txt", b"a\nb\nc\nd"),
        ("crlf.txt", b"a\r\nb\r\nc\r\nd\r\n"),
        ("lone_cr.txt", b"a\rb\rc\rd\r"),
        ("mixed.txt", b"a\r\nb\nc\rd\n\n"),
    ]:
        (mcp.workspace / name).write_bytes(raw)
        full = await bridge.dispatch("ws.read_text", {"path": name})
        lines = full.splitlines()
        for start, end in [(1, 1), (1, 2), (2, 3), (3, 10), (2, None), (None, 2), (0, 2), (99, 100)]:
            params: dict[str, Any] = {"path": name}
            if start is not None:
                params["start_line"] = start
            if end is not None:
                params["end_line"] = end
            got = await bridge.dispatch("ws.read_text", params)
            s = max(1, start) if start is not None else 1
            e = min(len(lines), end) if end is not None else len(lines)
            expected = "" if s > len(lines) else "\n".join(lines[s - 1 : e])
            assert got == expected, f"{name} [{start}:{end}] mismatch: {got!r} != {expected!r}"

    # 2. Cross-chunk CRLF boundary (\r at 64 KiB boundary, \n at start of next chunk)
    chunk_sz = bridge_mod._READ_CHUNK_BYTES
    first_line = "A" * (chunk_sz - 1)
    (mcp.workspace / "crlf_boundary.txt").write_bytes(
        first_line.encode("utf-8") + b"\r\nsecond\r\nthird\r\n"
    )
    assert await bridge.dispatch("ws.read_text", {"path": "crlf_boundary.txt", "start_line": 1, "end_line": 1}) == first_line
    assert await bridge.dispatch("ws.read_text", {"path": "crlf_boundary.txt", "start_line": 1, "end_line": 2}) == f"{first_line}\nsecond"
    assert await bridge.dispatch("ws.read_text", {"path": "crlf_boundary.txt", "start_line": 2, "end_line": 3}) == "second\nthird"
    assert await bridge.dispatch("ws.read_text", {"path": "crlf_boundary.txt", "start_line": 2}) == "second\nthird"

    # Cross-chunk CRLF as final line break: start_line=2 must see EOF and return ""
    (mcp.workspace / "crlf_eof_boundary.txt").write_bytes(first_line.encode("utf-8") + b"\r\n")
    assert await bridge.dispatch("ws.read_text", {"path": "crlf_eof_boundary.txt", "start_line": 2, "end_line": 3}) == ""
    assert await bridge.dispatch("ws.read_text", {"path": "crlf_eof_boundary.txt", "start_line": 2, "end_line": 1}) == ""

    # 3. Empty file & 3-byte UTF-8 BOM-only file
    (mcp.workspace / "empty.txt").write_bytes(b"")
    assert await bridge.dispatch("ws.read_text", {"path": "empty.txt", "start_line": 1, "end_line": 5}) == ""
    assert await bridge.dispatch("ws.read_text", {"path": "empty.txt", "start_line": 1, "end_line": 0}) == ""

    (mcp.workspace / "bom_only.txt").write_bytes(b"\xef\xbb\xbf")
    assert await bridge.dispatch("ws.read_text", {"path": "bom_only.txt"}) == ""
    assert await bridge.dispatch("ws.read_text", {"path": "bom_only.txt", "start_line": 1, "end_line": 1}) == ""
    assert await bridge.dispatch("ws.read_text", {"path": "bom_only.txt", "start_line": 1, "end_line": 0}) == ""

    # UTF-8 BOM stripped only when start_line == 1; in-body BOM preserved on later lines
    (mcp.workspace / "bom.txt").write_bytes(b"\xef\xbb\xbfhello\n\xef\xbb\xbfworld\n")
    assert await bridge.dispatch("ws.read_text", {"path": "bom.txt", "start_line": 1, "end_line": 1}) == "hello"
    assert await bridge.dispatch("ws.read_text", {"path": "bom.txt", "start_line": 2, "end_line": 2}) == "\ufeffworld"

    # 4. GBK encoding fallback
    (mcp.workspace / "gbk.txt").write_bytes("第一行\n第二行\n第三行\n".encode("gbk"))
    assert await bridge.dispatch("ws.read_text", {"path": "gbk.txt", "start_line": 1, "end_line": 2}) == "第一行\n第二行"
    assert await bridge.dispatch("ws.read_text", {"path": "gbk.txt", "start_line": 2, "end_line": 3}) == "第二行\n第三行"

    # 5. end_line < start_line raises when file has >= start lines, returns "" when < start lines
    with pytest.raises(ValueError, match="end_line 必须大于等于 start_line"):
        await bridge.dispatch("ws.read_text", {"path": "lf.txt", "start_line": 3, "end_line": 2})
    with pytest.raises(ValueError, match="end_line 必须大于等于 start_line"):
        await bridge.dispatch("ws.read_text", {"path": "lf.txt", "start_line": 1, "end_line": 0})
    assert await bridge.dispatch("ws.read_text", {"path": "lf.txt", "start_line": 10, "end_line": 2}) == ""

    # 6. Binary NUL rejection in header / streamed chunks and size limit check before opening
    (mcp.workspace / "header.bin").write_bytes(b"line1\n\x00binary\nline3\n")
    with pytest.raises(ValueError, match="NUL"):
        await bridge.dispatch("ws.read_text", {"path": "header.bin", "start_line": 1, "end_line": 1})

    (mcp.workspace / "too_big.txt").write_bytes(b"x\n" * 1024)
    with pytest.raises(ValueError, match="超过读取上限"):
        await bridge.dispatch("ws.read_text", {"path": "too_big.txt", "start_line": 1, "end_line": 5, "max_bytes": 1024})


async def test_bridge_read_text_sliced_early_stop_read_count(mcp: McpEnv, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    from src.codemode import bridge as bridge_mod

    # Build a ~300 KiB file (~5 chunks of 64 KiB)
    big_file = mcp.workspace / "big.txt"
    total_lines = 6000
    line_template = "line_{idx:05d}_" + ("x" * 40)
    big_file.write_text(
        "\n".join(line_template.format(idx=i) for i in range(1, total_lines + 1)) + "\n",
        encoding="utf-8",
    )

    read_calls = 0
    bytes_read = 0
    real_open = Path.open

    class CountingReader:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def read(self, size: int = -1) -> bytes:
            nonlocal read_calls, bytes_read
            data = self._inner.read(size)
            read_calls += 1
            bytes_read += len(data)
            return data

        def __enter__(self) -> CountingReader:
            self._inner.__enter__()
            return self

        def __exit__(self, *exc: Any) -> Any:
            return self._inner.__exit__(*exc)

    def spy_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        handle = real_open(self, mode, *args, **kwargs)
        if self == big_file and "b" in mode:
            return CountingReader(handle)
        return handle

    decoded_sizes: list[int] = []
    real_decode = bridge_mod._decode_text

    def spy_decode(raw: bytes, encodings: tuple[str, ...] = ("utf-8-sig", "utf-8", "gbk")) -> str:
        decoded_sizes.append(len(raw))
        return real_decode(raw, encodings)

    monkeypatch.setattr(Path, "open", spy_open)
    monkeypatch.setattr(bridge_mod, "_decode_text", spy_decode)

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")

    # Lines 1..50 fit in the first 64 KiB chunk -> must stop after 1 read call
    head = await bridge.dispatch("ws.read_text", {"path": "big.txt", "start_line": 1, "end_line": 50})
    head_lines = head.splitlines()
    assert len(head_lines) == 50
    assert head_lines[0] == line_template.format(idx=1)
    assert head_lines[-1] == line_template.format(idx=50)
    assert read_calls == 1
    assert bytes_read == bridge_mod._READ_CHUNK_BYTES
    assert decoded_sizes[-1] < 4096

    # Mid-file slice stops before reading the tail of the file
    read_calls = 0
    bytes_read = 0
    mid = await bridge.dispatch("ws.read_text", {"path": "big.txt", "start_line": 2000, "end_line": 2002})
    assert mid.splitlines() == [
        line_template.format(idx=2000),
        line_template.format(idx=2001),
        line_template.format(idx=2002),
    ]
    assert read_calls == 2
    assert bytes_read < big_file.stat().st_size
    assert decoded_sizes[-1] < 512


@pytest.mark.parametrize("budget", [None, "MAX_SEARCH_TOTAL_BYTES", "MAX_SEARCH_FILE_BYTES"])
async def test_bridge_grep_uses_opened_size_for_growing_file(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch, budget: str | None,  # noqa: F811
) -> None:
    from src.codemode import bridge as bridge_mod

    path = mcp.workspace / "status.log"
    size = bridge_mod._READ_CHUNK_BYTES
    path.write_bytes(b"earlier" + b"x" * (size - 8) + b"\n")
    if budget:
        monkeypatch.setattr(bridge_mod, budget, size + 1)
    opened = Path.open
    appended = False

    def append_before_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        nonlocal appended
        if self == path and mode == "rb" and not appended:
            with opened(path, "ab") as writer:
                writer.write(b"appended\n")
            appended = True
        return opened(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", append_before_open)
    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")
    query = "earlier" if budget else "appended"
    hits = await bridge.dispatch("ws.grep", {"path": path.name, "pattern": query})
    assert appended
    if budget:
        assert hits == []  # Do not match against a partial file.
    else:
        assert hits == [{"path": path.name, "line": 2, "text": "appended"}]


async def test_bridge_grep_probes_64kib_and_defers_budget_accounting(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    from src.codemode import bridge as bridge_mod

    root = mcp.workspace / "mixed_grep"
    root.mkdir(parents=True, exist_ok=True)

    # 35 binary files * 1.9 MiB = 66.5 MiB (> 64 MiB MAX_SEARCH_TOTAL_BYTES), sorted before text files.
    bin_size = 1900 * 1024
    bin_payload = b"\x00" + (b"B" * (bin_size - 32)) + b"GREP_TOKEN_BIN" + (b"B" * 17)
    bin_paths: set[Path] = set()
    for idx in range(35):
        p = root / f"a_bin_{idx:02d}.bin"
        p.write_bytes(bin_payload)
        bin_paths.add(p)

    empty_file = root / "z_empty.txt"
    empty_file.write_bytes(b"")
    small_files: list[Path] = []
    for idx in range(5):
        p = root / f"z_small_{idx:02d}.txt"
        p.write_text(f"header\nGREP_TOKEN_{idx}\n", encoding="utf-8")
        small_files.append(p)
    large_text = root / "z_large.txt"
    large_text.write_text(("y" * 70_000) + "\nGREP_TOKEN_LARGE\n", encoding="utf-8")

    bytes_read_by_path: dict[Path, int] = {}
    read_calls_by_path: dict[Path, int] = {}
    real_open = Path.open

    class CountingReader:
        def __init__(self, path: Path, inner: Any) -> None:
            self._path = path
            self._inner = inner

        def fileno(self) -> int:
            return self._inner.fileno()

        def read(self, size: int = -1) -> bytes:
            data = self._inner.read(size)
            read_calls_by_path[self._path] = read_calls_by_path.get(self._path, 0) + 1
            bytes_read_by_path[self._path] = bytes_read_by_path.get(self._path, 0) + len(data)
            return data

        def __enter__(self) -> CountingReader:
            self._inner.__enter__()
            return self

        def __exit__(self, *exc: Any) -> Any:
            return self._inner.__exit__(*exc)

    def spy_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        handle = real_open(self, mode, *args, **kwargs)
        if "b" in mode and self.parent == root:
            return CountingReader(self, handle)
        return handle

    monkeypatch.setattr(Path, "open", spy_open)

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")
    hits = await bridge.dispatch("ws.grep", {"pattern": "GREP_TOKEN", "path": "mixed_grep"})
    matched_paths = sorted(h["path"] for h in hits)
    assert matched_paths == [
        "mixed_grep/z_large.txt",
        "mixed_grep/z_small_00.txt",
        "mixed_grep/z_small_01.txt",
        "mixed_grep/z_small_02.txt",
        "mixed_grep/z_small_03.txt",
        "mixed_grep/z_small_04.txt",
    ]
    for bp in bin_paths:
        assert read_calls_by_path[bp] == 1
        assert bytes_read_by_path[bp] == bridge_mod._READ_CHUNK_BYTES
    assert read_calls_by_path[empty_file] == 1
    for sp in small_files:
        assert read_calls_by_path[sp] == 1
    assert read_calls_by_path[large_text] == 2

    # Deferred scanned_files accounting: binaries must not consume MAX_SEARCH_FILES budget.
    monkeypatch.setattr(bridge_mod, "MAX_SEARCH_FILES", 2)
    capped_hits = await bridge.dispatch("ws.grep", {"pattern": "GREP_TOKEN", "path": "mixed_grep"})
    # z_empty.txt (1st non-binary) + z_large.txt (2nd non-binary in alphabetical order)
    assert [h["path"] for h in capped_hits] == ["mixed_grep/z_large.txt"]


async def test_bridge_grep_single_pass_parity_with_splitlines(mcp: McpEnv) -> None:  # noqa: F811
    from src.codemode.bridge import WorkspaceBridge
    from src.mcp_server.tools_fs import compile_safe_regex

    root = mcp.workspace / "grep_parity"
    root.mkdir(parents=True, exist_ok=True)
    files: dict[str, bytes] = {
        "01_lf.txt": b"alpha beta\nfoo foo foo\na\nb\na b\n" + (b"y" * 340) + b" tail\n",
        "02_lf_notrail.txt": b"first\nsecond_end",
        "03_crlf.txt": b"header\r\nfoo\r\nstart_tok mid end_tok\r\na\r\na b\r\n",
        "04_bare_cr.txt": b"cr_one\rcr_two end_tok\rcr_three",
        "05_unicode_casefold.txt": "prefix \u0130stanbul\nsecond \u0130 token\n".encode("utf-8"),
        "06_empty.txt": b"",
        "07_only_lf.txt": b"\n\n",
    }
    for name, raw in files.items():
        (root / name).write_bytes(raw)

    def oracle(pattern: str, *, is_regex: bool, max_results: int = 200) -> list[dict[str, object]]:
        line_pat = compile_safe_regex(pattern) if is_regex else None
        needle = pattern.lower()
        expected: list[dict[str, object]] = []
        for name in sorted(files, key=str.lower):
            text = files[name].decode("utf-8")
            for lineno, line in enumerate(text.splitlines(), 1):
                hit = (
                    line_pat.search(line) is not None
                    if line_pat is not None
                    else needle in line.lower()
                )
                if hit:
                    expected.append({"path": f"grep_parity/{name}", "line": lineno, "text": line[:300]})
                    if len(expected) >= max_results:
                        return expected
        return expected

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")
    cases: list[tuple[str, bool, int]] = [
        ("foo", False, 200),
        ("tail", False, 200),
        ("second_end", False, 200),
        ("end_tok", False, 200),
        ("token", False, 200),
        ("i\u0307stanbul", False, 200),
        ("alpha\nfoo", False, 200),
        ("cr_one\rcr_two", False, 200),
        (r"end_tok$", True, 200),
        (r"^start_tok", True, 200),
        (r"\Afoo", True, 200),
        (r"second_end\Z", True, 200),
        (r"(?-m:^foo$)", True, 200),
        (r"a\s+b", True, 200),
        (r"a[\s\S]*b", True, 200),
        (r"foo.", True, 200),
        (r"^", True, 200),
        (r"$", True, 200),
        (r"^$", True, 200),
        (r"a*", True, 200),
        ("foo", False, 1),
        (r"^", True, 3),
    ]

    for pattern, is_regex, max_results in cases:
        got = await bridge.dispatch(
            "ws.grep",
            {"pattern": pattern, "path": "grep_parity", "is_regex": is_regex, "max_results": max_results},
        )
        exp = oracle(pattern, is_regex=is_regex, max_results=max_results)
        assert got == exp, f"Mismatch for pattern={pattern!r} is_regex={is_regex} max_results={max_results}"


async def test_bridge_grep_bytes_prefilter_parity_gbk_u0130_crlf_bare_cr_and_newlines(
    mcp: McpEnv,  # noqa: F811
) -> None:
    from src.codemode import bridge as bridge_mod
    from src.mcp_server.tools_fs import compile_safe_regex

    root = mcp.workspace / "grep_bytes_prefilter_parity"
    root.mkdir(parents=True, exist_ok=True)

    utf8_chunk_boundary = (
        (b"a" * (bridge_mod._READ_CHUNK_BYTES - 1))
        + "中".encode("utf-8")
        + "\n普通文本行\n".encode("utf-8")
    )
    files: dict[str, bytes] = {
        "01_utf8_chunk_boundary.txt": utf8_chunk_boundary,
        "02_utf8_crlf.txt": b"header\r\nfoo\r\nstart_tok mid end_tok\r\nonly_hit\r\n",
        "03_gbk.txt": "标题: 你好世界\nASCII_GBK_TOKEN line\n中文关键词 匹配\n".encode("gbk"),
        "04_gbk_bare_cr.txt": "首行\r中文次行 end_tok\r末行".encode("gbk"),
        "05_u0130.txt": "prefix \u0130stanbul\nsecond \u0130 token\n".encode("utf-8"),
        "06_bare_cr.txt": b"cr_one\rcr_two end_tok\rcr_three",
        "07_invalid_no_nul.bin": b"\xff\xfe\xfd\x80\x81ASCII_GBK_TOKEN\xff\xfe",
    }
    for name, raw in files.items():
        (root / name).write_bytes(raw)

    def oracle(pattern: str, *, is_regex: bool) -> list[dict[str, object]]:
        line_pat = compile_safe_regex(pattern) if is_regex else None
        needle = pattern.lower()
        expected: list[dict[str, object]] = []
        for name in sorted(files, key=str.lower):
            raw = files[name]
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                text = raw.decode("gbk", errors="ignore")
            for lineno, line in enumerate(text.splitlines(), 1):
                hit = (
                    line_pat.search(line) is not None
                    if line_pat is not None
                    else needle in line.lower()
                )
                if hit:
                    expected.append(
                        {"path": f"grep_bytes_prefilter_parity/{name}", "line": lineno, "text": line[:300]}
                    )
        return expected

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")
    cases: list[tuple[str, bool]] = [
        ("definitely_missing_token", False),
        (r"definitely_missing_\d+", True),
        ("普通文本行", False),
        ("ascii_gbk_token", False),
        ("中文关键词", False),
        (r"中文关键.", True),
        ("中文次行", False),
        (r"^中文次行", True),
        ("i\u0307stanbul", False),
        ("\u0307", False),
        ("i\u0307", False),
        ("istanbul", False),
        (r"end_tok$", True),
        (r"^foo$", True),
        (r"only_hit$", True),
        (r"$", True),
        (r"^cr_two", True),
        (r"cr_one$", True),
        ("cr_two", False),
        ("header\nfoo", False),
        ("header\r\nfoo", False),
        ("cr_one\rcr_two", False),
    ]

    for pattern, is_regex in cases:
        got = await bridge.dispatch(
            "ws.grep",
            {"pattern": pattern, "path": "grep_bytes_prefilter_parity", "is_regex": is_regex},
        )
        exp = oracle(pattern, is_regex=is_regex)
        assert got == exp, f"Mismatch for pattern={pattern!r} is_regex={is_regex}"


async def test_bridge_grep_bytes_prefilter_skips_decode_and_lower_on_non_matching_files(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch,  # noqa: F811
) -> None:
    from src.codemode import bridge as bridge_mod

    root = mcp.workspace / "grep_bytes_prefilter_fastpath"
    root.mkdir(parents=True, exist_ok=True)

    (root / "01_ascii_miss.txt").write_bytes(b"pure ascii content without match\r\n" * 100)
    (root / "02_utf8_large_miss.txt").write_text("混合 UTF-8 文本 αβγ\n" * 4000, encoding="utf-8")
    (root / "03_utf8_hit.txt").write_text("普通行\nONLY_HERE_TARGET_TOKEN 中文\n", encoding="utf-8")

    decode_calls = 0
    lower_calls = 0
    open_calls = 0
    real_decode = bridge_mod._decode_grep_bytes
    real_open = Path.open

    class TrackedStr(str):
        def lower(self) -> str:
            nonlocal lower_calls
            lower_calls += 1
            return super().lower()

    def spy_decode(raw: bytes) -> str:
        nonlocal decode_calls
        decode_calls += 1
        return TrackedStr(real_decode(raw))

    def spy_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        nonlocal open_calls
        if "b" in mode and self.parent == root:
            open_calls += 1
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(bridge_mod, "_decode_grep_bytes", spy_decode)
    monkeypatch.setattr(Path, "open", spy_open)

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")

    # Non-matching literal query skips string decode and text.lower() on all UTF-8 files.
    hits_lit_miss = await bridge.dispatch(
        "ws.grep", {"pattern": "NO_SUCH_LITERAL_TOKEN", "path": "grep_bytes_prefilter_fastpath", "is_regex": False}
    )
    assert hits_lit_miss == []
    assert decode_calls == 0
    assert lower_calls == 0

    # Non-matching regex query skips string decode on all UTF-8 files.
    hits_re_miss = await bridge.dispatch(
        "ws.grep", {"pattern": r"NO_SUCH_REGEX_\d+", "path": "grep_bytes_prefilter_fastpath", "is_regex": True}
    )
    assert hits_re_miss == []
    assert decode_calls == 0
    assert lower_calls == 0

    # Line-break literal queries return immediately without opening or decoding any files.
    open_calls = 0
    for nl_query in ("line_a\nline_b", "line_a\rline_b"):
        hits_nl = await bridge.dispatch(
            "ws.grep", {"pattern": nl_query, "path": "grep_bytes_prefilter_fastpath", "is_regex": False}
        )
        assert hits_nl == []
    assert open_calls == 0
    assert decode_calls == 0
    assert lower_calls == 0

    # Matching literal query decodes and lowercases only the single matching file.
    hits_lit = await bridge.dispatch(
        "ws.grep", {"pattern": "only_here_target_token", "path": "grep_bytes_prefilter_fastpath", "is_regex": False}
    )
    assert [(h["path"], h["line"]) for h in hits_lit] == [("grep_bytes_prefilter_fastpath/03_utf8_hit.txt", 2)]
    assert decode_calls == 1
    assert lower_calls == 1

    # Matching regex query decodes only the single matching file without calling text.lower().
    decode_calls = 0
    lower_calls = 0
    hits_re = await bridge.dispatch(
        "ws.grep", {"pattern": r"ONLY_HERE_TARGET_\w+", "path": "grep_bytes_prefilter_fastpath", "is_regex": True}
    )
    assert [(h["path"], h["line"]) for h in hits_re] == [("grep_bytes_prefilter_fastpath/03_utf8_hit.txt", 2)]
    assert decode_calls == 1
    assert lower_calls == 0


# ---------------------------------------------------------------------------
# 7. Head-bounded git stream helper, large diff/status truncation, and cleanup
# ---------------------------------------------------------------------------


async def test_read_stream_head_bounded_drains_and_handles_utf8_boundaries() -> None:
    import asyncio

    from src.mcp_server.proc import decode_console, read_stream_head_bounded

    # None stream
    assert await read_stream_head_bounded(None, 64) == (b"", False)

    # Under limit
    r_under = asyncio.StreamReader()
    r_under.feed_data(b"hello")
    r_under.feed_eof()
    assert await read_stream_head_bounded(r_under, 10) == (b"hello", False)

    # Exact limit
    r_exact = asyncio.StreamReader()
    r_exact.feed_data(b"0123456789")
    r_exact.feed_eof()
    assert await read_stream_head_bounded(r_exact, 10) == (b"0123456789", False)

    # Over limit across multiple chunks: drains all data while keeping only head
    r_over = asyncio.StreamReader()
    for _ in range(16):
        r_over.feed_data(b"A" * 4096)
    r_over.feed_eof()
    data, truncated = await read_stream_head_bounded(r_over, 1024)
    assert truncated is True
    assert data == b"A" * 1024
    assert r_over.at_eof()

    # Zero cap still drains stream and marks truncated if any byte was present
    r_zero = asyncio.StreamReader()
    r_zero.feed_data(b"xyz")
    r_zero.feed_eof()
    assert await read_stream_head_bounded(r_zero, 0) == (b"", True)
    assert r_zero.at_eof()

    # Truncated multi-byte UTF-8 sequence at buffer tail decodes cleanly without mojibake
    utf8_raw = "你好世界".encode("utf-8")
    assert decode_console(utf8_raw[:-1], truncated=True) == "你好世"
    assert decode_console(utf8_raw[:-2], truncated=True) == "你好世"


async def test_op_git_diff_large_diff_truncation_parity_and_bounded_memory(mcp: McpEnv) -> None:  # noqa: F811
    import tracemalloc

    from src.codemode.bridge import MAX_GIT_DIFF_CHARS

    subprocess.run(["git", "init"], cwd=str(mcp.workspace), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(mcp.workspace), check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(mcp.workspace), check=True)

    target = mcp.workspace / "large.txt"
    target.write_text("seed\n", encoding="utf-8", newline="\n")
    subprocess.run(["git", "add", "large.txt"], cwd=str(mcp.workspace), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(mcp.workspace), check=True, capture_output=True)

    # Generate a ~4 MiB working-tree diff (> 16x MAX_GIT_DIFF_CHARS)
    payload_line = ("0123456789abcdef" * 8) + "\n"
    target.write_text(payload_line * 32_768, encoding="utf-8", newline="\n")

    raw_env = dict(os.environ)
    raw_env["GIT_CONFIG_NOSYSTEM"] = "1"
    raw_env["GIT_TERMINAL_PROMPT"] = "0"
    raw_git = subprocess.run(
        ["git", "diff", "--no-ext-diff", "--no-textconv", "--", "large.txt"],
        cwd=str(mcp.workspace),
        env=raw_env,
        check=True,
        capture_output=True,
    )
    expected = raw_git.stdout.decode("utf-8")[:MAX_GIT_DIFF_CHARS] + "\n... [git diff 已截断]"

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")
    tracemalloc.start()
    try:
        diff_out = await bridge._op_git_diff({"path": "large.txt"})
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert diff_out == expected
    assert peak < 3 * 1024 * 1024, f"Peak Python memory {peak / (1024 * 1024):.2f} MiB exceeded 3 MiB"


async def test_run_git_readonly_nonzero_exit_and_timeout_cleanup(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    import asyncio

    from src.codemode import bridge as bridge_mod

    class _FakeTransport:
        def __init__(self) -> None:
            self.closed = False

        def close(self) -> None:
            self.closed = True

    class _FakeJob:
        def __init__(self, pid: int) -> None:
            self.pid = pid
            self.terminated: list[int] = []
            self.closed = False

        def terminate(self, exit_code: int = 1) -> None:
            self.terminated.append(exit_code)

        def close(self) -> None:
            self.closed = True

    jobs: list[_FakeJob] = []

    def _fake_attach_job(pid: int) -> _FakeJob:
        job = _FakeJob(pid)
        jobs.append(job)
        return job

    monkeypatch.setattr(bridge_mod, "attach_cleanup_job", _fake_attach_job)

    # 1. Non-zero exit with over-cap stdout must drain to completion, preserve rc/stderr, and close transport.
    class _NonZeroProc:
        pid = 22222
        returncode = 128

        def __init__(self) -> None:
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_data(b"X" * 4096)
            self.stdout.feed_eof()
            self.stderr = asyncio.StreamReader()
            self.stderr.feed_data(b"fatal: bad revision\n")
            self.stderr.feed_eof()
            self._transport = _FakeTransport()
            self.waited = False

        async def wait(self) -> int:
            self.waited = True
            return self.returncode

    class _EmptyConfigProc:
        pid = 11111
        returncode = 1

        def __init__(self) -> None:
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_eof()
            self.stderr = asyncio.StreamReader()
            self.stderr.feed_eof()
            self._transport = _FakeTransport()

        async def wait(self) -> int:
            return self.returncode

    nz_proc = _NonZeroProc()
    cfg_procs: list[_EmptyConfigProc] = []

    async def _spawn_nz(*cmd: str, **_kwargs: Any) -> Any:
        if cmd[:3] == ("git", "--no-pager", "config"):
            proc = _EmptyConfigProc()
            cfg_procs.append(proc)
            return proc
        return nz_proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _spawn_nz)
    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")
    rc, out, err, truncated = await bridge._run_git_readonly(["diff"], max_stdout_bytes=128)
    assert rc == 128
    assert out == "X" * 128
    assert err == "fatal: bad revision\n"
    assert truncated is True
    assert nz_proc.waited is True
    assert nz_proc._transport.closed is True
    assert cfg_procs[0]._transport.closed is True
    assert len(jobs) == 2
    assert jobs[0].pid == 11111
    assert jobs[0].terminated == []
    assert jobs[0].closed is True
    assert jobs[1].pid == 22222
    assert jobs[1].terminated == []
    assert jobs[1].closed is True

    # 2. Timeout must terminate process tree, raise TimeoutError, and close transport in finally.
    terminated: list[Any] = []

    class _HangingProc:
        pid = 33333
        returncode: int | None = None

        def __init__(self) -> None:
            self.stdout = asyncio.StreamReader()  # never receives EOF
            self.stderr = asyncio.StreamReader()
            self._transport = _FakeTransport()

        async def wait(self) -> int:
            await asyncio.sleep(60)
            return 0

    hang_proc = _HangingProc()

    async def _spawn_hang(*cmd: str, **_kwargs: Any) -> Any:
        if cmd[:3] == ("git", "--no-pager", "config"):
            proc = _EmptyConfigProc()
            cfg_procs.append(proc)
            return proc
        return hang_proc

    async def _fake_terminate(proc: Any) -> None:
        terminated.append(proc)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _spawn_hang)
    monkeypatch.setattr(bridge_mod, "terminate_process_tree", _fake_terminate)
    monkeypatch.setattr(bridge_mod, "DEFAULT_GIT_TIMEOUT_SEC", 0.05)

    with pytest.raises(TimeoutError, match="git 只读命令执行超时"):
        await bridge._run_git_readonly(["status"])

    assert terminated == [hang_proc]
    assert hang_proc._transport.closed is True
    assert cfg_procs[1]._transport.closed is True
    assert len(jobs) == 4
    assert jobs[2].pid == 11111
    assert jobs[2].terminated == []
    assert jobs[2].closed is True
    assert jobs[3].pid == 33333
    assert jobs[3].terminated == [1]
    assert jobs[3].closed is True


async def test_op_git_status_truncation_drops_partial_trailing_line(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    import asyncio

    from src.codemode import bridge as bridge_mod

    class _FakeTransport:
        def close(self) -> None:
            pass

    raw_status = b"## master\n M alpha.py\n M beta.py\n?? gamma_very_long_name.py\n"

    class _TruncStatusProc:
        pid = 44444
        returncode = 0

        def __init__(self) -> None:
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_data(raw_status)
            self.stdout.feed_eof()
            self.stderr = asyncio.StreamReader()
            self.stderr.feed_eof()
            self._transport = _FakeTransport()

        async def wait(self) -> int:
            return self.returncode

    class _EmptyConfigProc:
        pid = 44443
        returncode = 1

        def __init__(self) -> None:
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_eof()
            self.stderr = asyncio.StreamReader()
            self.stderr.feed_eof()
            self._transport = _FakeTransport()

        async def wait(self) -> int:
            return self.returncode

    async def _spawn_status(*cmd: str, **_kwargs: Any) -> Any:
        if cmd[:3] == ("git", "--no-pager", "config"):
            return _EmptyConfigProc()
        return _TruncStatusProc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _spawn_status)
    monkeypatch.setattr(bridge_mod, "attach_cleanup_job", lambda _pid: None)
    # Cut mid-way through "?? gamma_very_long_name.py\n"
    monkeypatch.setattr(bridge_mod, "MAX_GIT_STATUS_BYTES", len(b"## master\n M alpha.py\n M beta.py\n?? gam"))

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")
    result = await bridge._op_git_status()
    assert result["branch"] == "master"
    assert result["clean"] is False
    assert result["truncated"] is True
    assert result["entries"] == [
        {"status": " M", "path": "alpha.py"},
        {"status": " M", "path": "beta.py"},
    ]
    assert "gam" not in result["raw"]


async def test_git_readonly_config_overrides_bounded_read_truncation_and_timeout_cleanup(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch  # noqa: F811
) -> None:
    import asyncio

    from src.codemode import bridge as bridge_mod

    class _FakeTransport:
        def __init__(self) -> None:
            self.closed = False

        def close(self) -> None:
            self.closed = True

    class _FakeJob:
        def __init__(self, pid: int) -> None:
            self.pid = pid
            self.terminated: list[int] = []
            self.closed = False

        def terminate(self, exit_code: int = 1) -> None:
            self.terminated.append(exit_code)

        def close(self) -> None:
            self.closed = True

    jobs: list[_FakeJob] = []

    def _fake_attach_job(pid: int) -> _FakeJob:
        job = _FakeJob(pid)
        jobs.append(job)
        return job

    monkeypatch.setattr(bridge_mod, "attach_cleanup_job", _fake_attach_job)
    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_only")

    # 1. Truncated git config output must fail closed rather than partially neutralizing filters.
    class _OverCapConfigProc:
        pid = 55551
        returncode = 0

        def __init__(self) -> None:
            self.stdout = asyncio.StreamReader()
            self.stdout.feed_data(b"filter.a.clean\n" * 64)
            self.stdout.feed_eof()
            self.stderr = asyncio.StreamReader()
            self.stderr.feed_eof()
            self._transport = _FakeTransport()

        async def wait(self) -> int:
            return self.returncode

    overcap_proc = _OverCapConfigProc()

    async def _spawn_overcap(*_cmd: str, **_kwargs: Any) -> _OverCapConfigProc:
        return overcap_proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _spawn_overcap)
    monkeypatch.setattr(bridge_mod, "MAX_GIT_CONFIG_BYTES", 32)

    with pytest.raises(RuntimeError, match="git config 枚举输出过长"):
        await bridge._git_readonly_config_overrides({})

    assert overcap_proc._transport.closed is True
    assert len(jobs) == 1
    assert jobs[0].pid == 55551
    assert jobs[0].terminated == []
    assert jobs[0].closed is True

    # 2. Timeout during git config enumeration must terminate job + process tree and close transport.
    terminated: list[Any] = []

    class _HangingConfigProc:
        pid = 55552
        returncode: int | None = None

        def __init__(self) -> None:
            self.stdout = asyncio.StreamReader()
            self.stderr = asyncio.StreamReader()
            self._transport = _FakeTransport()

        async def wait(self) -> int:
            await asyncio.sleep(60)
            return 0

    hang_proc = _HangingConfigProc()

    async def _spawn_hang(*_cmd: str, **_kwargs: Any) -> _HangingConfigProc:
        return hang_proc

    async def _fake_terminate(proc: Any) -> None:
        terminated.append(proc)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _spawn_hang)
    monkeypatch.setattr(bridge_mod, "terminate_process_tree", _fake_terminate)
    monkeypatch.setattr(bridge_mod, "DEFAULT_GIT_TIMEOUT_SEC", 0.05)

    with pytest.raises(TimeoutError, match="git config 枚举超时"):
        await bridge._git_readonly_config_overrides({})

    assert terminated == [hang_proc]
    assert hang_proc._transport.closed is True
    assert len(jobs) == 2
    assert jobs[1].pid == 55552
    assert jobs[1].terminated == [1]
    assert jobs[1].closed is True



