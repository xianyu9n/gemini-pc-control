"""Issue #8: real MCP entry points plus host-only deterministic error paths."""
# ruff: noqa: F811
from __future__ import annotations

import asyncio
import json
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from src.codemode import scratch
from src.codemode.bridge import WorkspaceBridge
from src.codemode.checks import _authorize, _checked_targets
from src.codemode.patches import MAX_HUNKS, replace_hunks, replace_hunks_with_spans, unified_diff_from_spans
from src.codemode.runner import IsolatedRunner, RunnerConfig
from src.codemode.scratch import ScratchSession
from src.mcp_server import tools_codemode
from tests.test_tools import McpEnv, call_tool, mcp, text_of  # noqa: F401


def _lease(mcp: McpEnv, *, caps=("workspace_script",), prefixes=(), client="pytest-client"):
    return mcp.deps.approvals.grant_scoped_lease(
        minutes=5, workspaces=[str(mcp.workspace)], client_id=client,
        capabilities=caps, command_prefixes=prefixes,
    )


async def _write(mcp: McpEnv, script: str, *, lease=None, **kwargs: Any) -> dict:
    lease = lease or _lease(mcp)
    res = await call_tool(mcp, "run_workspace_script", {
        "workspace_root": str(mcp.workspace), "intent_summary": "local validation",
        "access_mode": "read_write", "lease_id": lease.lease_id, "script": script, **kwargs,
    })
    assert not res["isError"], text_of(res)
    return json.loads(text_of(res))


async def _read(mcp: McpEnv, script: str) -> dict:
    res = await call_tool(mcp, "run_readonly_workspace_script", {
        "workspace_root": str(mcp.workspace), "intent_summary": "inspect", "script": script,
    })
    assert not res["isError"], text_of(res)
    return json.loads(text_of(res))


async def test_atomic_mcp_rollback_is_reverse_and_byte_exact(mcp: McpEnv) -> None:
    target = mcp.workspace / "before.txt"
    original = b"\xef\xbb\xbfhello\r\nworld\r\n"
    target.write_bytes(original)
    out = await _write(mcp, """
ws.write_text("before.txt", "changed")
ws.write_text("generated/nested/new.txt", "example")
ws.apply_patch("before.txt", "changed", "again")
raise ValueError("abort")
""", atomic=True)
    assert not out["ok"] and out["transaction"]["status"] == "rolled_back"
    assert out["transaction"]["restored_ids"] == out["undo_ids"][::-1]
    assert len(out["undo_ids"]) == 3
    assert target.read_bytes() == original and not (mcp.workspace / "generated").exists()
    audits = [a for a in mcp.deps.audit.tail(20) if a.get("event") == "code_mode_run"]
    assert audits[0]["detail"]["transaction"] == out["transaction"]


async def test_atomic_false_preserves_existing_partial_behavior(mcp: McpEnv) -> None:
    out = await _write(mcp, 'ws.write_text("value.txt","value")\nraise ValueError("expected")')
    assert not out["ok"] and "transaction" not in out
    assert (mcp.workspace / "value.txt").read_text() == "value"


async def test_hunks_commit_and_dry_run(mcp: McpEnv) -> None:
    path = mcp.workspace / "file.txt"
    path.write_bytes(b"one \t two\r\nother\r\nthree\r\n")
    script = """
hunks = [{"old_text":"three","new_text":"four"}, {"old_text":"one two","new_text":"three"}]
ws.apply_patch("file.txt", hunks=hunks, ignore_whitespace=True)
ws.emit("help", ws.help("apply_patch"))
"""
    dry = await _write(mcp, script, atomic=True, dry_run=True)
    assert dry["ok"] and dry["dry_run_diffs"] and not dry["undo_ids"]
    assert path.read_bytes().startswith(b"one")
    out = await _write(mcp, script, atomic=True)
    assert out["ok"] and out["transaction"]["status"] == "committed"
    assert len(out["undo_ids"]) == 1 and "hunks" in out["emitted"]["help"]["apply_patch"]
    assert path.read_bytes() == b"three\r\nother\r\nfour\r\n"


@pytest.mark.parametrize(("text", "args"), [
    ("aaa", {"old_text": "aa", "new_text": "x"}),
    ("a b a  b", {"old_text": "a b", "new_text": "c", "ignore_whitespace": True}),
    ("abc", {"hunks": [{"old_text": "ab", "new_text": "z"}, {"old_text": "bc", "new_text": "x"}]}),
    ("a\nb", {"old_text": "a b", "new_text": "c", "ignore_whitespace": True}),
    ("abc", {"old_text": "abc", "new_text": "x", "hunks": []}),
    ("abc", {"hunks": [{"old_text": "foo", "new_text": ""}]}),
])
def test_hunks_refuse_ambiguous_or_invalid_input(text, args) -> None:
    with pytest.raises(ValueError):
        replace_hunks(text, args)


@pytest.mark.parametrize(("text", "args", "expected"), [
    # Maximal leading and trailing horizontal whitespace runs (spaces + tabs)
    (
        "prefix\n \t  target \t  suffix",
        {"old_text": " target ", "new_text": "REPLACED", "ignore_whitespace": True},
        "prefix\nREPLACEDsuffix",
    ),
    # Indented hunk skips earlier unindented occurrence and consumes full leading run
    (
        "def foo():\n\t   def foo():\n    pass\n",
        {"old_text": " def foo():", "new_text": "  def bar():", "ignore_whitespace": True},
        "def foo():\n  def bar():\n    pass\n",
    ),
    # Leading whitespace on repeated characters does not false-positive as duplicate
    (
        "  aaa",
        {"old_text": " aa", "new_text": "X", "ignore_whitespace": True},
        "Xa",
    ),
    # Multi-line hunk folds horizontal whitespace per line without spanning newlines
    (
        "header\n  a \t b\n\tc   d \t\nfooter",
        {"old_text": " a b\n c d ", "new_text": "  x\n  y", "ignore_whitespace": True},
        "header\n  x\n  y\nfooter",
    ),
    # Regex metacharacters in old_text are matched literally
    (
        "val = [1] + (a.b*?) \t # note",
        {"old_text": "[1] + (a.b*?) # note", "new_text": "ok", "ignore_whitespace": True},
        "val = ok",
    ),
])
def test_hunks_ignore_whitespace_edge_cases(text, args, expected) -> None:
    assert replace_hunks(text, args) == expected


@pytest.mark.parametrize(("text", "args", "match"), [
    # Shared-whitespace duplicate match
    ("  a   a  ", {"old_text": " a ", "new_text": "x", "ignore_whitespace": True}, "重复"),
    # Overlapping duplicate match
    ("a  a  a", {"old_text": "a a", "new_text": "x", "ignore_whitespace": True}, "重复"),
    # Adjacent hunks sharing a maximal whitespace run must fail with overlap
    (
        "x   y",
        {
            "hunks": [{"old_text": "x ", "new_text": "X"}, {"old_text": " y", "new_text": "Y"}],
            "ignore_whitespace": True,
        },
        "hunks overlap",
    ),
    # Whitespace-only hunks (spaces/tabs/newlines)
    ("  \n\t ", {"old_text": " \t\n ", "new_text": "x", "ignore_whitespace": True}, "whitespace-only"),
    # Indented hunk not found when only unindented text exists
    ("foo", {"old_text": " foo", "new_text": "bar", "ignore_whitespace": True}, "未找到"),
])
def test_hunks_ignore_whitespace_rejects_duplicates_overlaps_and_missing(text, args, match) -> None:
    with pytest.raises(ValueError, match=match):
        replace_hunks(text, args)


async def test_atomic_caught_failure_and_dry_scratch(mcp: McpEnv) -> None:
    out = await _write(mcp, """
ws.write_text("a.txt", "first")
ws.save_state("pending", [1,2,3])
try:
    ws.apply_patch("a.txt", "does not exist", "x")
except Exception:
    pass
""", atomic=True)
    assert not out["ok"] and out["error"]["code"] == "transaction_aborted"
    assert not (mcp.workspace / "a.txt").exists()
    assert not (await _write(mcp, 'ws.save_state("pending", [4])', dry_run=True))["ok"]
    assert not (await _read(mcp, 'ws.save_state("pending", [5])'))["ok"]
    read = await _read(mcp, 'ws.emit("x",ws.load_state("pending"))\nws.emit("help",ws.help())')
    assert read["ok"] and read["emitted"]["x"] is None
    assert not {"save_state", "run_check", "apply_patch"} & set(read["emitted"]["help"])
    assert "sandbox" in read["emitted"]["help"]
    sandbox_help = await _read(mcp, 'ws.emit("sandbox", ws.help("sandbox"))')
    assert sandbox_help["ok"]
    rules = sandbox_help["emitted"]["sandbox"]["sandbox"]
    assert "PureWindowsPath" in rules and "collections" in rules and "os/sys/subprocess" in rules


async def test_atomic_refuses_no_snapshot_and_preserves_concurrent_edit(mcp: McpEnv, monkeypatch) -> None:
    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", atomic=True)
    path = mcp.workspace / "file.txt"
    path.write_text("before")
    await bridge.dispatch("ws.write_text", {"path": "file.txt", "content": "own"})
    path.write_text("external")
    report = bridge.journal.finish(rollback=True)
    assert report["status"] == "rollback_incomplete" and report["errors"][0]["path"] == "file.txt"
    assert path.read_text() == "external"
    monkeypatch.setattr(mcp.deps.undo, "snapshot_before_write", lambda *a, **kw: None)
    out = await _write(mcp, 'ws.write_text("file.txt", "should not land")', atomic=True)
    assert not out["ok"] and "snapshot" in out["error"]["message"]
    assert path.read_text() == "external"


async def test_cancelled_atomic_run_restores_files(mcp: McpEnv, monkeypatch) -> None:
    async def cancelled(self, script, *, workspace_root, rpc_handler):
        await rpc_handler("ws.write_text", {"path": "partial.txt", "content": "first"})
        raise asyncio.CancelledError()

    monkeypatch.setattr(tools_codemode.IsolatedRunner, "run", cancelled)
    monkeypatch.setattr(tools_codemode, "_current_client", lambda: ("pytest-client", "owner"))
    with pytest.raises(asyncio.CancelledError):
        await tools_codemode.run_workspace_script(
            mcp.deps, str(mcp.workspace), "read_write", "cancel", "pass",
            lease_id=_lease(mcp).lease_id, atomic=True,
        )
    assert not (mcp.workspace / "partial.txt").exists()


async def test_scratch_across_guest_runs_and_expiry(mcp: McpEnv, monkeypatch) -> None:
    now = [100.0]
    monkeypatch.setattr(scratch, "time", SimpleNamespace(monotonic=lambda: now[0]))
    out = await _write(mcp, 'ws.save_state("x", {"a":[1,2]}, ttl_sec=10)\nws.emit("ok",ws.load_state("x"))')
    assert out["ok"] and out["emitted"]["ok"] == {"a": [1, 2]}
    read = 'ws.emit("x",ws.load_state("x"))'
    assert (await _read(mcp, read))["emitted"]["x"] == {"a": [1, 2]}
    now[0] += 10
    assert (await _read(mcp, read))["emitted"]["x"] is None


async def test_scratch_quotas_and_scope(mcp: McpEnv, monkeypatch) -> None:
    def make(ws="ws", client="owner1", subject="one"):
        return ScratchSession(mcp.deps.approvals, ws, client, subject)
    session = make()
    session.save("a", [3], 60)
    session.commit()
    assert make().load("a") == [3]
    assert make(client="owner2").load("a") is None
    assert make(ws="b").load("a") is None
    assert make(subject="two").load("a") is None
    with pytest.raises(PermissionError):
        make(client=None, subject=None).load("a")
    with pytest.raises(ValueError):
        session.save("b", "a" * (1 << 20), 60)
    with pytest.raises(ValueError):
        session.save("b", [2], 0)
    monkeypatch.setattr(scratch, "MAX_STORE_BYTES", 4)
    with pytest.raises(ValueError):
        session.save("b", [3], 60)


async def test_checks_require_exact_lease_and_safe_targets(mcp: McpEnv) -> None:
    caps = ("workspace_script", "dev_commands")
    both = _lease(mcp, caps=caps)
    for lease in (_lease(mcp), _lease(mcp, caps=("dev_commands",)), _lease(mcp, caps=("all_high_risk",)),
                  _lease(mcp, caps=caps, prefixes=("mypy",)), _lease(mcp, caps=caps, client="other")):
        with pytest.raises(PermissionError):
            _authorize(mcp.deps, mcp.workspace, "ruff", lease.lease_id, "pytest-client")
    with pytest.raises(PermissionError):
        _authorize(mcp.deps, mcp.workspace, "pytest", both.lease_id, "pytest-client")
    path = mcp.workspace / "valid.py"
    path.write_text("x=42\n")
    assert _checked_targets(mcp.deps, mcp.workspace, ["valid.py"]) == [str(path)]
    for bad in ([], ["-flag.py"], ["../x.py"], [str(path)], ["@a.py"], [".env"], ["valid.py", 1]):
        with pytest.raises((ValueError, PermissionError)):
            _checked_targets(mcp.deps, mcp.workspace, bad)
    assert not (await _read(mcp, 'ws.run_check("ruff", ["valid.py"])'))["ok"]
    assert not (await _write(mcp, 'ws.run_check("unknown", ["valid.py"])', lease=both))["ok"]
    assert not (await _write(mcp, 'ws.run_check("ruff", ["valid.py"])', lease=both, dry_run=True))["ok"]
    mcp.deps.approvals.revoke_lease(both.lease_id)
    with pytest.raises(PermissionError):
        _authorize(mcp.deps, mcp.workspace, "ruff", both.lease_id, "pytest-client")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Object required")
@pytest.mark.parametrize("name", ["ruff", "mypy"])
async def test_check_real_mcp_on_temporary_file(mcp: McpEnv, name: str) -> None:
    path = mcp.workspace / "test_check.py"
    path.write_text("def test_add() -> None:\n    assert 1 + 1 == 2\n", encoding="utf-8")
    # These invalid local settings must not reach the check or load any project plugin.
    (mcp.workspace / "pyproject.toml").write_text(
        '[tool.ruff]\nunknown-rule = true\n[tool.mypy]\nplugins = ["unused_fixture_plugin"]\n',
        encoding="utf-8",
    )
    dual = _lease(mcp, caps=("workspace_script", "dev_commands"), prefixes=(name,))
    out = await _write(mcp, f'ws.emit("check",ws.run_check("{name}",["test_check.py"]))', lease=dual)
    assert out["ok"], out
    assert out["emitted"]["check"]["exit_code"] == 0, out
    assert out["checks"] == [{"name": name, "exit_code": 0, "timed_out": False}]
    assert out["emitted"]["check"]["targets"] == {"source_000.py": "test_check.py"}
    assert sorted(f.name for f in mcp.workspace.iterdir()) == ["pyproject.toml", "test_check.py"]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows mandatory integrity control")
async def test_opt_in_low_integrity_proves_guest_before_rpc(tmp_path) -> None:
    runner = IsolatedRunner(RunnerConfig(require_low_integrity=True))
    result = await runner.run(
        'ws.emit("answer", ws.read_text("probe.py"))', workspace_root=tmp_path,
        rpc_handler=lambda name, args: "approved" if name == "ws.read_text" else None,
    )
    assert result.ok, result.error_message
    assert result.emitted == {"answer": "approved"}


async def test_low_integrity_rejects_unverified_guest_before_script(tmp_path, monkeypatch) -> None:
    from src.codemode import runner as runner_module

    fake = tmp_path / "mock_guest.py"
    fake.write_text(
        "import sys, json\n"
        "assert json.loads(sys.stdin.readline())['method'] == 'require_low_integrity'\n"
        "print(json.dumps({'jsonrpc':'2.0','id':0,'result':'not verified'}),flush=True)\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(runner_module, "BOOTSTRAP_PATH", fake)
    result = await IsolatedRunner(RunnerConfig(require_low_integrity=True)).run(
        'ws.emit("unreached", 1)', workspace_root=tmp_path,
    )
    assert not result.ok and result.error_code == "isolation_failed"
    assert not result.emitted


async def test_rollback_does_not_overwrite_previous_image_from_concurrent_writer(mcp: McpEnv) -> None:
    path = mcp.workspace / "history.txt"
    path.write_text("initial")
    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", atomic=True)
    await bridge.dispatch("ws.write_text", {"path": "history.txt", "content": "first"})
    await bridge.dispatch("ws.write_text", {"path": "other.txt", "content": "another"})
    await bridge.dispatch("ws.write_text", {"path": "history.txt", "content": "second"})
    # Concurrent editor independently returned to the first intermediate state.
    path.write_text("first")
    report = bridge.journal.finish(rollback=True)
    assert report["status"] == "rollback_incomplete" and len(report["errors"]) == 2
    assert path.read_text() == "first" and not (mcp.workspace / "other.txt").exists()
    with pytest.raises(ValueError, match="较新记录"):
        mcp.deps.undo.restore(bridge.undo_ids[0], mcp.deps.sandbox)
    with pytest.raises(ValueError, match="变化"):
        mcp.deps.undo.restore(bridge.undo_ids[-1], mcp.deps.sandbox)
    assert path.read_text() == "first"


async def test_retry_after_one_rollback_io_failure_is_guarded(mcp: McpEnv, monkeypatch) -> None:
    from src.codemode import transaction

    target = mcp.workspace / "busy.txt"
    target.write_bytes(b"original\r\n")
    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", atomic=True)
    await bridge.dispatch("ws.write_text", {"path": target.name, "content": "pending"})
    await bridge.dispatch("ws.write_text", {"path": "other.txt", "content": "temporary"})
    pending, done = bridge.undo_ids
    undo, sandbox = mcp.deps.undo, mcp.deps.sandbox

    def busy_once(src, dst):
        assert dst == target
        raise OSError("temporary sharing violation")

    with monkeypatch.context() as patch:
        patch.setattr(transaction, "os", SimpleNamespace(path=transaction.os.path, replace=busy_once))
        report = bridge.journal.finish(rollback=True)
    assert report["status"] == "rollback_incomplete" and report["restored_ids"] == [done]
    assert report["errors"][0]["undo_id"] == pending and target.read_text() == "pending"
    assert [e["id"] for e in undo.list_entries()] == [pending]
    assert not list(target.parent.glob(".cm-restore-*.tmp"))
    target.write_text("owner edit")
    with pytest.raises(ValueError, match="变化"):
        undo.restore(pending, sandbox)
    assert target.read_text() == "owner edit"
    target.write_text("pending")
    assert undo.restore(pending, sandbox)["action"] == "restored"
    assert target.read_bytes() == b"original\r\n"
    with pytest.raises(ValueError, match="已撤销"):
        undo.restore(pending, sandbox)


async def test_rollback_independent_of_eviction(mcp: McpEnv, monkeypatch) -> None:
    monkeypatch.setattr(mcp.deps.undo, "_max_entries", 1)
    first, second = mcp.workspace / "a.txt", mcp.workspace / "b.txt"
    first.write_bytes(b"a\r\n")
    second.write_bytes(b"b\n")
    out = await _write(mcp, """
ws.write_text("a.txt", "changed")
ws.write_text("b.txt", "changed")
raise ValueError("rollback")
""", atomic=True)
    assert not out["ok"] and len(out["transaction"]["restored_ids"]) == 2
    assert first.read_bytes() == b"a\r\n" and second.read_bytes() == b"b\n"


async def test_timeout_atomic_undo(mcp: McpEnv) -> None:
    out = await _write(mcp, 'ws.write_text("new.txt","hello")\nwhile True:\n    pass', atomic=True, timeout_sec=2)
    assert not out["ok"] and out["error"]["code"] == "timeout"
    assert len(out["transaction"]["restored_ids"]) == 1
    assert not (mcp.workspace / "new.txt").exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows mandatory integrity control")
async def test_mcp_low_integrity_mode_keeps_host_gate(mcp: McpEnv, monkeypatch) -> None:
    monkeypatch.setenv("CODEMODE_LOW_INTEGRITY", "1")
    target = mcp.workspace / "note.txt"
    target.write_text("start")
    out = await _read(mcp, 'ws.emit("text",ws.read_text("note.txt"))')
    assert out["ok"] and out["emitted"]["text"] == "start"
    denied = await _read(mcp, 'ws.write_text("note.txt","unexpected")')
    assert not denied["ok"] and target.read_text() == "start"
    edited = await _write(mcp, 'ws.write_text("note.txt","leased")', atomic=True)
    assert edited["ok"] and target.read_text() == "leased"


@pytest.mark.parametrize("tool", ["write_file", "edit_file"])
async def test_regular_write_and_edit_only_publish_successful_undo(mcp: McpEnv, monkeypatch, tool) -> None:
    from src.mcp_server import tools_fs

    target = mcp.workspace / "ordinary.txt"
    target.write_bytes(b"first\r\n")
    args = {"path": str(target)}
    if tool == "write_file":
        args.update({"content": "second\n", "overwrite": True})
    else:
        args.update({"old_text": "first", "new_text": "second"})
    undo, sandbox = mcp.deps.undo, mcp.deps.sandbox

    def fail(*args, **kwargs):
        assert not undo.list_entries()
        raise OSError("controlled write failure")

    with monkeypatch.context() as patch:
        patch.setattr(tools_fs, "_atomic_write_text", fail)
        failed = await call_tool(mcp, tool, args)
    assert failed["isError"] and "controlled write failure" in text_of(failed)
    assert target.read_bytes() == b"first\r\n" and not undo.list_entries()
    assert not list(undo._dir.glob("*.bak"))

    success = await call_tool(mcp, tool, args)
    assert not success["isError"], text_of(success)
    undo_id = json.loads(text_of(success))["undo_id"]
    assert [row["id"] for row in undo.list_entries()] == [undo_id]
    assert target.read_text() == "second\n"
    assert undo.restore(undo_id, sandbox)["action"] == "restored"
    assert target.read_bytes() == b"first\r\n"
    target.write_text("later")
    with pytest.raises(ValueError, match="已撤销"):
        undo.restore(undo_id, sandbox)
    assert target.read_text() == "later"


async def test_pending_and_rolled_back_entries_never_become_desktop_actions(mcp: McpEnv, monkeypatch) -> None:
    undo, sandbox = mcp.deps.undo, mcp.deps.sandbox
    monkeypatch.setattr(undo, "_max_entries", 1)
    earlier = await _write(mcp, 'ws.write_text("keep.txt", "earlier")')
    previous = undo.list_entries()
    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", atomic=True)
    path = mcp.workspace / "pending.txt"
    path.write_text("before")
    for content in ["one", "two"]:
        await bridge.dispatch("ws.write_text", {"path": path.name, "content": content})
        assert undo.list_entries() == previous
        with pytest.raises(KeyError):
            undo.restore(bridge.undo_ids[-1], sandbox)
    report = bridge.journal.finish(rollback=True)
    assert report["status"] == "rolled_back" and path.read_text() == "before"
    path.write_text("owner's later edit")
    for undo_id in bridge.undo_ids:
        with pytest.raises(KeyError):
            undo.restore(undo_id, sandbox)
    assert path.read_text() == "owner's later edit" and undo.list_entries() == previous
    assert not list(undo._dir.glob("*.bak"))
    assert undo.restore(earlier["undo_ids"][0], sandbox)["action"] == "deleted_created_file"


@pytest.mark.parametrize("atomic", [False, True])
async def test_replace_failure_discards_code_mode_backup(mcp: McpEnv, monkeypatch, atomic) -> None:
    from src.codemode import bridge, transaction

    target = mcp.workspace / "existing.txt"
    target.write_text("initial")
    undo = mcp.deps.undo

    def fail(*args, **kwargs):
        assert not undo.list_entries()
        raise OSError("simulated failed replace")

    monkeypatch.setattr(transaction if atomic else bridge, "_atomic_write_text", fail)
    out = await _write(mcp, 'ws.write_text("existing.txt", "new")', atomic=atomic)
    assert not out["ok"] and "simulated failed replace" in out["error"]["message"]
    assert target.read_text() == "initial"
    assert not out["undo_ids"] and not undo.list_entries() and not list(undo._dir.glob("*.bak"))


@pytest.mark.parametrize("mode", ["atomic", "non_atomic", "write_file", "edit_file"])
async def test_preserve_edit_arriving_during_temp_write(mcp: McpEnv, monkeypatch, mode) -> None:
    from src.codemode import bridge, transaction
    from src.mcp_server import tools_fs

    target = mcp.workspace / "partial.txt"
    target.write_text("initial")
    original = tools_fs._atomic_write_text
    observed = []

    def pause_before_install(path, content, *, newline, before_replace):
        def recheck():
            temp, = target.parent.glob(".write-*.tmp")
            observed.append(temp.read_text())
            target.write_text("owner's new content")
            before_replace()
        original(path, content, newline=newline, before_replace=recheck)

    module = {"atomic": transaction, "non_atomic": bridge}.get(mode, tools_fs)
    monkeypatch.setattr(module, "_atomic_write_text", pause_before_install)
    if mode in ("write_file", "edit_file"):
        args = {"path": str(target)}
        if mode == "write_file":
            args.update({"content": "proposed", "overwrite": True})
        else:
            args.update({"old_text": "initial", "new_text": "proposed"})
        result = await call_tool(mcp, mode, args)
        assert result["isError"]
    else:
        result = await _write(mcp, 'ws.write_text("partial.txt","proposed")', atomic=mode == "atomic")
        assert not result["ok"] and not result["undo_ids"]
    assert observed == ["proposed"] and target.read_text() == "owner's new content"
    assert not list(target.parent.glob(".write-*.tmp"))
    assert not mcp.deps.undo.list_entries() and not list(mcp.deps.undo._dir.glob("*.bak"))


async def test_committed_undo_respects_newer_content_and_concurrent_clicks(mcp: McpEnv) -> None:
    undo, sandbox = mcp.deps.undo, mcp.deps.sandbox
    target = mcp.workspace / "twice.txt"
    output = await _write(mcp, 'ws.write_text("twice.txt","v1")\nws.write_text("twice.txt","v2")', atomic=True)
    first, second = output["undo_ids"]
    with pytest.raises(ValueError, match="变化"):
        undo.restore(first, sandbox)
    assert target.read_text() == "v2"

    results = await asyncio.gather(*(
        asyncio.to_thread(undo.restore, second, sandbox) for _ in range(2)
    ), return_exceptions=True)
    assert sum(isinstance(result, dict) for result in results) == 1
    assert sum(isinstance(result, ValueError) for result in results) == 1
    assert target.read_text() == "v1"
    target.write_text("later")
    with pytest.raises(ValueError, match="变化"):
        undo.restore(first, sandbox)
    assert target.read_text() == "later"
    target.write_text("v1")
    assert undo.restore(first, sandbox)["action"] == "deleted_created_file"
    target.write_text("re-created")
    with pytest.raises(ValueError, match="已撤销"):
        undo.restore(first, sandbox)
    assert target.read_text() == "re-created"


async def test_run_check_pytest_is_disabled_even_with_explicit_lease(mcp: McpEnv) -> None:
    client = _lease(mcp, caps=("workspace_script", "dev_commands"), prefixes=("pytest",))
    path = mcp.workspace / "test_disabled.py"
    path.write_text("def test_sum():\n    assert 1 + 1 == 2\n")
    out = await _write(mcp, 'ws.run_check("pytest", ["test_disabled.py"])', lease=client)
    assert not out["ok"] and "pytest is disabled" in out["error"]["message"]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Object required")
@pytest.mark.parametrize("fail_at", ["attach", "revoke"])
async def test_check_stub_receives_nothing_before_verified_job_and_lease(mcp: McpEnv, monkeypatch, fail_at) -> None:
    from pathlib import Path

    from src.codemode import checks

    lease = _lease(mcp, caps=("workspace_script", "dev_commands"), prefixes=("ruff",))
    (mcp.workspace / "input.py").write_text("x = 1\n")
    original_spawn = asyncio.create_subprocess_exec
    original_assign = checks.WindowsJobObject.assign_pid
    writes = []
    temporary = []

    async def observe_spawn(*cmd, **kwargs):
        assert cmd[-1] == str(checks.GATE) and "-I" in cmd and "-S" in cmd
        assert all("input.py" not in part and str(mcp.workspace) not in part for part in cmd)
        folder = Path(kwargs["cwd"])
        assert not list(folder.iterdir()) and folder != mcp.workspace
        temporary.append(folder)
        process = await original_spawn(*cmd, **kwargs)
        monkeypatch.setattr(process.stdin, "write", writes.append)
        return process

    def assign(self, pid):
        if fail_at == "attach":
            raise OSError("simulated job assignment failure")
        original_assign(self, pid)
        mcp.deps.approvals.revoke_lease(lease.lease_id)

    monkeypatch.setattr(checks.asyncio, "create_subprocess_exec", observe_spawn)
    monkeypatch.setattr(checks.WindowsJobObject, "assign_pid", assign)
    with pytest.raises((OSError, PermissionError)):
        await checks.run_check(
            mcp.deps, mcp.workspace, "ruff", ["input.py"], lease_id=lease.lease_id, client="pytest-client",
        )
    assert not writes and len(temporary) == 1 and not temporary[0].exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Object required")
async def test_static_checker_detects_failure_without_touching_workspace(mcp: McpEnv) -> None:
    lease = _lease(mcp, caps=("workspace_script", "dev_commands"), prefixes=("ruff",))
    path = mcp.workspace / "failure.py"
    path.write_text("import math\n")
    script = """
ws.write_text("other.py", "x = 1")
check = ws.run_check("ruff", ["failure.py"])
if check["exit_code"] != 0:
    raise ValueError("lint rejected")
"""
    out = await _write(mcp, script, lease=lease, atomic=True)
    assert not out["ok"] and out["checks"] == [{"name": "ruff", "exit_code": 1, "timed_out": False}]
    assert out["transaction"]["status"] == "rolled_back"
    assert path.read_text() == "import math\n" and not (mcp.workspace / "other.py").exists()


@pytest.mark.parametrize("atomic", [False, True])
async def test_write_text_skips_unified_diff_on_real_write_and_keeps_dry_run_diff(
    mcp: McpEnv, monkeypatch, atomic: bool,
) -> None:
    import difflib

    from src.codemode import bridge as bridge_mod

    target = mcp.workspace / "lazy_diff.txt"
    target.write_text("line1\nline2\n", encoding="utf-8")

    diff_calls = 0
    real_unified_diff = difflib.unified_diff

    def counting_diff(*args, **kwargs):
        nonlocal diff_calls
        diff_calls += 1
        return real_unified_diff(*args, **kwargs)

    monkeypatch.setattr(bridge_mod.difflib, "unified_diff", counting_diff)

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", atomic=atomic)
    dry_result = await bridge.dispatch(
        "ws.write_text", {"path": target.name, "content": "line1\nline2_changed\n", "dry_run": True},
    )
    assert diff_calls == 1
    assert dry_result["dry_run"] is True
    assert "-line2\n" in dry_result["diff"] and "+line2_changed\n" in dry_result["diff"]
    assert target.read_text(encoding="utf-8") == "line1\nline2\n"

    diff_calls = 0
    real_result = await bridge.dispatch(
        "ws.write_text", {"path": target.name, "content": "line1\nline2_changed\n"},
    )
    if bridge.journal is not None:
        bridge.journal.finish(rollback=False)
    assert diff_calls == 0
    assert real_result["dry_run"] is False
    assert target.read_text(encoding="utf-8") == "line1\nline2_changed\n"


@pytest.mark.parametrize("mode", ["atomic", "edit_file"])
async def test_same_size_same_tick_concurrent_edit_is_rejected(
    mcp: McpEnv, monkeypatch, mode: str,
) -> None:
    await _check_restored_mtime(mcp, monkeypatch, mode, 0)


@pytest.mark.parametrize("mode", ["atomic", "edit_file", "edit_without_backup"])
async def test_same_size_concurrent_edit_with_old_mtime(mcp: McpEnv, monkeypatch, mode: str) -> None:
    if mode == "edit_without_backup":
        monkeypatch.setattr(mcp.deps.undo, "snapshot_before_write", lambda *a, **kw: None)
    await _check_restored_mtime(mcp, monkeypatch, mode, 60_000_000_000)


async def _check_restored_mtime(mcp: McpEnv, monkeypatch, mode: str, age_ns: int) -> None:
    import os
    import time

    from src.codemode import transaction
    from src.mcp_server import tools_fs

    target = mcp.workspace / "same_tick.txt"
    target.write_text("initial", encoding="utf-8")
    original = tools_fs._atomic_write_text

    def overwrite_same_size_same_mtime(path, content, *, newline, before_replace):
        def recheck():
            st = os.lstat(target)
            target.write_text("INITIAL", encoding="utf-8")
            os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
            with monkeypatch.context() as clock:
                clock.setattr(time, "time_ns", lambda: st.st_mtime_ns + age_ns)
                before_replace()
        original(path, content, newline=newline, before_replace=recheck)

    module = transaction if mode == "atomic" else tools_fs
    monkeypatch.setattr(module, "_atomic_write_text", overwrite_same_size_same_mtime)

    if mode in {"edit_file", "edit_without_backup"}:
        from mcp.server.mcpserver.exceptions import ToolError

        with pytest.raises(ToolError, match="发生变化"):
            tools_fs.edit_file(mcp.deps, str(target), "initial", "updated")
    else:
        bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", atomic=True)
        with pytest.raises(RuntimeError, match="concurrent edit"):
            await bridge.dispatch("ws.write_text", {"path": target.name, "content": "updated"})
        bridge.journal.finish(rollback=True)
    assert target.read_text(encoding="utf-8") == "INITIAL"
    assert not mcp.deps.undo.list_entries()
    assert not list(target.parent.glob(".write-*.tmp"))


class _FakePipeWriter:
    def __init__(self, on_drain=None) -> None:
        self.chunks: list[bytes] = []
        self.closed = False
        self._on_drain = on_drain

    def write(self, data: bytes) -> None:
        self.chunks.append(data)

    async def drain(self) -> None:
        if self._on_drain is not None:
            self._on_drain()

    def close(self) -> None:
        self.closed = True


class _FakePipeReader:
    def __init__(self, payload: bytes = b"", gate: asyncio.Event | None = None) -> None:
        self._payload = payload
        self._pos = 0
        self._gate = gate

    async def read(self, n: int = -1) -> bytes:
        if self._gate is not None:
            await self._gate.wait()
        if self._pos >= len(self._payload):
            return b""
        if n < 0:
            chunk = self._payload[self._pos :]
            self._pos = len(self._payload)
            return chunk
        chunk = self._payload[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk


class _FakeCheckProcess:
    def __init__(
        self,
        *,
        stdout: bytes = b"",
        stderr: bytes = b"",
        block_until_killed: bool = False,
        on_drain=None,
        events: list[str] | None = None,
    ) -> None:
        self.pid = 42424
        self.returncode: int | None = None
        self._done = asyncio.Event()
        self._events = events if events is not None else []
        if not block_until_killed:
            self._done.set()
        self.stdin = _FakePipeWriter(on_drain=on_drain)
        self.stdout = _FakePipeReader(stdout, gate=self._done if block_until_killed else None)
        self.stderr = _FakePipeReader(stderr, gate=self._done if block_until_killed else None)

    def terminate_from_job(self) -> None:
        if self.returncode is None:
            self.returncode = -1
        self._done.set()

    def kill(self) -> None:
        self._events.append("process.kill")
        self.terminate_from_job()

    async def wait(self) -> int:
        await self._done.wait()
        if self.returncode is None:
            self.returncode = 0
        self._events.append("process.wait")
        return self.returncode


@pytest.mark.parametrize("check_name", ["ruff", "mypy"])
async def test_run_check_offloads_filesystem_work_and_cleanup_to_worker_threads(
    mcp: McpEnv, monkeypatch, check_name: str,
) -> None:
    import tempfile
    import threading
    from pathlib import Path

    from src.codemode import checks

    lease = _lease(mcp, caps=("workspace_script", "dev_commands"), prefixes=(check_name,))
    (mcp.workspace / "sample.py").write_text("x = 1\n", encoding="utf-8")

    loop_thread = threading.get_ident()
    thread_ids: dict[str, int] = {}
    events: list[str] = []
    staged_snapshot: list[str] = []
    created_paths: list[Path] = []

    real_checked_targets = checks._checked_targets
    real_snapshot = checks._snapshot
    real_stage_sources = checks._stage_sources
    real_temp_dir = tempfile.TemporaryDirectory
    active_proc: list[_FakeCheckProcess] = []

    def fake_toolchain(root: Path, name: str) -> tuple[Path, Path]:
        thread_ids["toolchain"] = threading.get_ident()
        return Path(sys.executable), Path(sys.executable)

    def wrapped_checked_targets(deps, root, targets):
        thread_ids["checked_targets"] = threading.get_ident()
        return real_checked_targets(deps, root, targets)

    def wrapped_snapshot(deps, root, paths):
        thread_ids["snapshot"] = threading.get_ident()
        return real_snapshot(deps, root, paths)

    def wrapped_stage_sources(tmp: Path, name: str, sources: dict[str, tuple[str, bytes]]) -> None:
        thread_ids["stage_sources"] = threading.get_ident()
        real_stage_sources(tmp, name, sources)

    class TrackingTempDir:
        def __init__(self, *args, **kwargs) -> None:
            thread_ids["scratch_create"] = threading.get_ident()
            self._inner = real_temp_dir(*args, **kwargs)
            self.name = self._inner.name
            created_paths.append(Path(self.name))

        def cleanup(self) -> None:
            thread_ids["scratch_cleanup"] = threading.get_ident()
            events.append("scratch.cleanup")
            self._inner.cleanup()

    class FakeJobObject:
        def __init__(self, **kwargs) -> None:
            self.is_active = True

        def __enter__(self):
            return self

        def __exit__(self, *exc) -> None:
            self.close()

        def assign_pid(self, pid: int) -> None:
            events.append("job.assign_pid")

        def close(self) -> None:
            if "job.close" not in events:
                events.append("job.close")
            if active_proc:
                active_proc[0].terminate_from_job()

    async def fake_spawn(*cmd, **kwargs):
        cwd = Path(kwargs["cwd"])
        assert not list(cwd.iterdir())
        events.append("spawn")

        def capture_staged() -> None:
            staged_snapshot.extend(sorted(p.name for p in cwd.iterdir()))

        proc = _FakeCheckProcess(stdout=b"ok\n", on_drain=capture_staged, events=events)
        active_proc.append(proc)
        return proc

    def fake_close_transport(proc) -> None:
        events.append("close_transport")

    monkeypatch.setattr(checks, "_toolchain", fake_toolchain)
    monkeypatch.setattr(checks, "_checked_targets", wrapped_checked_targets)
    monkeypatch.setattr(checks, "_snapshot", wrapped_snapshot)
    monkeypatch.setattr(checks, "_stage_sources", wrapped_stage_sources)
    monkeypatch.setattr(checks.tempfile, "TemporaryDirectory", TrackingTempDir)
    monkeypatch.setattr(checks, "WindowsJobObject", FakeJobObject)
    monkeypatch.setattr(checks.asyncio, "create_subprocess_exec", fake_spawn)
    monkeypatch.setattr(checks, "close_subprocess_transport", fake_close_transport)

    result = await checks.run_check(
        mcp.deps, mcp.workspace, check_name, ["sample.py"], lease_id=lease.lease_id, client="pytest-client",
    )
    assert result["exit_code"] == 0 and result["timed_out"] is False
    assert result["stdout"] == "ok\n"
    expected_staged = ["check.ini", "source_000.py"] if check_name == "mypy" else ["source_000.py"]
    assert staged_snapshot == expected_staged
    assert len(created_paths) == 1 and not created_paths[0].exists()
    assert set(thread_ids) == {
        "toolchain", "checked_targets", "snapshot", "scratch_create", "stage_sources", "scratch_cleanup",
    }
    assert all(tid != loop_thread for tid in thread_ids.values())
    assert events.index("job.close") < events.index("scratch.cleanup")
    assert events.index("process.wait") < events.index("scratch.cleanup")
    assert events.index("close_transport") < events.index("scratch.cleanup")


@pytest.mark.parametrize("failure_mode", ["timeout", "cancel_wait", "cancel_cleanup", "job_attach"])
async def test_run_check_cleans_up_scratch_on_timeout_cancellation_and_attach_failure(
    mcp: McpEnv, monkeypatch, failure_mode: str,
) -> None:
    import tempfile
    from pathlib import Path

    from src.codemode import checks

    lease = _lease(mcp, caps=("workspace_script", "dev_commands"), prefixes=("ruff",))
    (mcp.workspace / "sample.py").write_text("x = 1\n", encoding="utf-8")

    real_temp_dir = tempfile.TemporaryDirectory
    real_to_thread = asyncio.to_thread
    created_paths: list[Path] = []
    events: list[str] = []
    active_proc: list[_FakeCheckProcess] = []
    spawned = asyncio.Event()

    class TrackingTempDir:
        def __init__(self, *args, **kwargs) -> None:
            self._inner = real_temp_dir(*args, **kwargs)
            self.name = self._inner.name
            created_paths.append(Path(self.name))

        def cleanup(self) -> None:
            events.append("scratch.cleanup")
            self._inner.cleanup()

    class FakeJobObject:
        def __init__(self, **kwargs) -> None:
            self.is_active = True

        def __enter__(self):
            return self

        def __exit__(self, *exc) -> None:
            self.close()

        def assign_pid(self, pid: int) -> None:
            if failure_mode == "job_attach":
                raise OSError("simulated job attach failure")

        def close(self) -> None:
            if "job.close" not in events:
                events.append("job.close")
            if active_proc:
                active_proc[0].terminate_from_job()

    async def fake_spawn(*cmd, **kwargs):
        proc = _FakeCheckProcess(
            block_until_killed=failure_mode in ("timeout", "cancel_wait"),
            events=events,
        )
        active_proc.append(proc)
        spawned.set()
        return proc

    async def wrapped_to_thread(func, *args, **kwargs):
        if failure_mode == "cancel_cleanup" and getattr(func, "__name__", "") == "cleanup":
            raise asyncio.CancelledError()
        return await real_to_thread(func, *args, **kwargs)

    monkeypatch.setattr(checks, "_toolchain", lambda root, name: (Path(sys.executable), Path(sys.executable)))
    monkeypatch.setattr(checks.tempfile, "TemporaryDirectory", TrackingTempDir)
    monkeypatch.setattr(checks, "WindowsJobObject", FakeJobObject)
    monkeypatch.setattr(checks.asyncio, "create_subprocess_exec", fake_spawn)
    monkeypatch.setattr(checks, "close_subprocess_transport", lambda proc: events.append("close_transport"))
    if failure_mode == "timeout":
        monkeypatch.setattr(checks, "CHECK_TIMEOUT", 0.05)
    if failure_mode == "cancel_cleanup":
        monkeypatch.setattr(checks.asyncio, "to_thread", wrapped_to_thread)

    if failure_mode == "timeout":
        result = await checks.run_check(
            mcp.deps, mcp.workspace, "ruff", ["sample.py"], lease_id=lease.lease_id, client="pytest-client",
        )
        assert result == {"exit_code": None, "timed_out": True, "stdout": "", "stderr": "", "truncated": True}
    elif failure_mode == "job_attach":
        with pytest.raises(OSError, match="simulated job attach failure"):
            await checks.run_check(
                mcp.deps, mcp.workspace, "ruff", ["sample.py"], lease_id=lease.lease_id, client="pytest-client",
            )
    elif failure_mode == "cancel_wait":
        task = asyncio.create_task(
            checks.run_check(
                mcp.deps, mcp.workspace, "ruff", ["sample.py"], lease_id=lease.lease_id, client="pytest-client",
            )
        )
        await spawned.wait()
        await asyncio.sleep(0.02)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    else:
        with pytest.raises(asyncio.CancelledError):
            await checks.run_check(
                mcp.deps, mcp.workspace, "ruff", ["sample.py"], lease_id=lease.lease_id, client="pytest-client",
            )

    assert len(created_paths) == 1 and not created_paths[0].exists()
    assert events.index("job.close") < events.index("scratch.cleanup")
    assert events.index("close_transport") < events.index("scratch.cleanup")


def _full_unified_diff(old_text: str, new_text: str, *, rel_path: str = "sample.txt") -> str:
    import difflib

    return "".join(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
        )
    )


def test_replace_hunks_with_spans_matches_replace_hunks() -> None:
    text = "alpha\nbeta\ngamma\ndelta\n"
    params = {
        "hunks": [
            {"old_text": "delta", "new_text": "DELTA"},
            {"old_text": "alpha", "new_text": "ALPHA"},
        ]
    }
    updated, spans = replace_hunks_with_spans(text, params)
    assert updated == replace_hunks(text, params)
    assert spans == [(0, 5, "ALPHA"), (17, 22, "DELTA")]


@pytest.mark.parametrize(
    ("name", "text", "params"),
    [
        (
            "single_hunk",
            "".join(f"line_{i:02d}\n" for i in range(20)),
            {"old_text": "line_10\n", "new_text": "line_10_modified\n"},
        ),
        (
            "adjacent_6_line_gap_merged",
            "".join(f"line_{i:02d}\n" for i in range(25)),
            {
                "hunks": [
                    {"old_text": "line_05", "new_text": "LINE_05"},
                    {"old_text": "line_12", "new_text": "LINE_12"},
                ]
            },
        ),
        (
            "separated_7_line_gap_two_hunks",
            "".join(f"line_{i:02d}\n" for i in range(25)),
            {
                "hunks": [
                    {"old_text": "line_05", "new_text": "LINE_05"},
                    {"old_text": "line_13", "new_text": "LINE_13"},
                ]
            },
        ),
        (
            "noop_single_hunk",
            "one\ntwo\nthree\n",
            {"old_text": "two", "new_text": "two"},
        ),
        (
            "mixed_noop_and_real_hunk",
            "".join(f"row_{i:02d}\n" for i in range(20)),
            {
                "hunks": [
                    {"old_text": "row_02", "new_text": "row_02"},
                    {"old_text": "row_15", "new_text": "ROW_15"},
                ]
            },
        ),
        (
            "first_and_last_line_edits",
            "".join(f"item_{i:02d}\n" for i in range(15)),
            {
                "hunks": [
                    {"old_text": "item_00", "new_text": "ITEM_00"},
                    {"old_text": "item_14", "new_text": "ITEM_14"},
                ]
            },
        ),
        (
            "pure_insertion_multiline",
            "".join(f"k_{i:02d}\n" for i in range(15)),
            {"old_text": "k_07\n", "new_text": "k_07\ninserted_a\ninserted_b\n"},
        ),
        (
            "pure_deletion_whole_line",
            "".join(f"k_{i:02d}\n" for i in range(15)),
            {"old_text": "k_07\n", "new_text": ""},
        ),
        (
            "pure_deletion_entire_file",
            "only_a\nonly_b\n",
            {"old_text": "only_a\nonly_b\n", "new_text": ""},
        ),
        (
            "remove_newline_merges_following_line",
            "".join(f"seg_{i:02d}\n" for i in range(15)),
            {"old_text": "seg_05\n", "new_text": "seg_05_joined_"},
        ),
        (
            "midline_newline_deletion_merges_lines",
            "".join(f"prefix_{i:02d}\n" for i in range(15)),
            {"old_text": "05\n", "new_text": ""},
        ),
        (
            "missing_trailing_newline_edit_last_line",
            "".join(f"end_{i:02d}\n" for i in range(10)) + "final_no_nl",
            {"old_text": "final_no_nl", "new_text": "FINAL_NO_NL"},
        ),
        (
            "missing_trailing_newline_edit_earlier_line",
            "".join(f"end_{i:02d}\n" for i in range(10)) + "final_no_nl",
            {"old_text": "end_02", "new_text": "END_02"},
        ),
        (
            "drop_trailing_newline_at_eof",
            "a\nb\nc\n",
            {"old_text": "c\n", "new_text": "c"},
        ),
        (
            "ignore_whitespace_hunks",
            "hdr\n  foo \t bar\nmid_1\nmid_2\nmid_3\nmid_4\nmid_5\nmid_6\nmid_7\nmid_8\n\tbaz   qux\n",
            {
                "hunks": [
                    {"old_text": " foo bar", "new_text": "  FOO_BAR"},
                    {"old_text": " baz qux", "new_text": "  BAZ_QUX"},
                ],
                "ignore_whitespace": True,
            },
        ),
        (
            "multiline_hunk_with_internal_unchanged_lines",
            "".join(f"m_{i:02d}\n" for i in range(20)),
            {
                "old_text": "m_08\nm_09\nm_10\nm_11\n",
                "new_text": "m_08\nm_09_changed\nm_10\nm_11\n",
            },
        ),
        (
            "two_hunks_on_same_line",
            "before\nleft middle right\nafter\n",
            {
                "hunks": [
                    {"old_text": "left", "new_text": "LEFT"},
                    {"old_text": "right", "new_text": "RIGHT"},
                ]
            },
        ),
    ],
)
def test_unified_diff_from_spans_parity_with_difflib(name: str, text: str, params: dict[str, Any]) -> None:
    updated, spans = replace_hunks_with_spans(text, params)
    actual = unified_diff_from_spans(text, spans, fromfile="a/sample.txt", tofile="b/sample.txt")
    expected = _full_unified_diff(text, updated, rel_path="sample.txt")
    assert actual == expected, f"mismatch for case {name}"
    if name == "adjacent_6_line_gap_merged":
        assert actual.count("@@ ") == 1
    elif name == "separated_7_line_gap_two_hunks":
        assert actual.count("@@ ") == 2
    elif name == "noop_single_hunk":
        assert actual == ""


def test_unified_diff_from_spans_64_hunks_and_direct_pure_insertion() -> None:
    # 64 hunks (MAX_HUNKS) with mixed insertions, deletions, and replacements
    lines = [f"rec_{i:04d} = {i}\n" for i in range(700)]
    text = "".join(lines)
    hunks = []
    for k in range(MAX_HUNKS):
        idx = k * 10 + 3
        if k % 3 == 0:
            hunks.append({"old_text": f"rec_{idx:04d} = {idx}\n", "new_text": f"rec_{idx:04d} = {idx}\nextra_{k}\n"})
        elif k % 3 == 1:
            hunks.append({"old_text": f"rec_{idx:04d} = {idx}\n", "new_text": ""})
        else:
            hunks.append({"old_text": f"rec_{idx:04d} = {idx}", "new_text": f"rec_{idx:04d} = UPDATED_{k}"})
    updated, spans = replace_hunks_with_spans(text, {"hunks": hunks})
    actual = unified_diff_from_spans(text, spans, fromfile="a/many.py", tofile="b/many.py")
    assert actual == _full_unified_diff(text, updated, rel_path="many.py")

    # Direct zero-width pure insertion span and empty spans
    base = "l1\nl2\nl3\nl4\nl5\n"
    ins_pos = base.index("l3\n")
    ins_new = base[:ins_pos] + "inserted\n" + base[ins_pos:]
    assert unified_diff_from_spans(
        base, [(ins_pos, ins_pos, "inserted\n")], fromfile="a/f.txt", tofile="b/f.txt"
    ) == _full_unified_diff(base, ins_new, rel_path="f.txt")
    assert unified_diff_from_spans(base, [], fromfile="a/f.txt", tofile="b/f.txt") == ""


async def test_apply_patch_uses_span_windowed_diff_without_full_file_unified_diff(
    mcp: McpEnv, monkeypatch,
) -> None:
    from src.codemode import bridge as bridge_mod

    target = mcp.workspace / "patched.py"
    original = "".join(f"val_{i:03d} = {i}\n" for i in range(40))
    target.write_text(original, encoding="utf-8")

    params = {
        "path": target.name,
        "hunks": [
            {"old_text": "val_005 = 5", "new_text": "val_005 = 500"},
            {"old_text": "val_030 = 30\n", "new_text": "val_030 = 300\nval_030_b = 301\n"},
        ],
    }
    expected_updated = replace_hunks(original, params)
    expected_diff = _full_unified_diff(original, expected_updated, rel_path=target.name)

    def fail_if_called(*args, **kwargs):
        raise AssertionError("difflib.unified_diff should not be called by _op_apply_patch")

    monkeypatch.setattr(bridge_mod.difflib, "unified_diff", fail_if_called)

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", atomic=True)
    dry_res = await bridge.dispatch("ws.apply_patch", {**params, "dry_run": True})
    assert dry_res == {"path": target.name, "dry_run": True, "diff": expected_diff}
    assert bridge.dry_run_diffs == [{"path": target.name, "created": False, "diff": expected_diff}]
    assert target.read_text(encoding="utf-8") == original

    real_res = await bridge.dispatch("ws.apply_patch", params)
    bridge.journal.finish(rollback=False)
    assert real_res["dry_run"] is False
    assert real_res["diff"] == expected_diff
    assert target.read_text(encoding="utf-8") == expected_updated


def test_span_windowed_diff_repetitive_20k_lines_compact_and_fast() -> None:
    import time

    # 4-line-cycle 20,000-line file: full-file difflib.unified_diff triggers autojunk (~1.1 MB bloat)
    rep4_lines = [f"    \"field_{i % 4}\": \"value_{i % 4}\",\n" for i in range(20_000)]
    rep4_lines[10_000] = "    \"target_key\": \"before_value\",\n"
    rep4_text = "".join(rep4_lines)
    _, rep4_spans = replace_hunks_with_spans(
        rep4_text,
        {"old_text": "\"target_key\": \"before_value\"", "new_text": "\"target_key\": \"after_value\""},
    )
    t0 = time.perf_counter()
    rep4_diff = unified_diff_from_spans(rep4_text, rep4_spans, fromfile="a/data.json", tofile="b/data.json")
    rep4_ms = (time.perf_counter() - t0) * 1000.0
    assert len(rep4_diff.encode("utf-8")) < 1024, f"autojunk bloat detected: {len(rep4_diff)} bytes"
    assert "@@ -9998,7 +9998,7 @@\n" in rep4_diff
    assert '-\t'.replace("\t", "    ") + '"target_key": "before_value",\n' in rep4_diff
    assert '+\t'.replace("\t", "    ") + '"target_key": "after_value",\n' in rep4_diff
    assert rep4_ms < 5.0, f"4-line-cycle 20k diff took {rep4_ms:.3f} ms (expected < 5 ms)"

    # 120-line-cycle 20,000-line file: full-file difflib.unified_diff takes ~930 ms
    rep120_lines = [f"row_{i % 120:03d} = {i % 120}\n" for i in range(20_000)]
    rep120_lines[10_000] = "target_120 = old\n"
    rep120_text = "".join(rep120_lines)
    _, rep120_spans = replace_hunks_with_spans(
        rep120_text,
        {"old_text": "target_120 = old", "new_text": "target_120 = new"},
    )
    t0 = time.perf_counter()
    rep120_diff = unified_diff_from_spans(rep120_text, rep120_spans, fromfile="a/rep.txt", tofile="b/rep.txt")
    rep120_ms = (time.perf_counter() - t0) * 1000.0
    assert "@@ -9998,7 +9998,7 @@\n" in rep120_diff
    assert "-target_120 = old\n+target_120 = new\n" in rep120_diff
    assert rep120_ms < 5.0, f"120-line-cycle 20k diff took {rep120_ms:.3f} ms (expected < 5 ms)"


@pytest.mark.parametrize("shift", [1, -1, 37, -37, 401, -401])
def test_windowed_diff_never_reports_shifted_lines_as_changes(shift: int) -> None:
    from src.codemode import bridge

    lines = [f"line-{i:04d}\n" for i in range(1, 3001)]
    old = "".join(lines)
    extra = [f"insert-{i:04d}\n" for i in range(abs(shift))]
    if shift > 0:
        new = "".join(extra) + old + "last\n"
        expected = ["+" + line for line in extra]
    else:
        new = "".join(lines[-shift:]) + "last\n"
        expected = ["-" + line for line in lines[:-shift]]
    diff = bridge._build_write_text_dry_run_diff(old, new, rel_path="shift.txt")
    changes = [
        line for line in diff.splitlines(keepends=True)
        if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))
    ]
    assert "已截断" in diff
    assert "-line-0400\n" not in diff if shift > 0 else "+line-0401\n" not in diff
    if abs(shift) < bridge._TRUNCATED_DRY_RUN_WINDOW_LINES:
        assert changes == expected
    else:
        # A window without a shared line cannot establish either edge of a hunk.
        assert changes == [] and "@@" not in diff
    assert len(diff) <= bridge.MAX_DRY_RUN_DIFF_CHARS + 256


def test_windowed_diff_omits_only_uncertain_tail_of_same_hunk() -> None:
    from src.codemode.bridge import _build_write_text_dry_run_diff

    lines = [f"line-{n:04d}\n" for n in range(3000)]
    new = ["first\n", *lines[:396], "near-edge\n", *lines[396:], "last\n"]
    diff = _build_write_text_dry_run_diff("".join(lines), "".join(new), rel_path="preview")
    assert "+first\n" in diff and "+near-edge\n" in diff and "已截断" in diff
    assert "-line-" not in diff
    assert "@@ -394,5 +395,6 @@" in diff


async def test_write_text_dry_run_localized_40k_edit_exact_and_fast(mcp: McpEnv) -> None:
    import time

    lines = [f"line_{i:05d} = value_{i:05d}\n" for i in range(40_000)]
    target = mcp.workspace / "localized_40k.txt"
    target.write_text("".join(lines), encoding="utf-8")

    modified = list(lines)
    modified[20_000] = "line_20000 = CHANGED\n"
    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", dry_run=True)

    t0 = time.perf_counter()
    res = await bridge.dispatch("ws.write_text", {"path": target.name, "content": "".join(modified), "dry_run": True})
    elapsed = time.perf_counter() - t0

    assert res["dry_run"] is True
    assert res["created"] is False
    assert elapsed < 1.0, f"localized 40k dry-run diff took {elapsed:.3f}s"
    assert res["diff"].startswith(f"--- a/{target.name}\n+++ b/{target.name}\n@@ -19998,7 +19998,7 @@\n")
    assert "-line_20000 = value_20000\n+line_20000 = CHANGED\n" in res["diff"]
    assert "已截断" not in res["diff"]


async def test_write_text_dry_run_scattered_40k_edits_bounded_and_fast(mcp: McpEnv) -> None:
    import time

    from src.codemode import bridge as bridge_mod

    lines = [f"line_{i:05d} = value_{i:05d}\n" for i in range(40_000)]
    target = mcp.workspace / "scattered_40k.txt"
    target.write_text("".join(lines), encoding="utf-8")

    modified = "".join(f"line_{i:05d} = EDIT_{i:05d}\n" if i % 20 == 0 else ln for i, ln in enumerate(lines))
    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", dry_run=True)

    t0 = time.perf_counter()
    res = await bridge.dispatch("ws.write_text", {"path": target.name, "content": modified, "dry_run": True})
    elapsed = time.perf_counter() - t0

    assert res["dry_run"] is True
    assert elapsed < 1.0, f"scattered 40k dry-run diff took {elapsed:.3f}s"
    assert res["diff"].startswith(f"--- a/{target.name}\n+++ b/{target.name}\n")
    assert "-line_00000 = value_00000\n+line_00000 = EDIT_00000\n" in res["diff"]
    assert "已截断" in res["diff"]
    assert "39981 -> 39981 行" in res["diff"]
    assert len(res["diff"]) <= bridge_mod.MAX_DRY_RUN_DIFF_CHARS + 256


async def test_write_text_dry_run_new_48k_file_capped(mcp: McpEnv) -> None:
    from src.codemode import bridge as bridge_mod

    content = "".join(f"new_line_{i:05d} = payload_{i:05d}\n" for i in range(48_000))
    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", dry_run=True)

    res = await bridge.dispatch("ws.write_text", {"path": "new_48k.txt", "content": content, "dry_run": True})

    assert res["dry_run"] is True
    assert res["created"] is True
    assert res["diff"].startswith("--- a/new_48k.txt\n+++ b/new_48k.txt\n@@ -0,0 +1,48000 @@\n+new_line_00000")
    assert res["diff"].endswith(bridge_mod._DRY_RUN_DIFF_TRUNCATED_SUFFIX)
    assert len(res["diff"]) <= bridge_mod.MAX_DRY_RUN_DIFF_CHARS + len(bridge_mod._DRY_RUN_DIFF_TRUNCATED_SUFFIX)


async def test_write_text_dry_run_identical_rewrite_skips_diff(mcp: McpEnv, monkeypatch) -> None:
    from src.codemode import bridge as bridge_mod

    text = "".join(f"row_{i:05d}\n" for i in range(40_000))
    target = mcp.workspace / "identical_40k.txt"
    target.write_bytes(text.replace("\n", "\r\n").encode("utf-8"))

    def fail_if_called(*args, **kwargs):
        raise AssertionError("difflib.unified_diff should not be called for identical rewrites")

    monkeypatch.setattr(bridge_mod.difflib, "unified_diff", fail_if_called)

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", dry_run=True)
    res_lf = await bridge.dispatch("ws.write_text", {"path": target.name, "content": text, "dry_run": True})
    res_crlf = await bridge.dispatch(
        "ws.write_text",
        {"path": target.name, "content": text.replace("\n", "\r\n"), "dry_run": True},
    )
    assert res_lf["diff"] == ""
    assert res_crlf["diff"] == ""


async def test_write_text_dry_run_edge_cases(mcp: McpEnv) -> None:
    from src.codemode import bridge as bridge_mod

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", dry_run=True)

    # 1. Empty-to-empty rewrite
    empty_file = mcp.workspace / "empty.txt"
    empty_file.write_text("", encoding="utf-8")
    empty_res = await bridge.dispatch("ws.write_text", {"path": empty_file.name, "content": "", "dry_run": True})
    assert empty_res["diff"] == ""

    # 2. Large file without trailing newline (edit last line without trailing newline)
    no_nl_lines = [f"item_{i:05d} = ok\n" for i in range(5_000)]
    no_nl_lines.append("tail_line = before")
    no_nl_file = mcp.workspace / "no_trailing_nl.txt"
    no_nl_file.write_text("".join(no_nl_lines), encoding="utf-8")

    edited_no_nl = list(no_nl_lines)
    edited_no_nl[-1] = "tail_line = after"
    res_no_nl = await bridge.dispatch(
        "ws.write_text",
        {"path": no_nl_file.name, "content": "".join(edited_no_nl), "dry_run": True},
    )
    assert "@@ -4998,4 +4998,4 @@\n" in res_no_nl["diff"]
    assert "-tail_line = before+tail_line = after" in res_no_nl["diff"]

    # 3. Binary preimage containing NUL bytes treated as empty text
    bin_file = mcp.workspace / "binary.dat"
    bin_file.write_bytes(b"\x00\x01\x02binary-preimage")
    large_text = "".join(f"text_line_{i:05d} = payload\n" for i in range(15_000))
    bin_res = await bridge.dispatch("ws.write_text", {"path": bin_file.name, "content": large_text, "dry_run": True})
    assert bin_res["created"] is False
    assert bin_res["diff"].startswith("--- a/binary.dat\n+++ b/binary.dat\n@@ -0,0 +1,15000 @@\n+text_line_00000")
    assert len(bin_res["diff"]) <= bridge_mod.MAX_DRY_RUN_DIFF_CHARS + len(bridge_mod._DRY_RUN_DIFF_TRUNCATED_SUFFIX)


async def test_write_text_dry_run_does_not_hold_write_lock(mcp: McpEnv, monkeypatch) -> None:
    from src.codemode import bridge as bridge_mod
    from src.codemode.transaction import WRITE_LOCK

    target = mcp.workspace / "lock_check.txt"
    target.write_text("alpha\nbeta\n", encoding="utf-8")

    lock_was_free: list[bool] = []
    real_builder = bridge_mod._build_write_text_dry_run_diff

    def spy_builder(old_text: str, new_text: str, *, rel_path: str) -> str:
        acquired = WRITE_LOCK.acquire(blocking=False)
        if acquired:
            WRITE_LOCK.release()
        lock_was_free.append(acquired)
        return real_builder(old_text, new_text, rel_path=rel_path)

    monkeypatch.setattr(bridge_mod, "_build_write_text_dry_run_diff", spy_builder)

    bridge = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", atomic=True)
    res = await bridge.dispatch(
        "ws.write_text",
        {"path": target.name, "content": "alpha\ngamma\n", "dry_run": True},
    )
    assert res["dry_run"] is True
    assert lock_was_free == [True]

    # Aborted atomic transaction must still reject dry-run writes.
    bridge.aborted = True
    with pytest.raises(PermissionError, match="transaction already aborted or closed"):
        await bridge.dispatch(
            "ws.write_text",
            {"path": target.name, "content": "alpha\ndelta\n", "dry_run": True},
        )
    if bridge.journal is not None:
        bridge.journal.finish(rollback=True)


def test_unified_diff_from_spans_bounds_large_spans_and_char_cap() -> None:
    from src.codemode import bridge as bridge_mod

    # 1. Span larger than _MAX_DRY_RUN_SPAN_LINES is windowed before SequenceMatcher.
    old_3k = "".join(f"old_{i:04d} = {i}\n" for i in range(3_000))
    new_3k = "".join(f"new_{i:04d} = {i}\n" for i in range(3_000))
    windowed_diff = unified_diff_from_spans(
        old_3k,
        [(0, len(old_3k), new_3k)],
        fromfile="a/large.py",
        tofile="b/large.py",
        max_chars=bridge_mod.MAX_DRY_RUN_DIFF_CHARS,
        max_span_lines=bridge_mod._MAX_DRY_RUN_SPAN_LINES,
        window_lines=bridge_mod._TRUNCATED_DRY_RUN_WINDOW_LINES,
    )
    assert windowed_diff.startswith("--- a/large.py\n+++ b/large.py\n")
    assert "-old_0000 = 0\n" in windowed_diff
    assert "+new_0000 = 0\n" in windowed_diff
    assert "-old_2999 = 2999\n" not in windowed_diff
    assert "已截断" in windowed_diff
    assert "3000 -> 3000 行" in windowed_diff
    assert "400/400 行窗口" in windowed_diff
    assert len(windowed_diff) <= bridge_mod.MAX_DRY_RUN_DIFF_CHARS + 256

    # 2. Large span where changes happen only after the preview window still emits a summary.
    late_new_lines = [f"old_{i:04d} = {i}\n" for i in range(3_000)]
    late_new_lines[2_999] = "changed_tail = 2999\n"
    late_diff = unified_diff_from_spans(
        old_3k,
        [(0, len(old_3k), "".join(late_new_lines))],
        fromfile="a/late.py",
        tofile="b/late.py",
        max_chars=bridge_mod.MAX_DRY_RUN_DIFF_CHARS,
        max_span_lines=bridge_mod._MAX_DRY_RUN_SPAN_LINES,
        window_lines=bridge_mod._TRUNCATED_DRY_RUN_WINDOW_LINES,
    )
    assert "已截断" in late_diff
    assert "3000 -> 3000 行" in late_diff

    # 3. Character cap stops formatting early even when line count is small.
    long_old = "".join(f"L{i}_" + ("a" * 2_000) + "\n" for i in range(10))
    long_new = "".join(f"L{i}_" + ("b" * 2_000) + "\n" for i in range(10))
    capped_diff = unified_diff_from_spans(
        long_old,
        [(0, len(long_old), long_new)],
        fromfile="a/wide.txt",
        tofile="b/wide.txt",
        max_chars=1_024,
        max_span_lines=bridge_mod._MAX_DRY_RUN_SPAN_LINES,
        window_lines=bridge_mod._TRUNCATED_DRY_RUN_WINDOW_LINES,
        truncated_suffix=bridge_mod._PATCH_DIFF_TRUNCATED_SUFFIX,
    )
    assert capped_diff.endswith(bridge_mod._PATCH_DIFF_TRUNCATED_SUFFIX)
    assert len(capped_diff) <= 1_024 + len(bridge_mod._PATCH_DIFF_TRUNCATED_SUFFIX)


async def test_aggregate_dry_run_diffs_budget_across_apply_patch_and_write_text(mcp: McpEnv) -> None:
    import json

    from src.codemode import bridge as bridge_mod

    for i in range(4):
        (mcp.workspace / f"f{i}.txt").write_text(
            "".join(f"f{i}_line_{j:02d} = {'x' * 40}\n" for j in range(15)),
            encoding="utf-8",
            newline="\n",
        )

    bridge = WorkspaceBridge(
        mcp.deps,
        mcp.workspace,
        access_mode="read_write",
        dry_run=True,
        max_dry_run_diffs_total_chars=1_200,
    )

    # Entry 0 via apply_patch: fits within budget? Or trims if > 1200. Let's make each diff ~700 chars.
    res0 = await bridge.dispatch(
        "ws.apply_patch",
        {
            "path": "f0.txt",
            "old_text": "".join(f"f0_line_{j:02d} = {'x' * 40}\n" for j in range(5)),
            "new_text": "".join(f"f0_line_{j:02d} = {'y' * 40}\n" for j in range(5)),
            "dry_run": True,
        },
    )
    res1 = await bridge.dispatch(
        "ws.apply_patch",
        {
            "path": "f1.txt",
            "old_text": "".join(f"f1_line_{j:02d} = {'x' * 40}\n" for j in range(10)),
            "new_text": "".join(f"f1_line_{j:02d} = {'y' * 40}\n" for j in range(10)),
            "dry_run": True,
        },
    )
    res2 = await bridge.dispatch(
        "ws.write_text",
        {
            "path": "f2.txt",
            "content": "".join(f"f2_line_{j:02d} = {'z' * 40}\n" for j in range(15)),
            "dry_run": True,
        },
    )
    res3 = await bridge.dispatch(
        "ws.write_text",
        {
            "path": "f3_new.txt",
            "content": "brand new content\n",
            "dry_run": True,
        },
    )
    # Identical rewrite after budget exhaustion keeps empty diff.
    same_content = (mcp.workspace / "f3.txt").read_text(encoding="utf-8")
    await bridge.dispatch("ws.write_text", {"path": "f3.txt", "content": same_content, "dry_run": True})

    assert len(bridge.dry_run_diffs) == 5
    # First entry fits verbatim.
    assert bridge.dry_run_diffs[0] == {"path": "f0.txt", "created": False, "diff": res0["diff"]}
    # Second entry exceeds remaining budget and is trimmed.
    assert bridge.dry_run_diffs[1]["path"] == "f1.txt"
    assert bridge.dry_run_diffs[1]["diff"].endswith(bridge_mod._DRY_RUN_DIFF_BUDGET_EXCEEDED_SUFFIX)
    assert len(bridge.dry_run_diffs[1]["diff"]) < len(res1["diff"])
    # Subsequent entries from write_text get compact omitted notices with preserved metadata.
    assert bridge.dry_run_diffs[2] == {
        "path": "f2.txt",
        "created": False,
        "diff": bridge_mod._DRY_RUN_DIFF_BUDGET_OMITTED_NOTICE,
    }
    assert bridge.dry_run_diffs[3] == {
        "path": "f3_new.txt",
        "created": True,
        "diff": bridge_mod._DRY_RUN_DIFF_BUDGET_OMITTED_NOTICE,
    }
    assert bridge.dry_run_diffs[4] == {"path": "f3.txt", "created": False, "diff": ""}
    # Individual RPC return values remain intact.
    assert res2["diff"].startswith("--- a/f2.txt\n+++ b/f2.txt\n")
    assert res3["created"] is True
    # Total serialized dry_run_diffs stays tightly bounded.
    total_bytes = len(json.dumps(bridge.dry_run_diffs, ensure_ascii=False).encode("utf-8"))
    assert total_bytes < 2_500


async def test_apply_patch_near_quota_2mib_succeeds_through_isolated_runner(mcp: McpEnv) -> None:
    import json

    from src.codemode.runner import IsolatedRunner

    old_text = "".join(f"line_{i:05d} = {'A' * 65}\n" for i in range(26_000))
    new_text = "".join(f"line_{i:05d} = {'B' * 65}\n" for i in range(26_000))
    target = mcp.workspace / "near_quota_26k.txt"
    target.write_text(old_text, encoding="utf-8", newline="\n")

    script = (
        "text = ws.read_text('near_quota_26k.txt')\n"
        "updated = text.replace('A' * 65, 'B' * 65)\n"
        "res = ws.apply_patch('near_quota_26k.txt', old_text=text, new_text=updated)\n"
        "emit('res', {\n"
        "    'path': res['path'],\n"
        "    'dry_run': res['dry_run'],\n"
        "    'bytes': res.get('bytes'),\n"
        "    'undo_id': res.get('undo_id'),\n"
        "    'diff_len': len(res['diff']),\n"
        "    'diff_tail': res['diff'][-200:],\n"
        "})\n"
    )
    runner = IsolatedRunner()

    def _recording_handler(bridge: WorkspaceBridge, frames: list[int]):
        async def _handler(method: str, params: dict[str, Any]) -> Any:
            outcome = await bridge.dispatch(method, params)
            if method == "ws.apply_patch":
                frame = json.dumps(
                    {"jsonrpc": "2.0", "id": 1, "result": outcome},
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                frames.append(len(frame.encode("utf-8")))
            return outcome

        return _handler

    # 1. dry_run=True
    bridge_dry = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", dry_run=True)
    dry_frames: list[int] = []
    dry_run = await runner.run(
        script,
        workspace_root=mcp.workspace,
        rpc_handler=_recording_handler(bridge_dry, dry_frames),
    )
    assert dry_run.ok, f"dry_run IsolatedRunner failed: {dry_run.error_type}: {dry_run.error_message}"
    dry_res = dry_run.emitted["res"]
    assert dry_res["path"] == target.name
    assert dry_res["dry_run"] is True
    assert "已截断" in dry_res["diff_tail"]
    assert "26000 -> 26000 行" in dry_res["diff_tail"]
    assert len(dry_frames) == 1 and dry_frames[0] < 300 * 1024
    assert target.read_text(encoding="utf-8") == old_text

    # 2. dry_run=False
    bridge_real = WorkspaceBridge(mcp.deps, mcp.workspace, access_mode="read_write", dry_run=False)
    real_frames: list[int] = []
    real_run = await runner.run(
        script,
        workspace_root=mcp.workspace,
        rpc_handler=_recording_handler(bridge_real, real_frames),
    )
    assert real_run.ok, f"real IsolatedRunner failed: {real_run.error_type}: {real_run.error_message}"
    real_res = real_run.emitted["res"]
    assert real_res["path"] == target.name
    assert real_res["dry_run"] is False
    assert real_res["bytes"] == len(new_text.encode("utf-8"))
    assert real_res["undo_id"]
    assert "已截断" in real_res["diff_tail"]
    assert len(real_frames) == 1 and real_frames[0] < 300 * 1024
    assert target.read_text(encoding="utf-8") == new_text

