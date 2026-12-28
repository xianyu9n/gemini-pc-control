"""Unit tests for the offline, read-only unkernel Linux sandbox MCP tool."""

from __future__ import annotations

import asyncio
import errno
import json
import os
import shutil
import stat as stat_mod
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from src.config import Settings, StateStore
from src.mcp_server import tools_fs, tools_sandbox
from src.mcp_server.proc import ProcessResult
from src.mcp_server.server import build_service
from src.security.action_summarizer import summarize_action
from src.security.sandbox import SecurityError, is_reparse_or_symlink


def _make_deps(tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "hello.txt").write_text("hello world\n", encoding="utf-8")
    settings = Settings.from_env(
        {"DEFAULT_WORKSPACES": str(ws)},
        data_dir=tmp_path / "data",
        log_dir=tmp_path / "logs",
    )
    store = StateStore.create(tmp_path / "data" / "state.json", [str(ws)])
    service = build_service(settings, store)
    return service, ws


def test_parse_node_version() -> None:
    assert tools_sandbox.parse_node_version("v24.24.0") == (24, 24, 0)
    assert tools_sandbox.parse_node_version("24.20.1") == (24, 20, 1)
    assert tools_sandbox.parse_node_version("not-a-version") is None


def test_find_node24_executable_picks_highest_nvm_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("UNKERNEL_NODE_PATH", raising=False)
    nvm_dir = tmp_path / "nvm"
    node_bin = "node.exe" if tools_sandbox.os.name == "nt" else "node"
    for ver in ("v22.22.3", "v24.19.0", "v24.20.0", "v24.24.0"):
        d = nvm_dir / ver
        d.mkdir(parents=True)
        (d / node_bin).write_text("", encoding="utf-8")

    monkeypatch.setenv("NVM_HOME", str(nvm_dir))
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setattr(tools_sandbox.shutil, "which", lambda _name: None)

    found = tools_sandbox.find_node24_executable()
    assert found == nvm_dir / "v24.24.0" / node_bin


def test_find_node24_executable_missing_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("UNKERNEL_NODE_PATH", raising=False)
    monkeypatch.setenv("NVM_HOME", str(tmp_path / "empty_nvm"))
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setattr(tools_sandbox.shutil, "which", lambda _name: None)

    with pytest.raises(ToolError, match="Node.js >= 24.20"):
        tools_sandbox.find_node24_executable()


def test_summarize_action_for_run_linux_sandbox(tmp_path: Path) -> None:
    ws = str(tmp_path)
    s1 = summarize_action("run_linux_sandbox", {"command": "uname -a"}, workspaces=[ws])
    assert s1.category == "linux_sandbox_read"
    assert "uname -a" in s1.summary

    s2 = summarize_action(
        "run_linux_sandbox",
        {"command": "ls /work", "workspace_root": ws},
        workspaces=[ws],
    )
    assert s2.category == "linux_sandbox_read"
    assert "只读挂载" in s2.summary


@pytest.mark.asyncio
async def test_run_linux_sandbox_rejects_out_of_whitelist_workspace(tmp_path: Path) -> None:
    service, _ws = _make_deps(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()

    with pytest.raises(ToolError):
        await tools_sandbox.run_linux_sandbox(
            service.deps,
            command="ls /work",
            workspace_root=str(outside),
        )


@pytest.mark.asyncio
async def test_run_linux_sandbox_rejects_empty_command_and_bad_distro(tmp_path: Path) -> None:
    service, _ws = _make_deps(tmp_path)

    with pytest.raises(ToolError, match="command 不能为空"):
        await tools_sandbox.run_linux_sandbox(service.deps, command="   ")

    with pytest.raises(ToolError, match="distro"):
        await tools_sandbox.run_linux_sandbox(
            service.deps,
            command="uname -a",
            distro="debian",  # type: ignore[arg-type]
        )


@pytest.mark.asyncio
async def test_run_linux_sandbox_respects_tool_switch(tmp_path: Path) -> None:
    service, _ws = _make_deps(tmp_path)
    switches = dict(service.deps.state.get("tool_switches"))
    switches["run_linux_sandbox"] = False
    service.deps.state.set(tool_switches=switches)

    with pytest.raises(ToolError, match="run_linux_sandbox"):
        await tools_sandbox.run_linux_sandbox(service.deps, command="uname -a")


@pytest.mark.asyncio
async def test_run_linux_sandbox_mocked_success_and_payload(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, ws = _make_deps(tmp_path)
    fake_node = tmp_path / "node.exe"
    fake_node.write_text("", encoding="utf-8")
    fake_pkg = tmp_path / "unkernel_pkg"
    (fake_pkg / "dist").mkdir(parents=True)
    (fake_pkg / "dist" / "node.mjs").write_text("", encoding="utf-8")

    monkeypatch.setattr(tools_sandbox, "find_node24_executable", lambda: fake_node)
    monkeypatch.setattr(tools_sandbox, "find_unkernel_package_dir", lambda: fake_pkg)

    captured: dict[str, Any] = {}

    async def _fake_run_process(argv: list[str], cwd: Path, timeout: int) -> ProcessResult:
        captured["argv"] = argv
        captured["cwd"] = cwd
        captured["timeout"] = timeout
        payload_out = {
            "ok": True,
            "exit_code": 0,
            "signal": None,
            "stdout": "Linux unkernel 7.3.8+\n",
            "stderr": "",
        }
        return ProcessResult(
            exit_code=0,
            stdout=f"boot noise\n__UNKERNEL_RESULT__:{json.dumps(payload_out)}\n",
            stderr="",
            duration_ms=123.4,
            timed_out=False,
            truncated=False,
        )

    monkeypatch.setattr(tools_sandbox, "run_process", _fake_run_process)

    result = await tools_sandbox.run_linux_sandbox(
        service.deps,
        command="uname -a",
        workspace_root=str(ws),
        distro="none",
        timeout_sec=15,
        memory_mib=128,
    )

    assert result["ok"] is True
    assert result["exit_code"] == 0
    assert result["stdout"] == "Linux unkernel 7.3.8+\n"
    assert result["read_only"] is True
    assert result["network"] is False
    assert result["mount_point"] == "/work"
    assert result["workspace_root"] == str(ws.resolve())
    assert result["workspace_truncated"] is False
    assert result["timed_out"] is False

    sent_payload = json.loads(captured["argv"][2])
    assert sent_payload["command"] == "uname -a"
    assert sent_payload["workspace_root"] == str(ws.resolve())
    assert sent_payload["memory_mib"] == 128
    assert sent_payload["timeout_sec"] == 15


@pytest.mark.asyncio
async def test_run_linux_sandbox_handles_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, _ws = _make_deps(tmp_path)
    fake_node = tmp_path / "node.exe"
    fake_node.write_text("", encoding="utf-8")
    fake_pkg = tmp_path / "unkernel_pkg"
    (fake_pkg / "dist").mkdir(parents=True)
    (fake_pkg / "dist" / "node.mjs").write_text("", encoding="utf-8")

    monkeypatch.setattr(tools_sandbox, "find_node24_executable", lambda: fake_node)
    monkeypatch.setattr(tools_sandbox, "find_unkernel_package_dir", lambda: fake_pkg)

    async def _fake_timeout(argv: list[str], cwd: Path, timeout: int) -> ProcessResult:
        return ProcessResult(
            exit_code=None,
            stdout="",
            stderr="killed",
            duration_ms=20000.0,
            timed_out=True,
            truncated=False,
        )

    monkeypatch.setattr(tools_sandbox, "run_process", _fake_timeout)

    result = await tools_sandbox.run_linux_sandbox(
        service.deps,
        command="sleep 999",
        timeout_sec=5,
    )
    assert result["ok"] is False
    assert result["infra_error"] is True
    assert result["workspace_truncated"] is False
    assert result["timed_out"] is True
    assert "超时" in result["error"]
    infra_events = [e for e in service.deps.audit.tail(10) if e["event"] == "linux_sandbox_infra_error"]
    assert infra_events and infra_events[-1]["error"] == "timeout"


def test_is_reparse_or_symlink_detects_symlinks_and_windows_reparse_points(tmp_path: Path) -> None:
    regular = tmp_path / "regular.txt"
    regular.write_text("ok", encoding="utf-8")
    assert is_reparse_or_symlink(regular) is False
    assert tools_fs._is_reparse_or_symlink is is_reparse_or_symlink

    fake_reparse_stat = SimpleNamespace(
        st_mode=stat_mod.S_IFDIR | 0o755,
        st_file_attributes=getattr(stat_mod, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400),
    )
    assert is_reparse_or_symlink(regular, st=fake_reparse_stat) is True  # type: ignore[arg-type]

    link = tmp_path / "link.txt"
    try:
        os.symlink(regular, link)
    except OSError:
        pytest.skip("symlinks not permitted in this environment")
    assert is_reparse_or_symlink(link) is True


def test_stage_filtered_workspace_excludes_protected_files_and_symlinks(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "hello.txt").write_text("hello world\n", encoding="utf-8")
    (ws / ".env.example").write_text("EXAMPLE=1\n", encoding="utf-8")
    (ws / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (ws / ".env.local").write_text("LOCAL_SECRET=1\n", encoding="utf-8")
    (ws / ".Env.Prod").write_text("CASE_SECRET=1\n", encoding="utf-8")
    sub = ws / "sub"
    sub.mkdir()
    (sub / "ok.txt").write_text("nested ok\n", encoding="utf-8")
    (sub / ".env.staging").write_text("NESTED_SECRET=1\n", encoding="utf-8")

    data_dir = ws / "data"
    data_dir.mkdir()
    (data_dir / "oauth_store.json").write_text('{"token":"secret"}\n', encoding="utf-8")

    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.txt"
    outside_file.write_text("OUTSIDE_CANARY\n", encoding="utf-8")

    symlinks_created = False
    try:
        os.symlink(outside_file, ws / "escape_link")
        os.symlink(outside_dir, ws / "escape_dir_link")
        os.symlink(tmp_path / "nonexistent_target", ws / "broken_link")
        symlinks_created = True
    except OSError:
        pass

    settings = Settings.from_env(
        {"DEFAULT_WORKSPACES": str(ws)},
        data_dir=data_dir,
        log_dir=tmp_path / "logs",
    )
    store = StateStore.create(tmp_path / "state.json", [str(ws)])
    service = build_service(settings, store)

    staged = tools_sandbox._stage_filtered_workspace(ws.resolve(), service.deps.sandbox)
    try:
        assert staged.truncated is False
        assert (staged.root / "hello.txt").read_text(encoding="utf-8") == "hello world\n"
        assert (staged.root / ".env.example").read_text(encoding="utf-8") == "EXAMPLE=1\n"
        assert (staged.root / "sub" / "ok.txt").read_text(encoding="utf-8") == "nested ok\n"

        assert not (staged.root / ".env").exists()
        assert not (staged.root / ".env.local").exists()
        assert not (staged.root / ".Env.Prod").exists()
        assert not (staged.root / "sub" / ".env.staging").exists()
        assert not (staged.root / "data").exists()
        assert not (staged.root / "data" / "oauth_store.json").exists()
        if symlinks_created:
            assert not (staged.root / "escape_link").exists()
            assert not (staged.root / "escape_dir_link").exists()
            assert not (staged.root / "broken_link").exists()
    finally:
        tools_sandbox._cleanup_staged_workspace(staged.root)
    assert not staged.root.exists()


def test_stage_filtered_workspace_respects_file_dir_and_byte_caps(tmp_path: Path) -> None:
    service, ws = _make_deps(tmp_path)
    (ws / "a.txt").write_bytes(b"a" * 10)
    (ws / "b.txt").write_bytes(b"b" * 10)
    (ws / "c.txt").write_bytes(b"c" * 50)
    (ws / "d1").mkdir()
    (ws / "d2").mkdir()

    staged_files = tools_sandbox._stage_filtered_workspace(
        ws.resolve(),
        service.deps.sandbox,
        max_files=2,
        max_total_bytes=25,
    )
    try:
        copied = sorted(p.name for p in staged_files.root.iterdir() if p.is_file())
        assert len(copied) == 2
        assert "c.txt" not in copied
        assert staged_files.truncated is True
    finally:
        tools_sandbox._cleanup_staged_workspace(staged_files.root)

    staged_dirs = tools_sandbox._stage_filtered_workspace(
        ws.resolve(),
        service.deps.sandbox,
        max_dirs=1,
    )
    try:
        copied_dirs = sorted(p.name for p in staged_dirs.root.iterdir() if p.is_dir())
        assert len(copied_dirs) == 1
        assert staged_dirs.truncated is True
    finally:
        tools_sandbox._cleanup_staged_workspace(staged_dirs.root)

    staged_bytes = tools_sandbox._stage_filtered_workspace(
        ws.resolve(),
        service.deps.sandbox,
        max_total_bytes=25,
    )
    try:
        assert not (staged_bytes.root / "c.txt").exists()
        assert staged_bytes.truncated is True
    finally:
        tools_sandbox._cleanup_staged_workspace(staged_bytes.root)


def test_stage_filtered_workspace_skips_skip_dirs_without_starving_source_files(tmp_path: Path) -> None:
    service, ws = _make_deps(tmp_path)
    for skip_name in (".git", ".venv", "node_modules", "__pycache__"):
        skip_dir = ws / skip_name / "nested"
        skip_dir.mkdir(parents=True)
        for idx in range(5):
            (skip_dir / f"blob_{idx}.bin").write_bytes(b"x" * 100)

    src_dir = ws / "src"
    src_dir.mkdir()
    (src_dir / "app.py").write_text("print('ok')\n", encoding="utf-8")
    tests_dir = ws / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_app.py").write_text("assert True\n", encoding="utf-8")

    # Tight caps that can only hold the real project files (hello.txt + src/app.py + tests/test_app.py)
    # and would be exhausted immediately if .git / .venv / node_modules / __pycache__ were traversed.
    staged = tools_sandbox._stage_filtered_workspace(
        ws.resolve(),
        service.deps.sandbox,
        max_files=3,
        max_dirs=2,
        max_total_bytes=200,
    )
    try:
        assert staged.truncated is False
        assert (staged.root / "hello.txt").is_file()
        assert (staged.root / "src" / "app.py").read_text(encoding="utf-8") == "print('ok')\n"
        assert (staged.root / "tests" / "test_app.py").read_text(encoding="utf-8") == "assert True\n"
        for skip_name in (".git", ".venv", "node_modules", "__pycache__"):
            assert not (staged.root / skip_name).exists()
    finally:
        tools_sandbox._cleanup_staged_workspace(staged.root)


@pytest.mark.asyncio
async def test_run_linux_sandbox_surfaces_workspace_truncated_flag(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, ws = _make_deps(tmp_path)
    (ws / "extra1.txt").write_text("1", encoding="utf-8")
    (ws / "extra2.txt").write_text("2", encoding="utf-8")

    fake_node = tmp_path / "node.exe"
    fake_node.write_text("", encoding="utf-8")
    fake_pkg = tmp_path / "unkernel_pkg"
    (fake_pkg / "dist").mkdir(parents=True)
    (fake_pkg / "dist" / "node.mjs").write_text("", encoding="utf-8")

    monkeypatch.setattr(tools_sandbox, "find_node24_executable", lambda: fake_node)
    monkeypatch.setattr(tools_sandbox, "find_unkernel_package_dir", lambda: fake_pkg)
    orig_stage = tools_sandbox._stage_filtered_workspace
    monkeypatch.setattr(
        tools_sandbox,
        "_stage_filtered_workspace",
        lambda source_root, sandbox: orig_stage(source_root, sandbox, max_files=1),
    )

    async def _fake_run_process(argv: list[str], cwd: Path, timeout: int) -> ProcessResult:
        payload_out = {"ok": True, "exit_code": 0, "signal": None, "stdout": "ok\n", "stderr": ""}
        return ProcessResult(
            exit_code=0,
            stdout=f"__UNKERNEL_RESULT__:{json.dumps(payload_out)}\n",
            stderr="",
            duration_ms=10.0,
            timed_out=False,
            truncated=False,
        )

    monkeypatch.setattr(tools_sandbox, "run_process", _fake_run_process)

    result = await tools_sandbox.run_linux_sandbox(
        service.deps,
        command="ls /work",
        workspace_root=str(ws),
    )
    assert result["ok"] is True
    assert result["workspace_truncated"] is True


@pytest.mark.asyncio
async def test_run_linux_sandbox_cleans_up_staged_dir_on_timeout_and_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, ws = _make_deps(tmp_path)
    fake_node = tmp_path / "node.exe"
    fake_node.write_text("", encoding="utf-8")
    fake_pkg = tmp_path / "unkernel_pkg"
    (fake_pkg / "dist").mkdir(parents=True)
    (fake_pkg / "dist" / "node.mjs").write_text("", encoding="utf-8")

    monkeypatch.setattr(tools_sandbox, "find_node24_executable", lambda: fake_node)
    monkeypatch.setattr(tools_sandbox, "find_unkernel_package_dir", lambda: fake_pkg)

    seen_mount_roots: list[Path] = []

    async def _fake_timeout(argv: list[str], cwd: Path, timeout: int) -> ProcessResult:
        payload = json.loads(argv[2])
        mount_root = Path(payload["mount_root"])
        assert mount_root.is_dir()
        seen_mount_roots.append(mount_root)
        return ProcessResult(
            exit_code=None,
            stdout="",
            stderr="killed",
            duration_ms=1000.0,
            timed_out=True,
            truncated=False,
        )

    monkeypatch.setattr(tools_sandbox, "run_process", _fake_timeout)
    res = await tools_sandbox.run_linux_sandbox(service.deps, command="sleep 9", workspace_root=str(ws))
    assert res["timed_out"] is True
    assert len(seen_mount_roots) == 1
    assert not seen_mount_roots[0].exists()

    async def _fake_crash(argv: list[str], cwd: Path, timeout: int) -> ProcessResult:
        payload = json.loads(argv[2])
        mount_root = Path(payload["mount_root"])
        assert mount_root.is_dir()
        seen_mount_roots.append(mount_root)
        raise RuntimeError("boom")

    monkeypatch.setattr(tools_sandbox, "run_process", _fake_crash)
    with pytest.raises(ToolError, match="boom"):
        await tools_sandbox.run_linux_sandbox(service.deps, command="ls", workspace_root=str(ws))
    assert len(seen_mount_roots) == 2
    assert not seen_mount_roots[1].exists()


@pytest.mark.asyncio
async def test_run_linux_sandbox_node_stub_excludes_env_data_and_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node executable not available on PATH")

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "hello.txt").write_text("hello world\n", encoding="utf-8")
    (ws / ".env.example").write_text("PUBLIC=1\n", encoding="utf-8")
    (ws / ".env").write_text("SANDBOX_MARKER=INERT_ENV_CANARY\n", encoding="utf-8")
    (ws / ".env.local").write_text("LOCAL_CANARY=1\n", encoding="utf-8")
    data_dir = ws / "data"
    data_dir.mkdir()
    (data_dir / "oauth_store.json").write_text('{"access_token":"canary"}\n', encoding="utf-8")

    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_text("OUTSIDE_SECRET_CANARY\n", encoding="utf-8")
    symlink_created = False
    try:
        os.symlink(outside_file, ws / "escape_link")
        symlink_created = True
    except OSError:
        pass

    settings = Settings.from_env(
        {"DEFAULT_WORKSPACES": str(ws)},
        data_dir=data_dir,
        log_dir=tmp_path / "logs",
    )
    store = StateStore.create(tmp_path / "state.json", [str(ws)])
    service = build_service(settings, store)

    # Confirm baseline read_file blocks .env and outside symlink.
    with pytest.raises((SecurityError, ToolError)):
        tools_fs.read_file(service.deps, str(ws / ".env"))
    if symlink_created:
        with pytest.raises((SecurityError, ToolError)):
            tools_fs.read_file(service.deps, str(ws / "escape_link"))

    # Create a local unkernel package stub that records the hostDir passed to nodeFs.
    stub_pkg = tmp_path / "unkernel_stub"
    (stub_pkg / "dist").mkdir(parents=True)
    (stub_pkg / "dist" / "node.mjs").write_text(
        """
import fs from "node:fs";
import path from "node:path";

function walk(dir, base = "") {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const rel = base ? `${base}/${entry.name}` : entry.name;
    out.push(rel);
    if (entry.isDirectory()) {
      out.push(...walk(path.join(dir, entry.name), rel));
    }
  }
  return out.sort();
}

export function nodeFs(hostDir) {
  return { hostDir, entries: walk(hostDir) };
}

export async function fetchDistro() {
  return {};
}

export async function createKernel() {
  let mounted = null;
  return {
    async mount(target, backend, opts) {
      mounted = { target, hostDir: backend.hostDir, entries: backend.entries, readOnly: opts.readOnly };
    },
    async exec() {
      return {
        exitCode: 0,
        signal: null,
        stdout: JSON.stringify(mounted),
        stderr: "",
      };
    },
    async stop() {},
  };
}
""",
        encoding="utf-8",
    )

    monkeypatch.setenv("UNKERNEL_NODE_PATH", node_bin)
    monkeypatch.setenv("UNKERNEL_PACKAGE_DIR", str(stub_pkg))

    res = await tools_sandbox.run_linux_sandbox(
        service.deps,
        command="cat /work/.env /work/escape_link",
        workspace_root=str(ws),
    )

    assert res["ok"] is True
    assert res["workspace_root"] == str(ws.resolve())
    mounted = json.loads(res["stdout"])
    assert mounted["target"] == "/work"
    assert mounted["readOnly"] is True
    assert mounted["hostDir"] != str(ws.resolve())
    assert not Path(mounted["hostDir"]).exists()

    entries = set(mounted["entries"])
    assert "hello.txt" in entries
    assert ".env.example" in entries
    assert ".env" not in entries
    assert ".env.local" not in entries
    assert "data" not in entries
    assert "data/oauth_store.json" not in entries
    if symlink_created:
        assert "escape_link" not in entries

@pytest.mark.asyncio
async def test_run_linux_sandbox_distinguishes_normal_exit_vs_wasm_trap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, _ws = _make_deps(tmp_path)
    fake_node = tmp_path / "node.exe"
    fake_node.write_text("", encoding="utf-8")
    fake_pkg = tmp_path / "unkernel_pkg"
    (fake_pkg / "dist").mkdir(parents=True)
    (fake_pkg / "dist" / "node.mjs").write_text("", encoding="utf-8")

    monkeypatch.setattr(tools_sandbox, "find_node24_executable", lambda: fake_node)
    monkeypatch.setattr(tools_sandbox, "find_unkernel_package_dir", lambda: fake_pkg)

    async def _normal_fail(argv: list[str], cwd: Path, timeout: int) -> ProcessResult:
        out = {"ok": False, "exit_code": 1, "signal": None, "stdout": "", "stderr": "no match\n"}
        return ProcessResult(0, f"__UNKERNEL_RESULT__:{json.dumps(out)}\n", "", 50.0)

    monkeypatch.setattr(tools_sandbox, "run_process", _normal_fail)
    r_normal = await tools_sandbox.run_linux_sandbox(service.deps, command="grep nope /etc/hosts")
    assert r_normal["ok"] is False
    assert r_normal["infra_error"] is False
    assert not [e for e in service.deps.audit.tail(10) if e["event"] == "linux_sandbox_infra_error"]

    async def _wasm_trap(argv: list[str], cwd: Path, timeout: int) -> ProcessResult:
        out = {"ok": False, "exit_code": 254, "signal": None, "stdout": "", "stderr": "", "error": "wasm trap"}
        return ProcessResult(0, f"__UNKERNEL_RESULT__:{json.dumps(out)}\n", "", 80.0)

    monkeypatch.setattr(tools_sandbox, "run_process", _wasm_trap)
    r_trap = await tools_sandbox.run_linux_sandbox(service.deps, command="bad")
    assert r_trap["ok"] is False
    assert r_trap["infra_error"] is True
    infra_events = [e for e in service.deps.audit.tail(10) if e["event"] == "linux_sandbox_infra_error"]
    assert infra_events and infra_events[-1]["error"] == "guest_infra_error"


def test_find_node24_executable_caches_path_probe_and_invalidates_on_env_change(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bin1 = tmp_path / "bin1"
    bin1.mkdir()
    node1 = bin1 / ("node.exe" if os.name == "nt" else "node")
    node1.write_text("", encoding="utf-8")

    bin2 = tmp_path / "bin2"
    bin2.mkdir()
    node2 = bin2 / ("node.exe" if os.name == "nt" else "node")
    node2.write_text("", encoding="utf-8")

    override_node = tmp_path / "override_node"
    override_node.write_text("", encoding="utf-8")

    monkeypatch.delenv("UNKERNEL_NODE_PATH", raising=False)
    monkeypatch.delenv("NVM_HOME", raising=False)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setenv("PATH", str(bin1))

    probe_calls: list[Path] = []

    def _fake_which(_name: str) -> str | None:
        current_path = os.environ.get("PATH", "")
        if current_path == str(bin1):
            return str(node1)
        if current_path == str(bin2):
            return str(node2)
        return None

    def _fake_probe(path: Path) -> tuple[int, int, int] | None:
        probe_calls.append(path)
        return (24, 24, 0)

    monkeypatch.setattr(tools_sandbox.shutil, "which", _fake_which)
    monkeypatch.setattr(tools_sandbox, "_probe_node_version", _fake_probe)

    assert tools_sandbox.find_node24_executable() == node1
    assert tools_sandbox.find_node24_executable() == node1
    assert probe_calls == [node1]

    # Changing PATH invalidates cache and triggers a fresh probe.
    monkeypatch.setenv("PATH", str(bin2))
    assert tools_sandbox.find_node24_executable() == node2
    assert tools_sandbox.find_node24_executable() == node2
    assert probe_calls == [node1, node2]

    # Setting UNKERNEL_NODE_PATH invalidates cache and uses the override without probing.
    monkeypatch.setenv("UNKERNEL_NODE_PATH", str(override_node))
    assert tools_sandbox.find_node24_executable() == override_node
    assert probe_calls == [node1, node2]


def test_find_node24_executable_reprobes_on_deleted_file_and_skips_caching_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    nvm_dir = tmp_path / "nvm"
    node_bin = "node.exe" if os.name == "nt" else "node"
    v24_24 = nvm_dir / "v24.24.0" / node_bin
    v24_20 = nvm_dir / "v24.20.0" / node_bin
    v24_24.parent.mkdir(parents=True)
    v24_20.parent.mkdir(parents=True)
    v24_24.write_text("", encoding="utf-8")
    v24_20.write_text("", encoding="utf-8")

    monkeypatch.delenv("UNKERNEL_NODE_PATH", raising=False)
    monkeypatch.setenv("NVM_HOME", str(nvm_dir))
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setattr(tools_sandbox.shutil, "which", lambda _name: None)

    assert tools_sandbox.find_node24_executable() == v24_24

    # Deleting the cached binary forces re-probing and falls back to v24.20.0.
    v24_24.unlink()
    assert tools_sandbox.find_node24_executable() == v24_20

    # Deleting the remaining binary raises ToolError and must NOT cache the failure.
    v24_20.unlink()
    with pytest.raises(ToolError, match="Node.js >= 24.20"):
        tools_sandbox.find_node24_executable()

    # Restoring the binary under the same environment succeeds immediately.
    v24_20.write_text("", encoding="utf-8")
    assert tools_sandbox.find_node24_executable() == v24_20


def test_find_unkernel_package_dir_caches_invalidates_and_skips_caching_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pkg1 = tmp_path / "pkg1"
    pkg2 = tmp_path / "pkg2"
    (pkg2 / "dist").mkdir(parents=True)
    (pkg2 / "dist" / "node.mjs").write_text("", encoding="utf-8")

    monkeypatch.setenv("UNKERNEL_PACKAGE_DIR", str(pkg1))
    with pytest.raises(ToolError, match="UNKERNEL_PACKAGE_DIR 缺少 dist/node.mjs"):
        tools_sandbox.find_unkernel_package_dir()

    # Creating dist/node.mjs after a failure succeeds (errors are not cached).
    (pkg1 / "dist").mkdir(parents=True)
    (pkg1 / "dist" / "node.mjs").write_text("", encoding="utf-8")
    assert tools_sandbox.find_unkernel_package_dir() == pkg1
    assert tools_sandbox.find_unkernel_package_dir() == pkg1

    # Changing UNKERNEL_PACKAGE_DIR invalidates the cache.
    monkeypatch.setenv("UNKERNEL_PACKAGE_DIR", str(pkg2))
    assert tools_sandbox.find_unkernel_package_dir() == pkg2

    # Removing dist/node.mjs invalidates the cached path and raises ToolError.
    (pkg2 / "dist" / "node.mjs").unlink()
    with pytest.raises(ToolError, match="UNKERNEL_PACKAGE_DIR 缺少 dist/node.mjs"):
        tools_sandbox.find_unkernel_package_dir()

    # Changing project_root() invalidates the cache when UNKERNEL_PACKAGE_DIR is unset.
    monkeypatch.delenv("UNKERNEL_PACKAGE_DIR", raising=False)
    root1 = tmp_path / "root1"
    root2 = tmp_path / "root2"
    rel_pkg = Path(".runtime") / "unkernel" / "node_modules" / "unkernel"
    for r in (root1, root2):
        (r / rel_pkg / "dist").mkdir(parents=True)
        (r / rel_pkg / "dist" / "node.mjs").write_text("", encoding="utf-8")

    current_root = {"val": root1}
    monkeypatch.setattr(tools_sandbox, "project_root", lambda: current_root["val"])
    assert tools_sandbox.find_unkernel_package_dir() == root1 / rel_pkg
    current_root["val"] = root2
    assert tools_sandbox.find_unkernel_package_dir() == root2 / rel_pkg


@pytest.mark.asyncio
async def test_run_linux_sandbox_offloads_discovery_without_blocking_event_loop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, _ws = _make_deps(tmp_path)
    bin_dir = tmp_path / "slow_bin"
    bin_dir.mkdir()
    fake_node = bin_dir / ("node.exe" if os.name == "nt" else "node")
    fake_node.write_text("", encoding="utf-8")

    fake_pkg = tmp_path / "unkernel_pkg"
    (fake_pkg / "dist").mkdir(parents=True)
    (fake_pkg / "dist" / "node.mjs").write_text("", encoding="utf-8")

    monkeypatch.delenv("UNKERNEL_NODE_PATH", raising=False)
    monkeypatch.delenv("NVM_HOME", raising=False)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setenv("UNKERNEL_PACKAGE_DIR", str(fake_pkg))
    monkeypatch.setattr(tools_sandbox.shutil, "which", lambda _name: str(fake_node))

    probe_count = 0

    def _slow_probe(_path: Path) -> tuple[int, int, int]:
        nonlocal probe_count
        probe_count += 1
        time.sleep(0.15)
        return (24, 24, 0)

    monkeypatch.setattr(tools_sandbox, "_probe_node_version", _slow_probe)

    async def _fake_run_process(argv: list[str], cwd: Path, timeout: int) -> ProcessResult:
        out = {"ok": True, "exit_code": 0, "signal": None, "stdout": "ok\n", "stderr": ""}
        return ProcessResult(0, f"__UNKERNEL_RESULT__:{json.dumps(out)}\n", "", 1.0)

    monkeypatch.setattr(tools_sandbox, "run_process", _fake_run_process)

    stop_heartbeat = asyncio.Event()
    gaps: list[float] = []

    async def _heartbeat() -> None:
        prev = time.perf_counter()
        while not stop_heartbeat.is_set():
            await asyncio.sleep(0.01)
            now = time.perf_counter()
            gaps.append(now - prev)
            prev = now

    hb_task = asyncio.create_task(_heartbeat())
    try:
        res1 = await tools_sandbox.run_linux_sandbox(service.deps, command="echo 1")
        res2 = await tools_sandbox.run_linux_sandbox(service.deps, command="echo 2")
    finally:
        stop_heartbeat.set()
        await hb_task

    assert res1["ok"] is True
    assert res2["ok"] is True
    assert probe_count == 1
    assert len(gaps) >= 5
    assert max(gaps) < 0.08


def test_stage_filtered_workspace_hardlinks_writable_files_on_same_fs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, ws = _make_deps(tmp_path)
    src_file = ws / "hello.txt"
    nested = ws / "sub" / "nested.txt"
    nested.parent.mkdir()
    nested.write_text("nested data\n", encoding="utf-8")

    # Force tempfile.mkdtemp onto the same filesystem as tmp_path so hardlinks always apply.
    stage_parent = tmp_path / "staging"
    stage_parent.mkdir()
    orig_mkdtemp = tools_sandbox.tempfile.mkdtemp
    monkeypatch.setattr(
        tools_sandbox.tempfile,
        "mkdtemp",
        lambda prefix="": orig_mkdtemp(prefix=prefix, dir=stage_parent),
    )

    staged = tools_sandbox._stage_filtered_workspace(ws.resolve(), service.deps.sandbox)
    try:
        staged_hello = staged.root / "hello.txt"
        staged_nested = staged.root / "sub" / "nested.txt"
        assert staged_hello.read_text(encoding="utf-8") == "hello world\n"
        assert staged_nested.read_text(encoding="utf-8") == "nested data\n"

        src_st = os.lstat(src_file)
        dst_st = os.lstat(staged_hello)
        assert dst_st.st_ino == src_st.st_ino
        assert dst_st.st_dev == src_st.st_dev

        nested_src_st = os.lstat(nested)
        nested_dst_st = os.lstat(staged_nested)
        assert nested_dst_st.st_ino == nested_src_st.st_ino
        assert nested_dst_st.st_dev == nested_src_st.st_dev
    finally:
        tools_sandbox._cleanup_staged_workspace(staged.root)

    assert not staged.root.exists()
    assert src_file.read_text(encoding="utf-8") == "hello world\n"
    assert nested.read_text(encoding="utf-8") == "nested data\n"


@pytest.mark.parametrize(
    "err_code",
    [errno.EXDEV, errno.EPERM, errno.EMLINK]
    + ([errno.ENOTSUP] if hasattr(errno, "ENOTSUP") else []),
)
def test_stage_filtered_workspace_disables_hardlink_and_falls_back_to_copy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    err_code: int,
) -> None:
    service, ws = _make_deps(tmp_path)
    (ws / "a.txt").write_text("alpha\n", encoding="utf-8")
    (ws / "b.txt").write_text("beta\n", encoding="utf-8")
    (ws / "c.txt").write_text("gamma\n", encoding="utf-8")

    link_calls: list[tuple[str, Path]] = []

    def _failing_link(src: str, dst: Path) -> None:
        link_calls.append((src, dst))
        raise OSError(err_code, "hardlink unsupported")

    monkeypatch.setattr(tools_sandbox.os, "link", _failing_link)

    staged = tools_sandbox._stage_filtered_workspace(ws.resolve(), service.deps.sandbox)
    try:
        assert staged.truncated is False
        assert len(link_calls) == 1
        assert (staged.root / "a.txt").read_text(encoding="utf-8") == "alpha\n"
        assert (staged.root / "b.txt").read_text(encoding="utf-8") == "beta\n"
        assert (staged.root / "c.txt").read_text(encoding="utf-8") == "gamma\n"
        assert (staged.root / "hello.txt").read_text(encoding="utf-8") == "hello world\n"
    finally:
        tools_sandbox._cleanup_staged_workspace(staged.root)


def test_stage_filtered_workspace_copies_readonly_source_without_mutating_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, ws = _make_deps(tmp_path)
    ro_file = ws / "a_readonly.txt"
    ro_file.write_text("read only content\n", encoding="utf-8")
    rw_file = ws / "z_writable.txt"
    rw_file.write_text("writable content\n", encoding="utf-8")

    stage_parent = tmp_path / "staging"
    stage_parent.mkdir()
    orig_mkdtemp = tools_sandbox.tempfile.mkdtemp
    monkeypatch.setattr(
        tools_sandbox.tempfile,
        "mkdtemp",
        lambda prefix="": orig_mkdtemp(prefix=prefix, dir=stage_parent),
    )

    os.chmod(ro_file, stat_mod.S_IREAD)
    try:
        ro_st_before = os.lstat(ro_file)
        assert (ro_st_before.st_mode & stat_mod.S_IWRITE) == 0

        staged = tools_sandbox._stage_filtered_workspace(ws.resolve(), service.deps.sandbox)
        try:
            staged_ro = staged.root / "a_readonly.txt"
            staged_rw = staged.root / "z_writable.txt"
            assert staged_ro.read_text(encoding="utf-8") == "read only content\n"
            assert staged_rw.read_text(encoding="utf-8") == "writable content\n"

            # Read-only source must be copied (different inode), while subsequent writable file still hardlinks.
            assert os.lstat(staged_ro).st_ino != ro_st_before.st_ino
            assert os.lstat(staged_rw).st_ino == os.lstat(rw_file).st_ino
        finally:
            tools_sandbox._cleanup_staged_workspace(staged.root)

        assert not staged.root.exists()
        ro_st_after = os.lstat(ro_file)
        assert (ro_st_after.st_mode & stat_mod.S_IWRITE) == 0
    finally:
        os.chmod(ro_file, stat_mod.S_IREAD | stat_mod.S_IWRITE)


def test_stage_filtered_workspace_rejects_symlink_toctou_during_hardlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, ws = _make_deps(tmp_path)
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("TOP_SECRET\n", encoding="utf-8")
    target_file = ws / "race.txt"
    target_file.write_text("benign\n", encoding="utf-8")

    stage_parent = tmp_path / "staging"
    stage_parent.mkdir()
    orig_mkdtemp = tools_sandbox.tempfile.mkdtemp
    monkeypatch.setattr(
        tools_sandbox.tempfile,
        "mkdtemp",
        lambda prefix="": orig_mkdtemp(prefix=prefix, dir=stage_parent),
    )

    orig_link = os.link
    symlink_supported = True

    def _toctou_swap_link(src: str, dst: Path) -> None:
        nonlocal symlink_supported
        if Path(src).name == "race.txt":
            Path(src).unlink()
            try:
                os.symlink(outside_secret, src)
            except OSError:
                symlink_supported = False
                raise
        orig_link(src, dst)

    monkeypatch.setattr(tools_sandbox.os, "link", _toctou_swap_link)

    staged = tools_sandbox._stage_filtered_workspace(ws.resolve(), service.deps.sandbox)
    try:
        if not symlink_supported:
            pytest.skip("symlinks not permitted in this environment")
        assert not (staged.root / "race.txt").exists()
        assert not (staged.root / "race.txt").is_symlink()
        assert (staged.root / "hello.txt").read_text(encoding="utf-8") == "hello world\n"
    finally:
        tools_sandbox._cleanup_staged_workspace(staged.root)


def test_stage_filtered_workspace_rejects_oversized_growth_toctou_during_hardlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, ws = _make_deps(tmp_path)
    grow_file = ws / "grow.txt"
    grow_file.write_bytes(b"a" * 5)

    stage_parent = tmp_path / "staging"
    stage_parent.mkdir()
    orig_mkdtemp = tools_sandbox.tempfile.mkdtemp
    monkeypatch.setattr(
        tools_sandbox.tempfile,
        "mkdtemp",
        lambda prefix="": orig_mkdtemp(prefix=prefix, dir=stage_parent),
    )

    orig_link = os.link

    def _grow_before_link(src: str, dst: Path) -> None:
        if Path(src).name == "grow.txt":
            Path(src).write_bytes(b"a" * 200)
        orig_link(src, dst)

    monkeypatch.setattr(tools_sandbox.os, "link", _grow_before_link)

    staged = tools_sandbox._stage_filtered_workspace(
        ws.resolve(),
        service.deps.sandbox,
        max_total_bytes=50,
    )
    try:
        assert staged.truncated is True
        assert not (staged.root / "grow.txt").exists()
        assert (staged.root / "hello.txt").read_text(encoding="utf-8") == "hello world\n"
    finally:
        tools_sandbox._cleanup_staged_workspace(staged.root)


def test_stage_filtered_workspace_uses_is_protected_resolved_with_identical_exclusions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "hello.txt").write_text("hello\n", encoding="utf-8")
    (ws / ".env.example").write_text("EXAMPLE=1\n", encoding="utf-8")
    (ws / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (ws / ".env.local").write_text("LOCAL=1\n", encoding="utf-8")
    sub = ws / "sub"
    sub.mkdir()
    (sub / "ok.txt").write_text("ok\n", encoding="utf-8")
    (sub / ".env.prod").write_text("PROD=1\n", encoding="utf-8")
    data_dir = ws / "data"
    data_dir.mkdir()
    (data_dir / "oauth_store.json").write_text('{"token":"x"}\n', encoding="utf-8")

    settings = Settings.from_env(
        {"DEFAULT_WORKSPACES": str(ws)},
        data_dir=data_dir,
        log_dir=tmp_path / "logs",
    )
    store = StateStore.create(tmp_path / "state.json", [str(ws)])
    service = build_service(settings, store)
    sandbox = service.deps.sandbox

    resolved_calls: list[str] = []
    orig_is_protected_resolved = sandbox.is_protected_resolved

    def _fail_is_protected(raw: Path | str) -> bool:
        raise AssertionError(f"unexpected sandbox.is_protected call for {raw}")

    def _spy_is_protected_resolved(path: Path | str) -> bool:
        resolved_calls.append(str(path))
        return orig_is_protected_resolved(path)

    monkeypatch.setattr(sandbox, "is_protected", _fail_is_protected)
    monkeypatch.setattr(sandbox, "is_protected_resolved", _spy_is_protected_resolved)

    # Also exercise canonicalizing a symlinked source_root when symlinks are supported.
    entry_root = ws
    ws_alias = tmp_path / "ws_alias"
    try:
        os.symlink(ws, ws_alias)
        entry_root = ws_alias
    except OSError:
        pass

    staged = tools_sandbox._stage_filtered_workspace(entry_root, sandbox)
    try:
        assert resolved_calls, "expected is_protected_resolved to be invoked"
        assert (staged.root / "hello.txt").is_file()
        assert (staged.root / ".env.example").is_file()
        assert (staged.root / "sub" / "ok.txt").is_file()
        assert not (staged.root / ".env").exists()
        assert not (staged.root / ".env.local").exists()
        assert not (staged.root / "sub" / ".env.prod").exists()
        assert not (staged.root / "data").exists()
        assert not (staged.root / "data" / "oauth_store.json").exists()
    finally:
        tools_sandbox._cleanup_staged_workspace(staged.root)


def test_stage_filtered_workspace_stops_traversal_after_max_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, ws = _make_deps(tmp_path)
    # Remove default hello.txt so file ordering is completely deterministic.
    (ws / "hello.txt").unlink()
    for idx in range(10):
        (ws / f"f_{idx:02d}.txt").write_text(f"file {idx}\n", encoding="utf-8")
    # Subdirectories sort after f_09.txt and must neither be created nor scanned once max_files saturates.
    for idx in range(5):
        sub = ws / f"z_dir_{idx}"
        sub.mkdir()
        (sub / "nested.txt").write_text("nested\n", encoding="utf-8")
    # Subdirectories sorting before f_00.txt get enqueued first, then should not be scanned once root stops.
    for idx in range(3):
        early = ws / f"a_dir_{idx}"
        early.mkdir()
        (early / "early_nested.txt").write_text("early\n", encoding="utf-8")

    scandir_calls: list[Path] = []
    orig_scandir = tools_sandbox.os.scandir

    def _spy_scandir(path: Any) -> Any:
        if not isinstance(path, int):
            scandir_calls.append(Path(path))
        return orig_scandir(path)

    protected_calls: list[str] = []
    orig_is_protected_resolved = service.deps.sandbox.is_protected_resolved

    def _spy_is_protected_resolved(path: Path | str) -> bool:
        protected_calls.append(str(path))
        return orig_is_protected_resolved(path)

    with monkeypatch.context() as m:
        m.setattr(tools_sandbox.os, "scandir", _spy_scandir)
        m.setattr(service.deps.sandbox, "is_protected_resolved", _spy_is_protected_resolved)
        staged = tools_sandbox._stage_filtered_workspace(
            ws.resolve(),
            service.deps.sandbox,
            max_files=3,
            max_dirs=100,
        )
    try:
        assert staged.truncated is True
        staged_files = sorted(p.name for p in staged.root.rglob("*") if p.is_file())
        assert staged_files == ["f_00.txt", "f_01.txt", "f_02.txt"]
        # Only root should have been scanned; none of a_dir_* or z_dir_* should be scanned.
        assert scandir_calls == [ws.resolve()]
        # Trailing z_dir_* directories must not be created after max_files is saturated.
        for idx in range(5):
            assert not (staged.root / f"z_dir_{idx}").exists()
        # Stopped at f_03.txt: 3 a_dir_* + 4 f_00..f_03 = 7 entries inspected, not all 18 root entries.
        assert len(protected_calls) == 7
    finally:
        tools_sandbox._cleanup_staged_workspace(staged.root)
        service.deps.audit.close()


def test_stage_filtered_workspace_stops_traversal_on_dir_after_max_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, ws = _make_deps(tmp_path)
    (ws / "hello.txt").unlink()
    (ws / "a.txt").write_text("a\n", encoding="utf-8")
    (ws / "b.txt").write_text("b\n", encoding="utf-8")
    # Directories appear right after exact max_files=2 files are staged.
    for idx in range(4):
        sub = ws / f"dir_{idx}"
        sub.mkdir()
        (sub / "inside.txt").write_text("inside\n", encoding="utf-8")

    scandir_calls: list[Path] = []
    orig_scandir = tools_sandbox.os.scandir

    def _spy_scandir(path: Any) -> Any:
        if not isinstance(path, int):
            scandir_calls.append(Path(path))
        return orig_scandir(path)

    protected_calls: list[str] = []
    orig_is_protected_resolved = service.deps.sandbox.is_protected_resolved

    def _spy_is_protected_resolved(path: Path | str) -> bool:
        protected_calls.append(str(path))
        return orig_is_protected_resolved(path)

    with monkeypatch.context() as m:
        m.setattr(tools_sandbox.os, "scandir", _spy_scandir)
        m.setattr(service.deps.sandbox, "is_protected_resolved", _spy_is_protected_resolved)
        staged = tools_sandbox._stage_filtered_workspace(
            ws.resolve(),
            service.deps.sandbox,
            max_files=2,
            max_dirs=10,
        )
    try:
        assert staged.truncated is True
        assert sorted(p.name for p in staged.root.iterdir()) == ["a.txt", "b.txt"]
        assert scandir_calls == [ws.resolve()]
        # Inspected a.txt, b.txt, and dir_0 (which triggered early exit).
        assert len(protected_calls) == 3
    finally:
        tools_sandbox._cleanup_staged_workspace(staged.root)
        service.deps.audit.close()


def test_stage_filtered_workspace_stops_traversal_after_max_total_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, ws = _make_deps(tmp_path)
    (ws / "hello.txt").unlink()
    # Early queued subdir that must not be scanned once byte budget is exhausted in root.
    queued_dir = ws / "a_queued"
    queued_dir.mkdir()
    (queued_dir / "later.txt").write_bytes(b"z" * 10)

    # b_oversize (50B) exceeds initial budget (20B) while remaining > 0 -> must keep scanning.
    (ws / "b_oversize.bin").write_bytes(b"x" * 50)
    # c_fit (20B) fills the remaining 20B budget exactly (total_bytes == max_total_bytes, truncated already True).
    (ws / "c_fit.bin").write_bytes(b"y" * 20)
    # Trailing files/dirs must not be inspected after byte saturation.
    (ws / "d_zero.txt").write_bytes(b"")
    (ws / "e_more.txt").write_bytes(b"m" * 5)
    trailing_dir = ws / "z_trailing"
    trailing_dir.mkdir()
    (trailing_dir / "never.txt").write_bytes(b"n" * 5)

    scandir_calls: list[Path] = []
    orig_scandir = tools_sandbox.os.scandir

    def _spy_scandir(path: Any) -> Any:
        if not isinstance(path, int):
            scandir_calls.append(Path(path))
        return orig_scandir(path)

    protected_calls: list[str] = []
    orig_is_protected_resolved = service.deps.sandbox.is_protected_resolved

    def _spy_is_protected_resolved(path: Path | str) -> bool:
        protected_calls.append(str(path))
        return orig_is_protected_resolved(path)

    with monkeypatch.context() as m:
        m.setattr(tools_sandbox.os, "scandir", _spy_scandir)
        m.setattr(service.deps.sandbox, "is_protected_resolved", _spy_is_protected_resolved)
        staged = tools_sandbox._stage_filtered_workspace(
            ws.resolve(),
            service.deps.sandbox,
            max_files=50,
            max_dirs=50,
            max_total_bytes=20,
        )
    try:
        assert staged.truncated is True
        assert (staged.root / "c_fit.bin").read_bytes() == b"y" * 20
        assert not (staged.root / "b_oversize.bin").exists()
        assert not (staged.root / "d_zero.txt").exists()
        assert not (staged.root / "e_more.txt").exists()
        assert not (staged.root / "z_trailing").exists()
        assert scandir_calls == [ws.resolve()]
        # Inspected a_queued, b_oversize.bin, c_fit.bin -> stopped immediately.
        assert len(protected_calls) == 3
    finally:
        tools_sandbox._cleanup_staged_workspace(staged.root)
        service.deps.audit.close()


def test_stage_filtered_workspace_stops_on_nonempty_file_after_exact_byte_saturation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service, ws = _make_deps(tmp_path)
    (ws / "hello.txt").unlink()
    queued_dir = ws / "a_queued"
    queued_dir.mkdir()
    (queued_dir / "nested.txt").write_bytes(b"n" * 10)

    (ws / "b_exact.bin").write_bytes(b"b" * 20)
    (ws / "c_nonempty.bin").write_bytes(b"c" * 1)
    (ws / "d_zero.txt").write_bytes(b"")
    (ws / "e_extra.txt").write_bytes(b"e" * 5)

    scandir_calls: list[Path] = []
    orig_scandir = tools_sandbox.os.scandir

    def _spy_scandir(path: Any) -> Any:
        if not isinstance(path, int):
            scandir_calls.append(Path(path))
        return orig_scandir(path)

    protected_calls: list[str] = []
    orig_is_protected_resolved = service.deps.sandbox.is_protected_resolved

    def _spy_is_protected_resolved(path: Path | str) -> bool:
        protected_calls.append(str(path))
        return orig_is_protected_resolved(path)

    with monkeypatch.context() as m:
        m.setattr(tools_sandbox.os, "scandir", _spy_scandir)
        m.setattr(service.deps.sandbox, "is_protected_resolved", _spy_is_protected_resolved)
        staged = tools_sandbox._stage_filtered_workspace(
            ws.resolve(),
            service.deps.sandbox,
            max_files=50,
            max_dirs=50,
            max_total_bytes=20,
        )
    try:
        assert staged.truncated is True
        assert (staged.root / "b_exact.bin").read_bytes() == b"b" * 20
        assert not (staged.root / "c_nonempty.bin").exists()
        assert not (staged.root / "d_zero.txt").exists()
        assert not (staged.root / "e_extra.txt").exists()
        assert scandir_calls == [ws.resolve()]
        # Inspected a_queued, b_exact.bin, c_nonempty.bin -> stopped immediately.
        assert len(protected_calls) == 3
    finally:
        tools_sandbox._cleanup_staged_workspace(staged.root)
        service.deps.audit.close()


def test_stage_filtered_workspace_drains_queued_files_when_only_max_dirs_fills(tmp_path: Path) -> None:
    service, ws = _make_deps(tmp_path)
    (ws / "hello.txt").unlink()
    d1 = ws / "d1"
    d1.mkdir()
    (d1 / "in_d1.txt").write_text("from d1\n", encoding="utf-8")
    d1_nested = d1 / "nested_skipped"
    d1_nested.mkdir()
    (d1_nested / "deep.txt").write_text("too deep\n", encoding="utf-8")

    d2 = ws / "d2"
    d2.mkdir()
    (d2 / "in_d2.txt").write_text("from d2\n", encoding="utf-8")

    (ws / "z_root_file.txt").write_text("root file\n", encoding="utf-8")

    staged = tools_sandbox._stage_filtered_workspace(
        ws.resolve(),
        service.deps.sandbox,
        max_files=10,
        max_dirs=1,
    )
    try:
        assert staged.truncated is True
        assert (staged.root / "z_root_file.txt").read_text(encoding="utf-8") == "root file\n"
        assert (staged.root / "d1" / "in_d1.txt").read_text(encoding="utf-8") == "from d1\n"
        assert not (staged.root / "d2").exists()
        assert not (staged.root / "d1" / "nested_skipped").exists()
    finally:
        tools_sandbox._cleanup_staged_workspace(staged.root)
        service.deps.audit.close()


def test_stage_filtered_workspace_exact_cap_with_trailing_excluded_entries_not_truncated(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "a.txt").write_bytes(b"a" * 10)
    sub = ws / "b_sub"
    sub.mkdir()
    (sub / "c.txt").write_bytes(b"c" * 10)

    # Trailing excluded entries after exact caps (max_files=2, max_dirs=1, max_total_bytes=20).
    (ws / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (sub / ".env.local").write_text("LOCAL=1\n", encoding="utf-8")
    data_dir = ws / "data"
    data_dir.mkdir()
    (data_dir / "oauth_store.json").write_text('{"token":"x"}\n', encoding="utf-8")
    for skip_name in ("node_modules", "__pycache__", ".git"):
        skip_dir = sub / skip_name
        skip_dir.mkdir()
        (skip_dir / "ignored.txt").write_text("ignored\n", encoding="utf-8")

    outside = tmp_path / "outside.txt"
    outside.write_text("outside\n", encoding="utf-8")
    with tools_sandbox.contextlib.suppress(OSError):
        os.symlink(outside, sub / "z_symlink.txt")

    settings = Settings.from_env(
        {"DEFAULT_WORKSPACES": str(ws)},
        data_dir=data_dir,
        log_dir=tmp_path / "logs",
    )
    store = StateStore.create(tmp_path / "state.json", [str(ws)])
    service = build_service(settings, store)

    staged = tools_sandbox._stage_filtered_workspace(
        ws.resolve(),
        service.deps.sandbox,
        max_files=2,
        max_dirs=1,
        max_total_bytes=20,
    )
    try:
        assert staged.truncated is False
        assert (staged.root / "a.txt").read_bytes() == b"a" * 10
        assert (staged.root / "b_sub" / "c.txt").read_bytes() == b"c" * 10
        assert not (staged.root / ".env").exists()
        assert not (staged.root / "data").exists()
        assert not (staged.root / "b_sub" / ".env.local").exists()
        assert not (staged.root / "b_sub" / "node_modules").exists()
        assert not (staged.root / "b_sub" / "z_symlink.txt").exists()
    finally:
        tools_sandbox._cleanup_staged_workspace(staged.root)
        service.deps.audit.close()


