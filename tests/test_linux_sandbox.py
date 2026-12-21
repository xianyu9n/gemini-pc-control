"""Unit tests for the offline, read-only unkernel Linux sandbox MCP tool."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from src.config import Settings, StateStore
from src.mcp_server import tools_sandbox
from src.mcp_server.proc import ProcessResult
from src.mcp_server.server import build_service
from src.security.action_summarizer import summarize_action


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
    assert result["timed_out"] is True
    assert "超时" in result["error"]
