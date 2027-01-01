"""Deterministic architectural and cross-module invariant tests."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from src.config import TOOL_NAMES, RuntimeState, Settings, StateStore
from src.main_server import build_state_payload
from src.mcp_server.registry import (
    ALWAYS_ON_TOOL_NAMES,
    CONTROLLABLE_TOOL_NAMES,
    TOOL_LABELS,
    TOOL_SPEC_BY_NAME,
    TOOL_SPECS,
    UNDO_TOOL_NAMES,
    tools_for_capability,
)
from src.mcp_server.server import build_service
from src.oauth.store import REPLAY_GRACE_SECONDS
from src.security import approval as approval_mod
from src.security.action_summarizer import summarize_action

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"


def _collect_imports(py_file: Path) -> list[tuple[int, str]]:
    """Return (level, module_name) pairs for every import statement in *py_file*."""
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    imports: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append((0, alias.name))
        elif isinstance(node, ast.ImportFrom):
            imports.append((node.level, node.module or ""))
    return imports


def test_replay_grace_seconds_default_matches_oauth_store() -> None:
    """Settings.replay_grace_seconds default must stay in sync with oauth.store.REPLAY_GRACE_SECONDS."""
    assert Settings.model_fields["replay_grace_seconds"].default == REPLAY_GRACE_SECONDS
    assert Settings.from_env({}).replay_grace_seconds == REPLAY_GRACE_SECONDS


def test_config_is_leaf_module_with_no_internal_imports() -> None:
    """src/config.py must not import src.oauth or other internal packages (enforces acyclic config -> oauth)."""
    config_file = SRC_DIR / "config.py"
    offenders: list[str] = []
    for level, module in _collect_imports(config_file):
        if level > 0 or module == "src" or module.startswith("src."):
            offenders.append(f"{'.' * level}{module}")
    assert offenders == [], f"src/config.py must remain a leaf module, found internal imports: {offenders}"


def test_tool_names_matches_registered_mcp_tools(tmp_path: Path) -> None:
    """TOOL_NAMES in src/config.py must stay in sync with registered controllable MCP tools."""
    settings = Settings.from_env(
        {"DEFAULT_WORKSPACES": str(tmp_path)},
        data_dir=tmp_path / "data",
        log_dir=tmp_path / "logs",
    )
    store = StateStore.create(tmp_path / "data" / "state.json", [str(tmp_path)])
    service = build_service(settings, store)
    registered = set(service.server._tool_manager._tools.keys())
    always_on_approval_tools = {"confirm_pending_action", "request_work_lease"}
    assert always_on_approval_tools.issubset(registered)
    assert set(TOOL_NAMES) == registered - always_on_approval_tools


def test_approval_mode_is_unified_to_gemini_chat() -> None:
    """Issue #1 unified approval mode: only gemini_chat is active."""
    state = RuntimeState()
    assert state.approval_mode == "gemini_chat"


def test_python_source_files_use_lf_line_endings() -> None:
    """All Python files under src/ and tests/ must use LF (no CR bytes)."""
    offenders: list[str] = []
    for folder in (SRC_DIR, REPO_ROOT / "tests"):
        for py_file in sorted(folder.rglob("*.py")):
            if b"\r" in py_file.read_bytes():
                offenders.append(str(py_file.relative_to(REPO_ROOT)))
    assert offenders == [], f"Found CR bytes in Python files: {offenders}"


def test_tools_fs_preserves_line_endings_without_cr_doubling(tmp_path: Path) -> None:
    """write_file defaults to LF (CRLF for .bat/.ps1); edit_file preserves EOL without \\r\\r\\n."""
    from src.mcp_server.tools_fs import edit_file, write_file

    settings = Settings.from_env(
        {"DEFAULT_WORKSPACES": str(tmp_path)},
        data_dir=tmp_path / "data",
        log_dir=tmp_path / "logs",
    )
    store = StateStore.create(tmp_path / "data" / "state.json", [str(tmp_path)])
    deps = build_service(settings, store).deps

    py_file = tmp_path / "sample.py"
    write_file(deps, str(py_file), "a = 1\nb = 2\n")
    assert py_file.read_bytes() == b"a = 1\nb = 2\n"

    edit_file(deps, str(py_file), "a = 1\nb = 2", "a = 10\nb = 20")
    assert py_file.read_bytes() == b"a = 10\nb = 20\n"

    bat_file = tmp_path / "run.bat"
    write_file(deps, str(bat_file), "@echo off\necho hi\n")
    assert bat_file.read_bytes() == b"@echo off\r\necho hi\r\n"

    # Editing a CRLF file with LF old_text must keep single CRLF (never \r\r\n)
    edit_file(deps, str(bat_file), "@echo off\necho hi", "@echo off\necho ok")
    assert bat_file.read_bytes() == b"@echo off\r\necho ok\r\n"


def test_mcp_tool_descriptions_are_clean_and_deduplicated(tmp_path: Path) -> None:
    """Registered MCP tool descriptions must have no raw indentation or duplicated Code Mode blocks."""
    settings = Settings.from_env(
        {"DEFAULT_WORKSPACES": str(tmp_path)},
        data_dir=tmp_path / "data",
        log_dir=tmp_path / "logs",
    )
    store = StateStore.create(tmp_path / "data" / "state.json", [str(tmp_path)])
    service = build_service(settings, store)
    tools = service.server._tool_manager._tools

    indented: list[str] = []
    for name, tool in tools.items():
        desc = tool.description or ""
        assert desc.strip(), f"Tool {name} is missing a description"
        if any(line != line.lstrip(" \t") for line in desc.splitlines()):
            indented.append(name)
    assert indented == [], f"Tool descriptions contain raw leading indentation: {indented}"

    ro_tool = tools["run_readonly_workspace_script"]
    rw_tool = tools["run_workspace_script"]
    assert ro_tool.annotations is not None and ro_tool.annotations.read_only_hint is True
    for name, desc in (
        ("run_readonly_workspace_script", ro_tool.description or ""),
        ("run_workspace_script", rw_tool.description or ""),
    ):
        assert "ws.help()" in desc, f"{name} should point agents to lazy ws.help()"
        assert "collections/itertools" not in desc, f"{name} must not inline full stdlib allowlist"


def test_declarative_tool_registry_stays_1_to_1_with_mcp_and_security(tmp_path: Path) -> None:
    """TOOL_SPECS must stay 1:1 aligned with MCP registrations, TOOL_NAMES, annotations, leases, and summaries."""
    assert len(TOOL_SPECS) == len(TOOL_SPEC_BY_NAME), "Duplicate tool name in TOOL_SPECS"
    assert CONTROLLABLE_TOOL_NAMES == TOOL_NAMES
    assert ALWAYS_ON_TOOL_NAMES == frozenset({"confirm_pending_action", "request_work_lease"})

    settings = Settings.from_env(
        {"DEFAULT_WORKSPACES": str(tmp_path)},
        data_dir=tmp_path / "data",
        log_dir=tmp_path / "logs",
    )
    store = StateStore.create(tmp_path / "data" / "state.json", [str(tmp_path)])
    service = build_service(settings, store)
    registered = service.server._tool_manager._tools

    assert set(TOOL_SPEC_BY_NAME) == set(registered)
    for name, spec in TOOL_SPEC_BY_NAME.items():
        assert spec.label.strip(), f"Tool {name} is missing a UI label"
        ann = registered[name].annotations
        assert ann is not None, f"Tool {name} is missing ToolAnnotations"
        assert bool(ann.read_only_hint) is spec.read_only_hint, (
            f"Tool {name} readOnlyHint ({ann.read_only_hint}) disagrees with registry ({spec.read_only_hint})"
        )
        if spec.lease_capability is not None:
            assert spec.lease_capability in approval_mod.VALID_LEASE_CAPABILITIES

    assert tools_for_capability("workspace_write") == approval_mod._WRITE_TOOLS
    assert tools_for_capability("workspace_script") == approval_mod._CODEMODE_TOOLS
    assert tools_for_capability("dev_commands") == approval_mod._SHELL_TOOLS
    assert tools_for_capability("background_tasks") == approval_mod._TASK_TOOLS
    assert tools_for_capability("screen_capture") == approval_mod._SCREEN_TOOLS

    for name in (*CONTROLLABLE_TOOL_NAMES, "request_work_lease"):
        summary = summarize_action(name, {})
        assert summary.category != "工具调用", f"Tool {name} fell through to generic action summary"


def test_desktop_ui_tool_labels_cover_all_controllable_tools() -> None:
    """Desktop UI fallback TOOL_LABELS must cover every controllable tool in the registry."""
    html = (SRC_DIR / "desktop" / "static" / "index.html").read_text(encoding="utf-8")
    match = re.search(r"var TOOL_LABELS = \{(.*?)\};", html, re.S)
    assert match is not None, "Could not locate TOOL_LABELS block in index.html"
    ui_keys = set(re.findall(r"([a-z][a-z0-9_]*)\s*:", match.group(1)))
    assert ui_keys == set(TOOL_LABELS)


def test_build_state_payload_exports_undo_tools_aligned_with_registry(tmp_path: Path) -> None:
    """build_state_payload must export undo_tools derived directly from TOOL_SPECS.supports_undo."""
    expected = tuple(spec.name for spec in TOOL_SPECS if spec.supports_undo)
    assert UNDO_TOOL_NAMES == expected
    assert UNDO_TOOL_NAMES == ("write_file", "edit_file", "run_workspace_script")

    settings = Settings.from_env(
        {"DEFAULT_WORKSPACES": str(tmp_path)},
        data_dir=tmp_path / "data",
        log_dir=tmp_path / "logs",
    )
    store = StateStore.create(tmp_path / "data" / "state.json", [str(tmp_path)])
    payload = build_state_payload(settings, store)
    assert payload["undo_tools"] == list(UNDO_TOOL_NAMES)



