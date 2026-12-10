"""Deterministic architectural and cross-module invariant tests."""

from __future__ import annotations

import ast
from pathlib import Path

from src.config import TOOL_NAMES, RuntimeState, Settings, StateStore
from src.mcp_server.server import build_service
from src.oauth.store import REPLAY_GRACE_SECONDS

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
