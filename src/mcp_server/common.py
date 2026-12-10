"""Shared helpers and dependency container for the MCP tool modules."""

from __future__ import annotations

from dataclasses import dataclass

from ..config import Settings, StateStore
from ..security.approval import ApprovalQueue
from ..security.audit import AuditLog
from ..security.gate import ToolGuard
from ..security.sandbox import Sandbox
from ..security.undo import UndoStore
from .proc import (
    CREATE_NO_WINDOW,
    GIT_BASH_PATH,
    MAX_OUTPUT_CHARS,
    TIMEOUT_DEFAULT,
    TIMEOUT_MAX,
    ProcessResult,
    bash_executable,
    clamp_timeout,
    decode_console,
    hidden_subprocess_kwargs,
    pwsh_executable,
    run_process,
    spawn_hidden_subprocess,
    terminate_process_tree,
    truncate_text,
)
from .tasks import BackgroundTaskManager

__all__ = [
    "CREATE_NO_WINDOW",
    "GIT_BASH_PATH",
    "MAX_OUTPUT_CHARS",
    "TIMEOUT_DEFAULT",
    "TIMEOUT_MAX",
    "ProcessResult",
    "ToolDeps",
    "bash_executable",
    "clamp_timeout",
    "decode_console",
    "hidden_subprocess_kwargs",
    "pwsh_executable",
    "run_process",
    "spawn_hidden_subprocess",
    "terminate_process_tree",
    "truncate_text",
]


@dataclass
class ToolDeps:
    """Everything a tool module needs, shared for the process lifetime."""

    settings: Settings
    state: StateStore
    sandbox: Sandbox
    audit: AuditLog
    approvals: ApprovalQueue
    tasks: BackgroundTaskManager
    guard: ToolGuard
    undo: UndoStore

    @classmethod
    def build(cls, settings: Settings, state: StateStore) -> "ToolDeps":
        sandbox = Sandbox(settings, state)
        audit = AuditLog(settings.data_dir / "audit.jsonl")
        approvals = ApprovalQueue(
            proposal_ttl_seconds=settings.proposal_ttl_seconds,
            state_store=state,
        )
        tasks = BackgroundTaskManager()
        guard = ToolGuard(settings, state, audit=audit, approvals=approvals)
        undo = UndoStore(settings.data_dir / "undo")
        return cls(
            settings=settings,
            state=state,
            sandbox=sandbox,
            audit=audit,
            approvals=approvals,
            tasks=tasks,
            guard=guard,
            undo=undo,
        )
