"""Declarative MCP tool registry: single source of truth for tool metadata.

Centralizes each tool's canonical name, UI label, functional group, baseline
risk level, MCP readOnlyHint expectation, scoped-lease capability, and undo
support. Cross-module invariant tests in ``tests/test_invariants.py`` verify
that registered MCP tools, ``src.config.TOOL_NAMES``, ``src.security.approval``
capability sets, and the desktop UI stay 1:1 aligned with this table.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal, Mapping

ToolGroup = Literal["fs", "transfer", "shell", "system", "codemode", "sandbox", "approval"]
ToolRisk = Literal["read_only", "reversible_write", "high_risk", "critical"]


@dataclass(frozen=True)
class ToolSpec:
    """Declarative metadata for a single MCP tool."""

    name: str
    label: str
    group: ToolGroup
    default_risk: ToolRisk
    read_only_hint: bool
    controllable: bool = True
    lease_capability: str | None = None
    supports_undo: bool = False

    def public_view(self) -> dict[str, object]:
        return {
            "name": self.name,
            "label": self.label,
            "group": self.group,
            "default_risk": self.default_risk,
            "read_only_hint": self.read_only_hint,
            "controllable": self.controllable,
            "lease_capability": self.lease_capability,
            "supports_undo": self.supports_undo,
        }


#: Canonical specification table for all MCP tools (controllable tools first,
#: matching ``src.config.TOOL_NAMES`` order, followed by always-on approval tools).
TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec("list_directory", "目录列表", "fs", "read_only", read_only_hint=True),
    ToolSpec("read_file", "读取文本", "fs", "read_only", read_only_hint=True),
    ToolSpec(
        "write_file", "写入文本", "fs", "high_risk", read_only_hint=False,
        lease_capability="workspace_write", supports_undo=True,
    ),
    ToolSpec(
        "edit_file", "局部编辑", "fs", "high_risk", read_only_hint=False,
        lease_capability="workspace_write", supports_undo=True,
    ),
    ToolSpec("search_files", "全文搜索", "fs", "read_only", read_only_hint=True),
    ToolSpec("read_binary_file", "读取二进制", "transfer", "read_only", read_only_hint=True),
    ToolSpec(
        "write_binary_file", "写入二进制", "transfer", "high_risk", read_only_hint=False,
        lease_capability="workspace_write",
    ),
    ToolSpec("download_url_to_workspace", "下载到工作区", "transfer", "critical", read_only_hint=False),
    ToolSpec(
        "run_bash", "Git Bash", "shell", "high_risk", read_only_hint=False,
        lease_capability="dev_commands",
    ),
    ToolSpec(
        "run_powershell", "PowerShell", "shell", "high_risk", read_only_hint=False,
        lease_capability="dev_commands",
    ),
    ToolSpec(
        "run_command", "通用命令", "shell", "high_risk", read_only_hint=False,
        lease_capability="dev_commands",
    ),
    ToolSpec(
        "start_background_task", "启动后台任务", "shell", "high_risk", read_only_hint=False,
        lease_capability="background_tasks",
    ),
    ToolSpec("get_task_status", "任务状态", "shell", "read_only", read_only_hint=True),
    ToolSpec(
        "stop_background_task", "停止任务", "shell", "high_risk", read_only_hint=False,
        lease_capability="background_tasks",
    ),
    ToolSpec("get_system_status", "系统状态", "system", "read_only", read_only_hint=True),
    ToolSpec(
        "take_screenshot", "截屏", "system", "critical", read_only_hint=True,
        lease_capability="screen_capture",
    ),
    ToolSpec(
        "run_workspace_script", "工作区脚本", "codemode", "high_risk", read_only_hint=False,
        lease_capability="workspace_script", supports_undo=True,
    ),
    ToolSpec("run_readonly_workspace_script", "只读脚本", "codemode", "read_only", read_only_hint=True),
    ToolSpec("run_linux_sandbox", "Linux 沙箱", "sandbox", "read_only", read_only_hint=True),
    ToolSpec(
        "confirm_pending_action", "确认待执行提案", "approval", "critical",
        read_only_hint=False, controllable=False,
    ),
    ToolSpec(
        "request_work_lease", "申请工作区租约", "approval", "critical",
        read_only_hint=False, controllable=False,
    ),
)

TOOL_SPEC_BY_NAME: Mapping[str, ToolSpec] = MappingProxyType({spec.name: spec for spec in TOOL_SPECS})
CONTROLLABLE_TOOL_NAMES: tuple[str, ...] = tuple(spec.name for spec in TOOL_SPECS if spec.controllable)
ALWAYS_ON_TOOL_NAMES: frozenset[str] = frozenset(spec.name for spec in TOOL_SPECS if not spec.controllable)
TOOL_LABELS: Mapping[str, str] = MappingProxyType({spec.name: spec.label for spec in TOOL_SPECS if spec.controllable})
UNDO_TOOL_NAMES: tuple[str, ...] = tuple(spec.name for spec in TOOL_SPECS if spec.supports_undo)


def tools_for_capability(capability: str) -> frozenset[str]:
    """Return the set of tools governed by *capability* in scoped leases."""
    return frozenset(spec.name for spec in TOOL_SPECS if spec.lease_capability == capability)
