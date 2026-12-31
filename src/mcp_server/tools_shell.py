"""Module 3: the six shell / background task tools.

run_bash, run_powershell, run_command, start_background_task,
get_task_status, stop_background_task.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import TextContent, ToolAnnotations

from ..security.command_classifier import classify_command
from ..security.command_guard import check_command
from ..security.shell_tokens import ParsedCommand, parse_command
from .common import (
    TIMEOUT_DEFAULT,
    ToolDeps,
    bash_executable,
    clamp_timeout,
    compact_json_text,
    pwsh_executable,
    run_process,
)

SHELL_ALIASES = {"bash": "git_bash", "gitbash": "git_bash", "powershell": "pwsh", "ps": "pwsh"}


def normalize_shell(deps: ToolDeps, shell: str | None) -> str:
    state = deps.state.snapshot()
    name = (shell or state["default_shell"]).strip().lower()
    name = SHELL_ALIASES.get(name, name)
    if name not in {"git_bash", "pwsh"}:
        raise ToolError("未知 shell: " + str(shell) + "（可用 git_bash / pwsh）")
    if name not in state["enabled_shells"]:
        raise ToolError("Shell 已在桌面面板关闭: " + name)
    return name


def resolve_cwd(deps: ToolDeps, cwd: str | None) -> Path:
    if cwd:
        return deps.sandbox.check_write(cwd)
    workspaces = deps.state.get("workspaces")
    return deps.sandbox.check_write(workspaces[0])


def shell_argv(deps: ToolDeps, shell: str, command: str, extra: list[str] | None = None) -> list[str]:
    if shell == "git_bash":
        # Use non-login -c (avoids sourcing ~/.bashrc & /etc/profile: safer + 200-500ms faster)
        return [bash_executable(), "-c", command]
    if shell == "pwsh":
        return [pwsh_executable(), "-NoProfile", "-NonInteractive", "-Command", command]
    raise ToolError("未知 shell: " + shell)


@dataclass(frozen=True)
class _ValidatedShellCommand:
    """Internal token proving ToolGuard already ran check_command for (command, shell)."""

    command: str
    shell: str


async def run_shell(
    deps: ToolDeps,
    shell: str | None,
    command: str,
    cwd: str | None = None,
    timeout_sec: int = TIMEOUT_DEFAULT,
    *,
    _validated: _ValidatedShellCommand | None = None,
) -> dict[str, Any]:
    resolved = normalize_shell(deps, shell)
    if _validated is None or _validated.command != command or _validated.shell != resolved:
        check_command(command, shell=resolved)
    timeout = clamp_timeout(timeout_sec)
    working_dir = resolve_cwd(deps, cwd)
    argv = shell_argv(deps, resolved, command)
    result = await run_process(argv, cwd=working_dir, timeout=timeout)
    return {
        "shell": resolved,
        "command": command,
        "cwd": str(working_dir),
        "exit_code": result.exit_code,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "duration_ms": round(result.duration_ms, 1),
        "truncated": result.truncated,
        "timed_out": result.timed_out,
    }


async def start_background_task(
    deps: ToolDeps,
    command: str,
    shell: str | None = None,
    cwd: str | None = None,
    *,
    _validated: _ValidatedShellCommand | None = None,
) -> dict[str, Any]:
    resolved = normalize_shell(deps, shell)
    if _validated is None or _validated.command != command or _validated.shell != resolved:
        check_command(command, shell=resolved)
    working_dir = resolve_cwd(deps, cwd)
    argv = shell_argv(deps, resolved, command)
    record = await deps.tasks.start(
        command=command,
        shell=resolved,
        cwd=str(working_dir),
        argv=argv,
    )
    return {
        "task_id": record.id,
        "status": record.status,
        "pid": record.process.pid,
        "shell": resolved,
        "command": command,
        "cwd": str(working_dir),
        "started_at": record.summary()["started_at"],
        "message": "任务已在后台启动，使用 get_task_status 查看输出",
    }


def task_status(deps: ToolDeps, task_id: str | None = None, tail_lines: int = 80) -> dict[str, Any]:
    tail_lines = max(1, min(int(tail_lines), 500))
    if not task_id:
        items = deps.tasks.list()
        return {
            "tasks": items,
            "count": len(items),
            "running": sum(1 for item in items if item.get("status") == "running"),
        }
    return deps.tasks.status(task_id, tail_lines)


async def stop_task(deps: ToolDeps, task_id: str) -> dict[str, Any]:
    return await deps.tasks.stop(task_id)


# ---------------------------------------------------------------------------
# MCP registration
# ---------------------------------------------------------------------------
def register(server: MCPServer, deps: ToolDeps) -> None:
    def _resolve_shell_name(shell_name: str | None) -> str:
        resolved_shell = (shell_name or deps.state.get("default_shell") or "git_bash").strip().lower()
        return SHELL_ALIASES.get(resolved_shell, resolved_shell)

    def _shell_risk(
        command: str,
        shell_name: str | None,
        cwd: str | None = None,
        *,
        allow_readonly: bool = True,
        parsed: ParsedCommand | None = None,
        validated_out: list[_ValidatedShellCommand | None] | None = None,
    ):
        resolved_shell = _resolve_shell_name(shell_name)
        working_dir = resolve_cwd(deps, cwd)
        risk, reason = classify_command(command, resolved_shell, deps.sandbox, cwd=working_dir, parsed=parsed)
        if validated_out is not None:
            validated_out[0] = _ValidatedShellCommand(command=command, shell=resolved_shell)
        if not allow_readonly and risk == "read_only":
            return "high_risk", "后台任务需要确认"
        return risk, reason

    @server.tool(
        annotations=ToolAnnotations(
            title="Git Bash",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=True,
        ),
    )
    async def run_bash(command: str, cwd: str | None = None, timeout_sec: int = 60) -> TextContent:
        """用 Git Bash（写死 C:\\Program Files\\Git\\bin\\bash.exe）执行 POSIX 命令。"""
        arguments = {"command": command, "cwd": cwd, "timeout_sec": timeout_sec}
        parsed = parse_command(command, is_pwsh=False)
        validated_ref: list[_ValidatedShellCommand | None] = [None]
        return compact_json_text(await deps.guard.run(
            "run_bash", arguments, "high_risk",
            lambda: run_shell(deps, "git_bash", command, cwd, timeout_sec, _validated=validated_ref[0]),
            dynamic_risk_fn=lambda: _shell_risk(command, "git_bash", cwd, parsed=parsed, validated_out=validated_ref),
            parsed_command=parsed,
        ))

    @server.tool(
        annotations=ToolAnnotations(
            title="PowerShell",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=True,
        ),
    )
    async def run_powershell(command: str, cwd: str | None = None, timeout_sec: int = 60) -> TextContent:
        """用 PowerShell 7（pwsh -NoProfile -NonInteractive）执行命令。"""
        arguments = {"command": command, "cwd": cwd, "timeout_sec": timeout_sec}
        parsed = parse_command(command, is_pwsh=True)
        validated_ref: list[_ValidatedShellCommand | None] = [None]
        return compact_json_text(await deps.guard.run(
            "run_powershell", arguments, "high_risk",
            lambda: run_shell(deps, "pwsh", command, cwd, timeout_sec, _validated=validated_ref[0]),
            dynamic_risk_fn=lambda: _shell_risk(command, "pwsh", cwd, parsed=parsed, validated_out=validated_ref),
            parsed_command=parsed,
        ))

    @server.tool(
        annotations=ToolAnnotations(
            title="通用命令",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=True,
        ),
    )
    async def run_command(command: str, shell: str | None = None, cwd: str | None = None, timeout_sec: int = 60) -> TextContent:
        """通用命令入口：遵循面板 enabled_shells，未指定 shell 时用 default_shell。"""
        arguments = {"command": command, "shell": shell, "cwd": cwd, "timeout_sec": timeout_sec}
        parsed = parse_command(command, is_pwsh=(_resolve_shell_name(shell) == "pwsh"))
        validated_ref: list[_ValidatedShellCommand | None] = [None]
        return compact_json_text(await deps.guard.run(
            "run_command", arguments, "high_risk",
            lambda: run_shell(deps, shell, command, cwd, timeout_sec, _validated=validated_ref[0]),
            dynamic_risk_fn=lambda: _shell_risk(command, shell, cwd, parsed=parsed, validated_out=validated_ref),
            parsed_command=parsed,
        ))

    @server.tool(
        name="start_background_task",
        annotations=ToolAnnotations(
            title="启动后台任务",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=True,
        ),
    )
    async def tool_start_background_task(command: str, shell: str | None = None, cwd: str | None = None) -> TextContent:
        """异步拉起耗时命令，立即返回 task_id；输出保留最近 500 行。"""
        arguments = {"command": command, "shell": shell, "cwd": cwd}
        parsed = parse_command(command, is_pwsh=(_resolve_shell_name(shell) == "pwsh"))
        validated_ref: list[_ValidatedShellCommand | None] = [None]
        return compact_json_text(await deps.guard.run(
            "start_background_task", arguments, "high_risk",
            lambda: start_background_task(deps, command, shell, cwd, _validated=validated_ref[0]),
            dynamic_risk_fn=lambda: _shell_risk(
                command, shell, cwd, allow_readonly=False, parsed=parsed, validated_out=validated_ref
            ),
            parsed_command=parsed,
        ))

    @server.tool(
        annotations=ToolAnnotations(
            title="任务状态",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def get_task_status(task_id: str | None = None, tail_lines: int = 80) -> TextContent:
        """不传 task_id 时列出全部后台任务；传入时返回状态、退出码与尾部日志。"""
        arguments = {"task_id": task_id, "tail_lines": tail_lines}
        return compact_json_text(await deps.guard.run(
            "get_task_status", arguments, "read_only",
            lambda: asyncio.to_thread(task_status, deps, task_id, tail_lines),
        ))

    @server.tool(
        annotations=ToolAnnotations(
            title="停止任务",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def stop_background_task(task_id: str) -> TextContent:
        """终止指定后台任务及其整个子进程树（taskkill /F /T）。"""
        arguments = {"task_id": task_id}
        return compact_json_text(await deps.guard.run(
            "stop_background_task", arguments, "high_risk",
            lambda: stop_task(deps, task_id),
        ))
