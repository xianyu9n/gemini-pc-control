"""MCP tools for Code Mode workspace script orchestration.

Provides two entrypoints sharing the same isolated runner, bridge, output guard,
and ``ToolGuard`` pipeline:

* ``run_readonly_workspace_script``: statically annotated with ``readOnlyHint=True``
  and hard-locked to ``access_mode="read_only"`` so MCP clients can auto-approve
  pure read-only workspace analysis without confirmation prompts.
* ``run_workspace_script``: full read/write orchestration entrypoint preserving
  ``workspace_script`` lease, PIN protection, and ``dry_run`` backwards compatibility.
"""

from __future__ import annotations

import asyncio
import hashlib
import secrets
from pathlib import Path
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from ..codemode.bridge import AccessMode, WorkspaceBridge
from ..codemode.output_guard import (
    DEFAULT_MAX_OUTPUT_CHARS,
    clamp_output_budget,
    guard_output,
)
from ..codemode.runner import IsolatedRunner, RunnerConfig
from ..security.gate import Risk, _current_client
from .common import ToolDeps

MIN_SCRIPT_TIMEOUT_SEC = 1
MAX_SCRIPT_TIMEOUT_SEC = 60
DEFAULT_SCRIPT_TIMEOUT_SEC = 20
_VALID_ACCESS_MODES = frozenset({"read_only", "read_write"})


def _runs_dir_for_deps(deps: ToolDeps) -> Path:
    """Resolve ``.runtime/codemode_runs`` anchored to the active settings root."""
    return deps.settings.data_dir.parent / ".runtime" / "codemode_runs"


async def _run_codemode_script(
    deps: ToolDeps,
    *,
    tool_name: str,
    workspace_root: str,
    access_mode: AccessMode,
    intent_summary: str,
    script: str,
    lease_id: str | None,
    dry_run: bool,
    timeout_sec: int,
    max_output_chars: int,
    readonly_only: bool,
    atomic: bool = False,
) -> dict[str, Any]:
    summary_text = str(intent_summary or "").strip()
    if not summary_text:
        raise ToolError("intent_summary 不能为空")

    clamped_timeout = max(MIN_SCRIPT_TIMEOUT_SEC, min(int(timeout_sec), MAX_SCRIPT_TIMEOUT_SEC))
    clamped_output = clamp_output_budget(max_output_chars)
    typed_mode: AccessMode = "read_only" if readonly_only else access_mode
    is_dry_run = False if readonly_only else bool(dry_run)
    requested_lease_id = (
        None
        if readonly_only
        else (lease_id.strip() if isinstance(lease_id, str) and lease_id.strip() else None)
    )

    if readonly_only:
        args_for_gate: dict[str, Any] = {
            "workspace_root": workspace_root,
            "intent_summary": summary_text,
            "script": script,
            "timeout_sec": clamped_timeout,
            "max_output_chars": clamped_output,
        }
    else:
        args_for_gate = {
            "workspace_root": workspace_root,
            "access_mode": typed_mode,
            "intent_summary": summary_text,
            "script": script,
            "lease_id": requested_lease_id,
            "atomic": atomic,
            "dry_run": is_dry_run,
            "timeout_sec": clamped_timeout,
            "max_output_chars": clamped_output,
        }

    matched_lease_holder: dict[str, str | None] = {"lease_id": None}

    def _dynamic_risk() -> tuple[Risk, str]:
        if typed_mode == "read_only" or is_dry_run:
            deps.sandbox.check_read(workspace_root)
            return "read_only", ""

        resolved = deps.sandbox.check_write(workspace_root)
        client_id, _ = _current_client()
        match_args = {"workspace_root": str(resolved)}
        if requested_lease_id is not None:
            lease = deps.approvals.match_lease_by_id(
                requested_lease_id,
                "run_workspace_script",
                match_args,
                client_id=client_id,
            )
        else:
            lease = deps.approvals.match_lease(
                "run_workspace_script",
                match_args,
                client_id=client_id,
            )
        if lease is not None:
            matched_lease_holder["lease_id"] = lease.lease_id
            return "reversible_write", f"命中有效工作区脚本租约 {lease.lease_id}"
        return (
            "critical",
            "Code Mode 写入模式需要覆盖该工作区的 workspace_script 租约，或通过审批 PIN 单次放行",
        )

    async def _execute() -> dict[str, Any]:
        resolved_root = (
            deps.sandbox.check_write(workspace_root)
            if (typed_mode == "read_write" and not is_dry_run)
            else deps.sandbox.check_read(workspace_root)
        )
        if not resolved_root.exists() or not resolved_root.is_dir():
            raise ToolError(f"workspace_root 不存在或不是目录: {resolved_root}")

        run_id = "cm_" + secrets.token_hex(6)
        script_sha256 = hashlib.sha256(script.encode("utf-8", errors="replace")).hexdigest()
        client_id, subject = _current_client()
        action_category = "code_mode_read" if (typed_mode == "read_only" or is_dry_run) else "code_mode_write"

        bridge = WorkspaceBridge(
            deps,
            resolved_root,
            access_mode=typed_mode,
            dry_run=is_dry_run,
            atomic=atomic, lease_id=matched_lease_holder["lease_id"],
            client_id=client_id, subject=subject,
        )
        runner = IsolatedRunner(RunnerConfig(timeout_sec=float(clamped_timeout)))
        transaction: dict[str, Any] | None = None
        try:
            result = await runner.run(
                script,
                workspace_root=resolved_root,
                rpc_handler=bridge.dispatch,
            )
            if result.ok and bridge.aborted:
                result.ok = False
                result.error_code = "transaction_aborted"
                result.error_type = "RuntimeError"
                result.error_message = "a rejected operation aborted the transaction"
            if result.ok:
                try:
                    bridge.scratch.commit()
                except ValueError as exc:
                    result.ok = False
                    result.error_code = "scratch_commit_failed"
                    result.error_type = "ValueError"
                    result.error_message = str(exc)
        except BaseException as exc:
            if bridge.journal is not None:
                transaction = await asyncio.shield(asyncio.to_thread(bridge.journal.finish, rollback=True))
                deps.audit.record(
                    "code_mode_run", tool=tool_name, ok=False, error=type(exc).__name__,
                    client_id=client_id, subject=subject, action_category=action_category,
                    action_summary=summary_text,
                    detail={"run_id": run_id, "transaction": transaction, "workspace_root": str(resolved_root),
                            "access_mode": typed_mode, "dry_run": is_dry_run, "script_sha256": script_sha256,
                            "modified_files": list(bridge.modified_files), "undo_ids": list(bridge.undo_ids),
                            "checks": bridge.checks},
                )
            raise
        if bridge.journal is not None:
            if result.ok:
                # No pending writes after the runner's successful return.
                transaction = await asyncio.shield(asyncio.to_thread(bridge.journal.finish, rollback=False))
            else:
                transaction = await asyncio.shield(asyncio.to_thread(bridge.journal.finish, rollback=True))

        runs_dir = _runs_dir_for_deps(deps)
        guarded_stdout = await asyncio.to_thread(
            guard_output,
            result.stdout,
            run_id=run_id,
            max_output_chars=clamped_output,
            base_dir=runs_dir,
            filename="stdout.log",
        )
        stderr_preview = result.stderr
        stderr_log_ref: str | None = None
        if result.stderr and len(result.stderr) > min(2000, clamped_output):
            guarded_stderr = await asyncio.to_thread(
                guard_output,
                result.stderr,
                run_id=run_id,
                max_output_chars=min(2000, clamped_output),
                base_dir=runs_dir,
                filename="stderr.log",
            )
            stderr_preview = guarded_stderr.text
            stderr_log_ref = guarded_stderr.log_ref

        effective_lease_id = matched_lease_holder["lease_id"]
        deps.audit.record(
            "code_mode_run",
            tool=tool_name,
            ok=result.ok,
            error=result.error_message if not result.ok else None,
            duration_ms=result.duration_ms,
            client_id=client_id,
            subject=subject,
            action_category=action_category,
            action_summary=summary_text,
            detail={
                "run_id": run_id,
                "workspace_root": str(resolved_root),
                "access_mode": typed_mode,
                "dry_run": is_dry_run,
                "script_sha256": script_sha256,
                "lease_id": effective_lease_id,
                "ops_count": bridge.ops_count,
                "transaction": transaction,
                "checks": bridge.checks,
                "modified_files": list(bridge.modified_files),
                "undo_ids": list(bridge.undo_ids),
                "denied_ops": list(bridge.denied_ops),
                "output_tier": guarded_stdout.tier,
                "log_ref": guarded_stdout.log_ref,
            },
        )

        payload: dict[str, Any] = {
            "ok": result.ok,
            "run_id": run_id,
            "workspace_root": str(resolved_root),
            "access_mode": typed_mode,
            "dry_run": is_dry_run,
            "lease_id": effective_lease_id,
            "duration_ms": round(result.duration_ms, 2),
            "emitted": result.emitted,
            "stdout": guarded_stdout.text,
            "stdout_tier": guarded_stdout.tier,
            "stdout_truncated": guarded_stdout.truncated or result.stdout_truncated,
            "log_ref": guarded_stdout.log_ref,
            "error_line_count": guarded_stdout.error_line_count,
            "stderr": stderr_preview,
            "ops_count": bridge.ops_count,
            "modified_files": list(bridge.modified_files),
            "undo_ids": list(bridge.undo_ids),
            "denied_ops": list(bridge.denied_ops),
        }
        if transaction is not None:
            payload["transaction"] = transaction
        if bridge.checks:
            payload["checks"] = bridge.checks
        if stderr_log_ref is not None:
            payload["stderr_log_ref"] = stderr_log_ref
        if guarded_stdout.error_samples:
            payload["error_samples"] = list(guarded_stdout.error_samples)
        if bridge.dry_run_diffs:
            payload["dry_run_diffs"] = list(bridge.dry_run_diffs)
        if not result.ok:
            error_info: dict[str, Any] = {
                "code": result.error_code,
                "type": result.error_type,
                "message": result.error_message,
                "validation_issues": list(result.validation_issues),
            }
            if result.error_lineno is not None:
                error_info["lineno"] = result.error_lineno
            if result.error_line is not None:
                error_info["code_line"] = result.error_line
            if result.error_traceback is not None:
                error_info["traceback"] = result.error_traceback
            payload["error"] = error_info
        return payload

    result_obj: dict[str, Any] = await deps.guard.run(
        tool_name,
        args_for_gate,
        "read_only",
        _execute,
        dynamic_risk_fn=_dynamic_risk,
    )
    return result_obj


async def run_readonly_workspace_script(
    deps: ToolDeps,
    workspace_root: str,
    intent_summary: str,
    script: str,
    timeout_sec: int = DEFAULT_SCRIPT_TIMEOUT_SEC,
    max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
) -> dict[str, Any]:
    """Execute a read-only Python orchestration script via the isolated Code Mode runner."""
    return await _run_codemode_script(
        deps,
        tool_name="run_readonly_workspace_script",
        workspace_root=workspace_root,
        access_mode="read_only",
        intent_summary=intent_summary,
        script=script,
        lease_id=None,
        dry_run=False,
        timeout_sec=timeout_sec,
        max_output_chars=max_output_chars,
        readonly_only=True,
    )


async def run_workspace_script(
    deps: ToolDeps,
    workspace_root: str,
    access_mode: Literal["read_only", "read_write"],
    intent_summary: str,
    script: str,
    lease_id: str | None = None,
    dry_run: bool = False,
    timeout_sec: int = DEFAULT_SCRIPT_TIMEOUT_SEC,
    max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
    atomic: bool = False,
) -> dict[str, Any]:
    """Execute a bounded Python orchestration script via the isolated Code Mode runner."""
    mode = str(access_mode or "").strip()
    if mode not in _VALID_ACCESS_MODES:
        raise ToolError("access_mode 必须为 'read_only' 或 'read_write'")
    if atomic and mode != "read_write":
        raise ToolError("atomic requires access_mode=read_write")
    typed_mode: AccessMode = "read_write" if mode == "read_write" else "read_only"
    return await _run_codemode_script(
        deps,
        tool_name="run_workspace_script",
        workspace_root=workspace_root,
        access_mode=typed_mode,
        intent_summary=intent_summary,
        script=script,
        lease_id=lease_id,
        dry_run=dry_run,
        timeout_sec=timeout_sec,
        max_output_chars=max_output_chars,
        readonly_only=False,
        atomic=atomic,
    )


def register(server: MCPServer, deps: ToolDeps) -> None:
    @server.tool(
        name="run_readonly_workspace_script",
        annotations=ToolAnnotations(
            title="工作区只读脚本编排",
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def tool_run_readonly_workspace_script(
        workspace_root: str,
        intent_summary: str,
        script: str,
        timeout_sec: int = DEFAULT_SCRIPT_TIMEOUT_SEC,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
    ) -> dict[str, Any]:
        """在隔离的受限 Python 沙箱中通过预注入全局对象 `ws` 编排纯只读工作区检索与分析（支持 MCP readOnlyHint 免确认放行）。

        跨文件检索、统计、依赖分析等只读场景优先使用本工具；需要修改文件请改用 `run_workspace_script`。

        常用：ws.list_dir、ws.glob、ws.read_text、ws.grep、ws.emit(key, value)（共 16 KiB）。
        使用 ws.help() 或 ws.help("git_diff") 按需查询只读接口、暂存读取及参数。
        沙箱约束：服务端硬锁定只读模式，任何写入调用（ws.write_text / ws.apply_patch）都会被立即拒绝；仅允许标准库 re/json/math/collections/itertools/functools/datetime/difflib/ast/statistics/fnmatch 及 `from pathlib import PurePath, PureWindowsPath`；禁止 os/sys/subprocess/socket/open。"""
        return await run_readonly_workspace_script(
            deps,
            workspace_root=workspace_root,
            intent_summary=intent_summary,
            script=script,
            timeout_sec=timeout_sec,
            max_output_chars=max_output_chars,
        )

    @server.tool(
        name="run_workspace_script",
        annotations=ToolAnnotations(
            title="工作区脚本编排",
            readOnlyHint=False,
            destructiveHint=True,
            idempotentHint=False,
            openWorldHint=False,
        ),
    )
    async def tool_run_workspace_script(
        workspace_root: str,
        access_mode: Literal["read_only", "read_write"],
        intent_summary: str,
        script: str,
        lease_id: str | None = None,
        dry_run: bool = False,
        timeout_sec: int = DEFAULT_SCRIPT_TIMEOUT_SEC,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
        atomic: bool = False,
    ) -> dict[str, Any]:
        """在隔离的受限 Python 沙箱中通过预注入全局对象 `ws` 编排批量工作区可逆修改（或兼容只读分析）。

        跨文件纯只读分析优先使用 `run_readonly_workspace_script`（免确认放行）；批量可逆修改使用本工具。

        常用：ws.list_dir、ws.glob、ws.read_text、ws.grep、ws.emit(key, value)（共 16 KiB）。
        写入：ws.write_text(path, content)、ws.apply_patch(path, old_text, new_text)；支持 hunks。
        atomic=True 时脚本异常或写入拒绝会逆序还原本次文件改动；并发冲突见 transaction.errors。
        dry_run=True 仅预览。ws.help() 或 ws.help("apply_patch") 按需查看方法、暂存、校验。
        ws.run_check 只在 Windows 临时源码副本运行 ruff/mypy 静态检查，不加载项目配置；pytest 暂不支持。需同一租约显式包含 workspace_script 和 dev_commands。
        沙箱约束：仅允许标准库 re/json/math/collections/itertools/functools/datetime/difflib/ast/statistics/fnmatch 及 `from pathlib import PurePath, PureWindowsPath`；禁止 os/sys/subprocess/socket/open；写入 .ps1/.bat/.exe/.git/hooks/.vscode/tasks.json 或越界路径会被立即拒绝。`read_write` 需先申请包含 `workspace_script` 能力的租约或经审批 PIN 确认。"""
        return await run_workspace_script(
            deps,
            workspace_root=workspace_root,
            access_mode=access_mode,
            intent_summary=intent_summary,
            script=script,
            lease_id=lease_id,
            dry_run=dry_run,
            atomic=atomic,
            timeout_sec=timeout_sec,
            max_output_chars=max_output_chars,
        )
