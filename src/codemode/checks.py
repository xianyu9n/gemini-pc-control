"""Explicitly leased development checks. No shell, arbitrary argv, PATH or inherited credentials."""
from __future__ import annotations

import asyncio
import json
import os
import sys
import sysconfig
import tempfile
from pathlib import Path, PureWindowsPath
from typing import TYPE_CHECKING, Any

from ..mcp_server.proc import (
    _read_stream_bounded,
    close_subprocess_transport,
    decode_console,
    hidden_subprocess_kwargs,
)
from ..mcp_server.tools_fs import _is_reparse_or_symlink
from ..security.sandbox import is_within
from .job_object import WindowsJobObject
from .runner import build_minimal_env, resolve_base_python_executable

if TYPE_CHECKING:
    from ..mcp_server.common import ToolDeps

MAX_TARGETS = 32
MAX_OUTPUT_BYTES = 16 * 1024
CHECK_TIMEOUT = 15.0
CHECKS = ("ruff", "mypy")
MAX_SOURCE_BYTES = 2 << 20
MAX_SNAPSHOT_BYTES = 8 << 20
GATE = Path(__file__).resolve().parent / "guest" / "check_gate.py"


def _checked_targets(deps: ToolDeps, root: Path, targets: Any) -> list[str]:
    if not isinstance(targets, list) or not 1 <= len(targets) <= MAX_TARGETS:
        raise ValueError(f"pass 1..{MAX_TARGETS} explicit Python files as targets")
    paths = []
    for raw in targets:
        if not isinstance(raw, str) or not raw or len(raw) > 512 or raw != raw.strip():
            raise ValueError("invalid check target")
        rel = PureWindowsPath(raw)
        if rel.anchor or ".." in rel.parts or rel.suffix.lower() not in (".py", ".pyi"):
            raise ValueError("targets must be relative .py/.pyi files within the workspace")
        if any(c in raw for c in ':*?<>|"') or any(ord(c) < 32 for c in raw):
            raise ValueError("invalid check target characters")
        target = root
        for part in rel.parts:
            if part.startswith(("-", "@")) or part.endswith((" ", ".")):
                raise ValueError("option-like or ambiguous targets are not allowed")
            target /= part
            if _is_reparse_or_symlink(target):
                raise PermissionError("missing or redirected target")
        resolved = deps.sandbox.check_read(str(target))
        if resolved != target or not resolved.is_file() or not is_within(resolved, root):
            raise PermissionError("check targets must be regular workspace files")
        paths.append(str(resolved))
    return paths


def _check_policy_and_inputs(deps: ToolDeps, name: str, lease_id: str | None, client: str | None) -> tuple[str, str]:
    if not isinstance(name, str) or name not in CHECKS:
        raise PermissionError("only static ruff/mypy checks are supported; pytest is disabled")
    snapshot = deps.state.snapshot()
    if snapshot["emergency_stop"] or not all(
        snapshot["tool_switches"].get(tool, True) for tool in ("run_workspace_script", "run_command")
    ):
        raise PermissionError("checks disabled by current policy")
    if not client or not lease_id:
        raise PermissionError("a scoped, dual-capability lease is required")
    return lease_id, client


def _verify_check_lease(lease: Any, root: Path, name: str, client: str) -> None:
    if (
        lease is None or lease.client_id != client or not lease.workspaces
        or not {"workspace_script", "dev_commands"}.issubset(lease.capabilities)
        or not lease.matches("run_command", {"command": name, "cwd": str(root)}, client_id=client)
    ):
        raise PermissionError("both workspace_script and dev_commands are required on one scoped lease")


def _authorize(deps: ToolDeps, root: Path, name: str, lease_id: str | None, client: str | None) -> None:
    checked_lease_id, checked_client = _check_policy_and_inputs(deps, name, lease_id, client)
    lease = deps.approvals.match_lease_by_id(
        checked_lease_id, "run_workspace_script", {"workspace_root": str(root)}, client_id=checked_client,
    )
    _verify_check_lease(lease, root, name, checked_client)


async def _async_authorize(deps: ToolDeps, root: Path, name: str, lease_id: str | None, client: str | None) -> None:
    checked_lease_id, checked_client = _check_policy_and_inputs(deps, name, lease_id, client)
    lease = await deps.approvals.async_match_lease_by_id(
        checked_lease_id, "run_workspace_script", {"workspace_root": str(root)}, client_id=checked_client,
    )
    _verify_check_lease(lease, root, name, checked_client)


def _toolchain(root: Path, name: str) -> tuple[Path, Path]:
    """Use only the host runtime. Never pick check executables or plugins from the workspace."""
    if sys.platform != "win32" or getattr(sys, "frozen", False):
        raise PermissionError("static checks require an installed Windows Python and Job Object support")
    python = Path(resolve_base_python_executable()).resolve(strict=True)
    install = Path(sysconfig.get_path("scripts")) / "ruff.exe" if name == "ruff" else Path(sysconfig.get_path("purelib"))
    runtime = Path(sys.prefix).resolve(strict=True)
    if (
        not python.is_file() or not is_within(python, Path(sys.base_prefix).resolve(strict=True))
        or not is_within(install.resolve(strict=True), runtime) or _is_reparse_or_symlink(install)
        or any(is_within(file.resolve(strict=True), root) for file in (install, python, GATE))
        or is_within(root, runtime) or is_within(root, Path(sys.base_prefix).resolve(strict=True))
        or (name == "ruff" and not install.is_file())
        or (name == "mypy" and not (install / "mypy" / "__main__.py").is_file())
    ):
        raise PermissionError("no separate trusted check installation available")
    return python, install


def _snapshot(deps: ToolDeps, root: Path, paths: list[str]) -> dict[str, tuple[str, bytes]]:
    """Copy approved source bytes only. No project package names, configs, plugins or symlinks."""
    copied = {}
    total = 0
    for i, path in enumerate(paths):
        target = Path(path)
        before = target.stat(follow_symlinks=False)
        if before.st_size > MAX_SOURCE_BYTES or total + before.st_size > MAX_SNAPSHOT_BYTES:
            raise ValueError("static check input exceeds 2 MiB/file or 8 MiB total")
        with target.open("rb") as handle:
            opened = os.fstat(handle.fileno())
            if not os.path.samestat(before, opened):
                raise PermissionError("check target changed")
            raw = handle.read(MAX_SOURCE_BYTES + 1)
        current = target.stat(follow_symlinks=False)
        if (
            not os.path.samestat(opened, current) or before.st_mtime_ns != current.st_mtime_ns
            or len(raw) != before.st_size or deps.sandbox.check_read(path) != target
            or not is_within(target.resolve(strict=True), root)
        ):
            raise PermissionError("check target changed while copying")
        raw.decode("utf-8-sig")
        total += len(raw)
        filename = f"source_{i:03d}{target.suffix.lower()}"
        copied[filename] = (target.relative_to(root).as_posix(), raw)
    return copied


def _prepare_check(
    deps: ToolDeps, root: Path, name: str, targets: Any,
) -> tuple[Path, Path, dict[str, tuple[str, bytes]]]:
    python, install = _toolchain(root, name)
    paths = _checked_targets(deps, root, targets)
    sources = _snapshot(deps, root, paths)
    return python, install, sources


def _create_scratch_dir(root: Path) -> tuple[tempfile.TemporaryDirectory[str], Path]:
    scratch_dir = tempfile.TemporaryDirectory(prefix="cm-check-")
    try:
        tmp = Path(scratch_dir.name).resolve(strict=True)
        if is_within(tmp, root):
            raise PermissionError("static checks require a separate temporary directory")
    except BaseException:
        scratch_dir.cleanup()
        raise
    return scratch_dir, tmp


def _stage_sources(tmp: Path, name: str, sources: dict[str, tuple[str, bytes]]) -> None:
    for file, (_, raw) in sources.items():
        with (tmp / file).open("xb") as handle:
            handle.write(raw)
    if name == "mypy":
        (tmp / "check.ini").write_text("[mypy]\nplugins =\n", encoding="utf-8")


async def run_check(
    deps: ToolDeps, root: Path, name: Any, targets: Any, *, lease_id: str | None, client: str | None,
) -> dict[str, Any]:
    await _async_authorize(deps, root, name, lease_id, client)
    python, install, sources = await asyncio.to_thread(_prepare_check, deps, root, name, targets)
    scratch_dir, tmp = await asyncio.to_thread(_create_scratch_dir, root)
    try:
        with WindowsJobObject(memory_limit_bytes=768 << 20, active_process_limit=2 if name == "ruff" else 1) as job:
            if not job.is_active:
                raise PermissionError("static checks require a Windows Job Object")
            # Start a trusted, blocking stub only. No site, project path, source or checker
            # arguments reach the process until the OS job and the lease are verified.
            process = await asyncio.create_subprocess_exec(
                str(python), "-I", "-S", "-B", "-X", "utf8", str(GATE),
                cwd=str(tmp), env=build_minimal_env(tmp), stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, **hidden_subprocess_kwargs(),
            )
            try:
                job.assign_pid(process.pid)
                if process.stdin is None or process.returncode is not None:
                    raise PermissionError("static check gate unavailable")
                await asyncio.to_thread(_stage_sources, tmp, name, sources)
                await _async_authorize(deps, root, name, lease_id, client)
                request = json.dumps([name, str(install), list(sources)], ensure_ascii=True)
                process.stdin.write((request + "\n").encode("ascii"))
                await process.stdin.drain()
                process.stdin.close()
                try:
                    async with asyncio.timeout(CHECK_TIMEOUT):
                        out, err = await asyncio.gather(
                            _read_stream_bounded(process.stdout, MAX_OUTPUT_BYTES),
                            _read_stream_bounded(process.stderr, MAX_OUTPUT_BYTES),
                        )
                        code = await process.wait()
                except TimeoutError:
                    return {"exit_code": None, "timed_out": True, "stdout": "", "stderr": "", "truncated": True}
                return {
                    "exit_code": code, "timed_out": False,
                    "stdout": decode_console(out[0]), "stderr": decode_console(err[0]),
                    "truncated": out[1] or err[1],
                    "targets": {file: relative for file, (relative, _) in sources.items()},
                }
            finally:
                if process.stdin is not None:
                    process.stdin.close()
                job.close()
                try:
                    if process.returncode is None:
                        await asyncio.wait_for(process.wait(), timeout=2.0)
                except TimeoutError:
                    if process.returncode is None:
                        process.kill()
                finally:
                    close_subprocess_transport(process)
    finally:
        try:
            await asyncio.to_thread(scratch_dir.cleanup)
        except asyncio.CancelledError:
            try:
                scratch_dir.cleanup()
            except FileNotFoundError:
                pass
            raise
