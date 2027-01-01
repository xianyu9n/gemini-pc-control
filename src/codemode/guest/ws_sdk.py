"""Guest-side pure IPC workspace SDK injected as global ``ws`` in Code Mode.

This module MUST stay stdlib-only and perform zero direct filesystem, process,
or network I/O. Every workspace operation is forwarded to the host bridge over
the portless stdin/stdout JSON-RPC channel.
"""

from __future__ import annotations

MYPY = False
if MYPY:
    from typing import Any, Callable

    RpcCallable = Callable[[str, dict[str, Any]], Any]
    EmitCallable = Callable[[str, Any], None]


class WorkspaceSDK:
    """Pure IPC client exposed to Code Mode scripts as ``ws``."""

    def __init__(self, rpc_call: RpcCallable, emit_fn: EmitCallable) -> None:
        self._rpc = rpc_call
        self._emit = emit_fn

    # -- L0 read-only methods ----------------------------------------------
    def list_dir(
        self,
        path: str = ".",
        *,
        max_depth: int = 3,
        max_entries: int = 200,
        include_metadata: bool = True,
    ) -> dict[str, Any]:
        """Return entries with metadata, or grouped names with include_metadata=False."""
        result = self._rpc(
            "ws.list_dir",
            {
                "path": path,
                "max_depth": max_depth,
                "max_entries": max_entries,
                "include_metadata": include_metadata,
            },
        )
        return dict(result) if isinstance(result, dict) else ({"entries": []} if include_metadata else {"dirs": {}})

    def glob(
        self,
        pattern: str,
        *,
        root: str = ".",
        max_results: int = 500,
    ) -> list[str]:
        """Find workspace-relative POSIX file paths matching *pattern*."""
        result = self._rpc(
            "ws.glob",
            {
                "pattern": pattern,
                "root": root,
                "max_results": max_results,
            },
        )
        return list(result) if isinstance(result, list) else []

    def read_text(
        self,
        path: str,
        *,
        start_line: int | None = None,
        end_line: int | None = None,
        max_bytes: int | None = None,
    ) -> str:
        """Read UTF-8/GBK text content (or an inclusive 1-based line slice)."""
        params: dict[str, Any] = {"path": path}
        if start_line is not None:
            params["start_line"] = start_line
        if end_line is not None:
            params["end_line"] = end_line
        if max_bytes is not None:
            params["max_bytes"] = max_bytes
        result = self._rpc("ws.read_text", params)
        return str(result) if result is not None else ""

    def grep(
        self,
        pattern: str,
        *,
        path: str = ".",
        is_regex: bool = False,
        max_results: int = 200,
        file_glob: str | None = None,
    ) -> list[dict[str, Any]]:
        """Search text files under *path* and return structured match records."""
        params: dict[str, Any] = {
            "pattern": pattern,
            "path": path,
            "is_regex": is_regex,
            "max_results": max_results,
        }
        if file_glob is not None:
            params["file_glob"] = file_glob
        result = self._rpc("ws.grep", params)
        return list(result) if isinstance(result, list) else []

    def git_status(self) -> dict[str, Any]:
        """Return structured ``git status`` for the current workspace."""
        result = self._rpc("ws.git_status", {})
        return dict(result) if isinstance(result, dict) else {}

    def git_diff(self, path: str | None = None, *, staged: bool = False) -> str:
        """Return ``git diff`` output (working tree or staged) for the workspace."""
        params: dict[str, Any] = {"staged": staged}
        if path is not None:
            params["path"] = path
        result = self._rpc("ws.git_diff", params)
        return str(result) if result is not None else ""

    # -- L1 reversible write methods (require access_mode="read_write") ----
    def write_text(
        self,
        path: str,
        content: str,
        *,
        overwrite: bool = True,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Write UTF-8 text atomically with automatic UndoStore snapshot."""
        result = self._rpc(
            "ws.write_text",
            {
                "path": path,
                "content": content,
                "overwrite": overwrite,
                "dry_run": dry_run,
            },
        )
        return dict(result) if isinstance(result, dict) else {}

    def apply_patch(
        self,
        path: str,
        old_text: str | None = None,
        new_text: str | None = None,
        *,
        hunks: list[dict[str, str]] | None = None,
        ignore_whitespace: bool = False,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Replace a unique occurrence of *old_text* with *new_text* in *path*."""
        result = self._rpc(
            "ws.apply_patch",
            {
                "path": path,
                "old_text": old_text,
                "new_text": new_text,
                "hunks": hunks,
                "ignore_whitespace": ignore_whitespace,
                "dry_run": dry_run,
            },
        )
        return dict(result) if isinstance(result, dict) else {}

    def help(self, topic: str = "") -> dict[str, str]:
        """List API signatures or obtain help for a named method or topic (e.g. 'apply_patch', 'sandbox')."""
        return dict(self._rpc("ws.help", {"topic": topic}))

    def run_check(self, name: str, targets: list[str]) -> dict[str, Any]:
        """Run one fixed, explicitly authorized development check."""
        return dict(self._rpc("ws.run_check", {"name": name, "targets": targets}))

    def save_state(self, key: str, obj: Any, *, ttl_sec: int = 600) -> dict[str, int]:
        """Stage a bounded JSON value until this run completes successfully."""
        return dict(self._rpc("ws.save_state", {"key": key, "obj": obj, "ttl_sec": ttl_sec}))

    def load_state(self, key: str) -> Any:
        """Return a scoped value, or None if missing/expired."""
        return self._rpc("ws.load_state", {"key": key})

    # -- Structured output channel (separate from print() debug logs) ------
    def emit(self, key: str, value: Any) -> None:
        """Emit a structured key-value result (16 KB aggregate limit)."""
        self._emit(key, value)
