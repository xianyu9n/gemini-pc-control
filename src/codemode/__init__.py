"""Code Mode isolated Python execution foundation and workspace orchestration."""

from __future__ import annotations

from importlib import import_module
from typing import Any

from .job_object import JobObjectError, WindowsJobObject
from .output_guard import (
    DEFAULT_LOG_TTL_SECONDS,
    DEFAULT_MAX_OUTPUT_CHARS,
    MAX_CAPTURE_BYTES,
    MAX_OUTPUT_CHARS_LIMIT,
    MIN_OUTPUT_CHARS,
    TIER1_MAX_CHARS,
    TIER2_MAX_CHARS,
    GuardedOutput,
    clamp_output_budget,
    cleanup_expired_runs,
    guard_output,
)
from .validator import (
    ALLOWED_MODULES,
    ALLOWED_PATHLIB_NAMES,
    FORBIDDEN_BUILTINS,
    ScriptValidationError,
    ValidationIssue,
    ValidationResult,
    validate_script,
)

# Lazily re-exported symbols that depend on ``src.mcp_server`` (avoids circular
# imports when ``src.mcp_server.proc`` imports ``src.codemode.job_object``).
_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "BOOTSTRAP_PATH": (".runner", "BOOTSTRAP_PATH"),
    "DEFAULT_MEMORY_LIMIT_MB": (".runner", "DEFAULT_MEMORY_LIMIT_MB"),
    "DEFAULT_TIMEOUT_SEC": (".runner", "DEFAULT_TIMEOUT_SEC"),
    "MAX_TIMEOUT_SEC": (".runner", "MAX_TIMEOUT_SEC"),
    "IsolatedRunner": (".runner", "IsolatedRunner"),
    "RpcHandler": (".runner", "RpcHandler"),
    "RunnerConfig": (".runner", "RunnerConfig"),
    "RunResult": (".runner", "RunResult"),
    "build_minimal_env": (".runner", "build_minimal_env"),
    "resolve_base_python_executable": (".runner", "resolve_base_python_executable"),
    "DEFAULT_MAX_READ_BYTES": (".bridge", "DEFAULT_MAX_READ_BYTES"),
    "DEFAULT_MAX_READ_OPS": (".bridge", "DEFAULT_MAX_READ_OPS"),
    "DEFAULT_MAX_WRITE_BYTES": (".bridge", "DEFAULT_MAX_WRITE_BYTES"),
    "DEFAULT_MAX_WRITE_FILES": (".bridge", "DEFAULT_MAX_WRITE_FILES"),
    "WorkspaceBridge": (".bridge", "WorkspaceBridge"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    module = import_module(mod_name, __name__)
    return getattr(module, attr_name)


__all__ = [
    "ALLOWED_MODULES",
    "ALLOWED_PATHLIB_NAMES",
    "BOOTSTRAP_PATH",
    "DEFAULT_LOG_TTL_SECONDS",
    "DEFAULT_MAX_OUTPUT_CHARS",
    "DEFAULT_MAX_READ_BYTES",
    "DEFAULT_MAX_READ_OPS",
    "DEFAULT_MAX_WRITE_BYTES",
    "DEFAULT_MAX_WRITE_FILES",
    "DEFAULT_MEMORY_LIMIT_MB",
    "DEFAULT_TIMEOUT_SEC",
    "FORBIDDEN_BUILTINS",
    "GuardedOutput",
    "IsolatedRunner",
    "JobObjectError",
    "MAX_CAPTURE_BYTES",
    "MAX_OUTPUT_CHARS_LIMIT",
    "MAX_TIMEOUT_SEC",
    "MIN_OUTPUT_CHARS",
    "RpcHandler",
    "RunResult",
    "RunnerConfig",
    "ScriptValidationError",
    "TIER1_MAX_CHARS",
    "TIER2_MAX_CHARS",
    "ValidationIssue",
    "ValidationResult",
    "WindowsJobObject",
    "WorkspaceBridge",
    "build_minimal_env",
    "clamp_output_budget",
    "cleanup_expired_runs",
    "guard_output",
    "resolve_base_python_executable",
    "validate_script",
]
