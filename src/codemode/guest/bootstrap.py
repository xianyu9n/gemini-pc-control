"""Isolated guest bootstrap executed inside `python.exe -I -B`.

Responsibilities:
1. Establish a portless JSON-RPC 2.0 channel over the inherited stdin/stdout pipes.
2. Pre-import only allowlisted stdlib modules and build restricted builtins.
3. Arm an irremovable `sys.addaudithook` blocking socket/os/subprocess/ctypes/winreg/open.
4. Execute the validated user script with captured stdout/stderr and structured `emit()`.

This module MUST stay stdlib-only because `-I` excludes the host repository from `sys.path`.
"""

from __future__ import annotations

import builtins
import encodings.utf_8  # noqa: F401
import io
import json
import sys
import types

MYPY = False
if MYPY:
    from typing import Any, Callable


def _load_workspace_sdk_class() -> type[Any]:
    """Load sibling ``ws_sdk.py`` before arming the runtime audit hook."""
    sep_idx = max(__file__.rfind("/"), __file__.rfind("\\"))
    sdk_path = f"{__file__[: sep_idx + 1]}ws_sdk.py" if sep_idx >= 0 else "ws_sdk.py"
    with builtins.open(sdk_path, encoding="utf-8") as fh:
        source = fh.read()
    module = types.ModuleType("_codemode_ws_sdk")
    module.__file__ = sdk_path
    code = compile(source, sdk_path, "exec")
    exec(code, module.__dict__, module.__dict__)  # noqa: S102
    sdk_cls: type[Any] = module.WorkspaceSDK
    return sdk_cls


_WORKSPACE_SDK_CLS = _load_workspace_sdk_class()

_ALLOWED_PATHLIB_NAMES = frozenset({"PurePath", "PureWindowsPath"})
_MAX_EMIT_BYTES = 16 * 1024
_MAX_CAPTURED_CHARS = 2 * 1024 * 1024

_ALL_ALLOWED_MODULES = frozenset({
    "re",
    "json",
    "math",
    "collections",
    "itertools",
    "functools",
    "datetime",
    "difflib",
    "ast",
    "statistics",
    "fnmatch",
    "pathlib",
})

_FORBIDDEN_BUILTIN_NAMES = frozenset({
    "eval",
    "exec",
    "compile",
    "__import__",
    "open",
    "breakpoint",
    "input",
    "globals",
    "locals",
    "vars",
    "getattr",
    "setattr",
    "delattr",
    "exit",
    "quit",
    "help",
    "license",
    "credits",
    "copyright",
})

_ALLOWED_AUDIT_EVENTS = frozenset({
    "builtins.id",
})

_ALLOWED_AUDIT_IMPORTS = _ALL_ALLOWED_MODULES | frozenset({
    "_strptime",
})

_POST_EXEC_TRACEBACK_ATTRS = frozenset({
    "tb_frame",
    "f_code",
})

_SENSITIVE_BOOTSTRAP_GLOBALS = frozenset({
    "builtins",
    "sys",
    "pathlib",
    "io",
    "importlib",
    "_load_workspace_sdk_class",
    "_preimport_requested_modules",
    "_require_low_integrity",
    "_build_safe_builtins",
    "_scrub_ctypes_modules",
    "_WORKSPACE_SDK_CLS",
})


class _BoundedStringIO(io.StringIO):
    """In-memory text buffer capped at *max_chars* to prevent guest RAM blowups."""

    def __init__(self, max_chars: int = _MAX_CAPTURED_CHARS) -> None:
        super().__init__()
        self._max_chars = max_chars
        self._written = 0
        self.truncated = False

    def write(self, s: str) -> int:
        if not s:
            return 0
        remaining = self._max_chars - self._written
        if remaining <= 0:
            self.truncated = True
            return len(s)
        if len(s) > remaining:
            super().write(s[:remaining])
            self._written += remaining
            self.truncated = True
            return len(s)
        self._written += len(s)
        return super().write(s)


def _preimport_requested_modules(
    requested_modules: frozenset[str],
) -> tuple[
    dict[str, types.ModuleType],
    types.ModuleType | None,
    types.ModuleType | None,
    frozenset[str],
]:
    """Pre-import only the requested allowlisted stdlib modules before arming the audit hook."""
    preimported: dict[str, types.ModuleType] = {}
    safe_pathlib: types.ModuleType | None = None
    strptime_mod: types.ModuleType | None = None
    allowed_audit_imports: set[str] = set()

    for name in sorted(requested_modules):
        if name not in _ALL_ALLOWED_MODULES:
            continue
        if name == "json":
            preimported["json"] = json
            allowed_audit_imports.add("json")
        elif name == "pathlib":
            raw_pathlib = builtins.__import__("pathlib")
            safe_pathlib = types.ModuleType("pathlib")
            safe_pathlib.PurePath = raw_pathlib.PurePath  # type: ignore[attr-defined]
            safe_pathlib.PureWindowsPath = raw_pathlib.PureWindowsPath  # type: ignore[attr-defined]
            preimported["pathlib"] = safe_pathlib
            allowed_audit_imports.add("pathlib")
        else:
            preimported[name] = builtins.__import__(name)
            allowed_audit_imports.add(name)
            if name == "datetime":
                try:
                    strptime_mod = builtins.__import__("_strptime")
                    allowed_audit_imports.add("_strptime")
                except ImportError:  # pragma: no cover
                    pass

    return preimported, safe_pathlib, strptime_mod, frozenset(allowed_audit_imports)


def _make_safe_import(
    preimported: dict[str, types.ModuleType],
    safe_pathlib: types.ModuleType | None,
    strptime_mod: types.ModuleType | None,
) -> Callable[..., types.ModuleType]:
    def _safe_import(
        name: str,
        globals_dict: dict[str, Any] | None = None,
        locals_dict: dict[str, Any] | None = None,
        fromlist: tuple[str, ...] = (),
        level: int = 0,
    ) -> types.ModuleType:
        if level != 0:
            raise PermissionError(f"Blocked relative import: {name}")
        if name == "pathlib":
            if safe_pathlib is None:
                raise PermissionError("Blocked module import: pathlib")
            if not fromlist:
                raise PermissionError("pathlib 仅允许导入 PurePath / PureWindowsPath")
            for item in fromlist:
                if item not in _ALLOWED_PATHLIB_NAMES:
                    raise PermissionError(f"pathlib 禁止导入: {item}")
            return safe_pathlib
        if name == "_strptime" and strptime_mod is not None:
            return strptime_mod
        mod = preimported.get(name)
        if mod is None:
            raise PermissionError(f"Blocked module import: {name}")
        return mod

    return _safe_import


def _build_safe_builtins(
    preimported: dict[str, types.ModuleType],
    safe_pathlib: types.ModuleType | None,
    strptime_mod: types.ModuleType | None,
) -> dict[str, Any]:
    safe: dict[str, Any] = {}
    for attr in dir(builtins):
        if attr in _FORBIDDEN_BUILTIN_NAMES:
            continue
        safe[attr] = getattr(builtins, attr)
    safe["__import__"] = _make_safe_import(preimported, safe_pathlib, strptime_mod)
    return safe


def _scrub_bootstrap_globals(namespace: dict[str, Any]) -> None:
    """Remove sensitive module-level references before executing untrusted code."""
    for name in _SENSITIVE_BOOTSTRAP_GLOBALS:
        namespace.pop(name, None)


def _scrub_ctypes_modules(modules: dict[str, Any]) -> None:
    """Remove ctypes modules imported during integrity lowering from *modules*."""
    for name in tuple(modules):
        if name == "ctypes" or name == "_ctypes" or name.startswith("ctypes."):
            modules.pop(name, None)


def _execute_user_code(compiled: types.CodeType, user_globals: dict[str, Any]) -> None:
    """Run compiled user code in a frame isolated from host IPC locals."""
    exec(compiled, user_globals, user_globals)  # noqa: S102


def make_audit_hook(
    allowed_code: types.CodeType,
    *,
    allow_traceback_inspection: Callable[[], bool] | None = None,
    allowed_imports: frozenset[str] | None = None,
) -> Any:
    """Create a fail-closed runtime audit hook permitting only the single compiled script."""
    exec_consumed = False
    permitted_imports = _ALLOWED_AUDIT_IMPORTS if allowed_imports is None else allowed_imports

    def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
        nonlocal exec_consumed
        if event == "exec":
            if not exec_consumed and args and args[0] is allowed_code:
                exec_consumed = True
                return
            raise PermissionError("Blocked by codemode audit hook: exec")
        if event == "import":
            if args and str(args[0]) in permitted_imports:
                return
            mod_name = str(args[0]) if args else "<unknown>"
            raise PermissionError(f"Blocked by codemode audit hook: import {mod_name}")
        if event in _ALLOWED_AUDIT_EVENTS:
            return
        if (
            event == "object.__getattr__"
            and allow_traceback_inspection is not None
            and allow_traceback_inspection()
            and len(args) >= 2
            and args[1] in _POST_EXEC_TRACEBACK_ATTRS
        ):
            return
        raise PermissionError(f"Blocked by codemode audit hook: {event}")

    return _audit_hook


class _PipeRpcClient:
    """Line-delimited JSON-RPC 2.0 client over the private stdin/stdout pipes."""

    def __init__(self, ipc_in: Any, ipc_out: Any) -> None:
        self._in = ipc_in
        self._out = ipc_out
        self._seq = 0

    def send(self, payload: dict[str, Any]) -> None:
        line = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
        self._out.write(line + "\n")
        self._out.flush()

    def recv(self) -> dict[str, Any]:
        raw = self._in.readline()
        if not raw:
            raise EOFError("Host IPC channel closed")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Invalid JSON-RPC frame")
        return data

    def call(self, method: str, params: dict[str, Any] | None = None) -> Any:
        self._seq += 1
        req_id = f"rpc-{self._seq}"
        self.send({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params if params is not None else {},
        })
        resp = self.recv()
        if resp.get("id") != req_id:
            raise RuntimeError(f"IPC response id mismatch: expected {req_id}, got {resp.get('id')}")
        if "error" in resp and resp["error"] is not None:
            err = resp["error"]
            msg = err.get("message", "IPC error") if isinstance(err, dict) else str(err)
            code = err.get("code", -32000) if isinstance(err, dict) else -32000
            if code == -32003:
                raise PermissionError(msg)
            raise RuntimeError(msg)
        return resp.get("result")


def _classify_exception(exc: BaseException) -> tuple[str, str]:
    if isinstance(exc, MemoryError):
        return "memory_limit_exceeded", str(exc) or "进程内存超限"
    if isinstance(exc, PermissionError):
        return "security_violation", str(exc)
    if isinstance(exc, SyntaxError):
        return "syntax_error", f"{exc.msg} (line {exc.lineno})"
    return "runtime_error", f"{type(exc).__name__}: {exc}"


def _format_exception_only(exc: BaseException) -> str:
    exc_type = type(exc).__name__
    if isinstance(exc, SyntaxError):
        msg = exc.msg or ""
        loc = f" (<codemode>, line {exc.lineno})" if exc.lineno is not None else ""
        return f"{exc_type}: {msg}{loc}" if msg else f"{exc_type}{loc}"
    msg = str(exc)
    return f"{exc_type}: {msg}" if msg else exc_type


def _format_user_traceback(exc: BaseException, script: str) -> tuple[int | None, str | None, str]:
    """Extract sanitized ``<codemode>``-only frames with source lines (never host paths)."""
    script_lines = script.splitlines()

    def _source_line(lineno: int | None) -> str | None:
        if lineno is None or lineno < 1 or lineno > len(script_lines):
            return None
        text = script_lines[lineno - 1].strip()
        return text[:200] if text else None

    if isinstance(exc, SyntaxError):
        lineno = exc.lineno
        code_line = _source_line(lineno)
        header = f"Line {lineno}: {code_line}\n" if (lineno and code_line) else ""
        tail = _format_exception_only(exc)
        return lineno, code_line, (header + tail).strip()

    frames: list[tuple[int | None, str]] = []
    tb = exc.__traceback__
    while tb is not None:
        code = tb.tb_frame.f_code
        if code.co_filename == "<codemode>":
            frames.append((tb.tb_lineno, code.co_name))
        tb = tb.tb_next

    formatted: list[str] = []
    last_lineno: int | None = None
    last_code_line: str | None = None
    for lineno, name in frames[-10:]:
        last_lineno = lineno
        src = _source_line(lineno)
        last_code_line = src
        loc = f"Line {lineno} in {name}" if lineno else f"in {name}"
        if src:
            formatted.append(f"  {loc}: {src}")
        else:
            formatted.append(f"  {loc}")
    exc_only = _format_exception_only(exc)
    if formatted:
        tb_text = "Traceback (<codemode>):\n" + "\n".join(formatted) + "\n" + exc_only
    else:
        tb_text = exc_only
    return last_lineno, last_code_line, tb_text


def _require_low_integrity() -> None:
    """Lower only this isolated Windows guest, then verify its mandatory label.

    No host PID, caller-supplied SID or elevated rights are accepted. This is a
    no-write-up layer, not an AppContainer or a substitute for bridge checks.
    """
    if sys.platform != "win32" or not sys.flags.isolated or __name__ != "__main__":
        raise RuntimeError("low integrity requires an isolated Windows guest")
    import ctypes
    from ctypes import wintypes as wt

    class _MandatoryLabel(ctypes.Structure):
        _fields_ = [("sid", wt.LPVOID), ("attributes", wt.DWORD)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel.GetCurrentProcess.argtypes = []
    kernel.GetCurrentProcess.restype = wt.HANDLE
    kernel.CloseHandle.argtypes = [wt.HANDLE]
    kernel.CloseHandle.restype = wt.BOOL
    kernel.LocalFree.argtypes = [wt.LPVOID]
    kernel.LocalFree.restype = wt.LPVOID
    adv.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
    adv.OpenProcessToken.restype = wt.BOOL
    adv.ConvertStringSidToSidW.argtypes = [wt.LPCWSTR, ctypes.POINTER(wt.LPVOID)]
    adv.ConvertStringSidToSidW.restype = wt.BOOL
    adv.GetLengthSid.argtypes = [wt.LPVOID]
    adv.GetLengthSid.restype = wt.DWORD
    adv.SetTokenInformation.argtypes = [wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD]
    adv.SetTokenInformation.restype = wt.BOOL
    adv.GetTokenInformation.argtypes = [wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD, ctypes.POINTER(wt.DWORD)]
    adv.GetTokenInformation.restype = wt.BOOL
    adv.EqualSid.argtypes = [wt.LPVOID, wt.LPVOID]
    adv.EqualSid.restype = wt.BOOL
    token, sid = wt.HANDLE(), wt.LPVOID()
    token_integrity_level = 25
    query_and_adjust_default = 0x0008 | 0x0080
    if not adv.OpenProcessToken(kernel.GetCurrentProcess(), query_and_adjust_default, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not adv.ConvertStringSidToSidW("S-1-16-4096", ctypes.byref(sid)):
            raise ctypes.WinError(ctypes.get_last_error())
        label = _MandatoryLabel(sid, 0x20)  # SE_GROUP_INTEGRITY
        size = ctypes.sizeof(label) + adv.GetLengthSid(sid)
        if not adv.SetTokenInformation(token, token_integrity_level, ctypes.byref(label), size):
            raise ctypes.WinError(ctypes.get_last_error())
        buf = ctypes.create_string_buffer(256)
        actual = wt.DWORD()
        if not adv.GetTokenInformation(token, token_integrity_level, buf, len(buf), ctypes.byref(actual)):
            raise ctypes.WinError(ctypes.get_last_error())
        active = _MandatoryLabel.from_buffer(buf)
        if not active.sid or not adv.EqualSid(active.sid, sid):
            raise RuntimeError("mandatory integrity verification failed")
    finally:
        if sid:
            kernel.LocalFree(sid)
        kernel.CloseHandle(token)


def main() -> int:
    ipc_in = sys.stdin
    ipc_out = sys.stdout
    if hasattr(ipc_in, "reconfigure"):
        ipc_in.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(ipc_out, "reconfigure"):
        ipc_out.reconfigure(encoding="utf-8", errors="replace")

    rpc = _PipeRpcClient(ipc_in, ipc_out)
    del ipc_in, ipc_out
    try:
        request = rpc.recv()
        if request == {"jsonrpc": "2.0", "id": 0, "method": "require_low_integrity"}:
            try:
                _require_low_integrity()
            except Exception:
                rpc.send({"jsonrpc": "2.0", "id": 0, "error": {"code": -32001, "message": "hardening failed"}})
                return 1
            rpc.send({"jsonrpc": "2.0", "id": 0, "result": "low"})
            request = rpc.recv()
    except Exception as exc:
        rpc.send({
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32700, "message": f"Failed to read run request: {exc}"},
        })
        return 1

    req_id = request.get("id")
    if request.get("method") != "run":
        rpc.send({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Unsupported method: {request.get('method')}"},
        })
        return 1

    params = request.get("params")
    script = params.get("script") if isinstance(params, dict) else None
    if not isinstance(script, str):
        rpc.send({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": "Missing string parameter 'script'"},
        })
        return 1

    raw_imported_modules = params.get("imported_modules") if isinstance(params, dict) else None
    if raw_imported_modules is None:
        requested_modules = _ALL_ALLOWED_MODULES
    elif isinstance(raw_imported_modules, list) and all(isinstance(m, str) for m in raw_imported_modules):
        requested_modules = frozenset(m for m in raw_imported_modules if m in _ALL_ALLOWED_MODULES)
    else:
        rpc.send({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32602, "message": "Invalid parameter 'imported_modules'"},
        })
        return 1

    captured_stdout = _BoundedStringIO()
    captured_stderr = _BoundedStringIO()
    emitted: dict[str, Any] = {}
    emitted_bytes = 0

    def _emit(key: str, value: Any) -> None:
        nonlocal emitted_bytes
        if not isinstance(key, str) or not key.strip():
            raise ValueError("emit key must be a non-empty string")
        encoded = json.dumps({key: value}, ensure_ascii=False).encode("utf-8")
        if emitted_bytes + len(encoded) > _MAX_EMIT_BYTES:
            raise ValueError(f"emitted payload exceeds limit ({_MAX_EMIT_BYTES} bytes)")
        emitted[key] = value
        emitted_bytes += len(encoded)

    try:
        compiled = compile(script, "<codemode>", "exec")
    except SyntaxError as exc:
        err_lineno, err_code_line, err_tb = _format_user_traceback(exc, script)
        rpc.send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "ok": False,
                "stdout": "",
                "stderr": "",
                "emitted": {},
                "error": {
                    "code": "syntax_error",
                    "type": "SyntaxError",
                    "message": f"{exc.msg} (line {exc.lineno})",
                    "lineno": err_lineno,
                    "code_line": err_code_line,
                    "traceback": err_tb,
                },
            },
        })
        return 0

    # Redirect stdio away from the private IPC pipes before executing user code.
    sys.stdin = io.StringIO("")
    sys.stdout = captured_stdout
    sys.stderr = captured_stderr

    preimported, safe_pathlib, strptime_mod, allowed_audit_imports = _preimport_requested_modules(requested_modules)

    ws_sdk = _WORKSPACE_SDK_CLS(rpc.call, _emit)
    user_globals: dict[str, Any] = {
        "__name__": "__main__",
        "__builtins__": _build_safe_builtins(preimported, safe_pathlib, strptime_mod),
        "emit": _emit,
        "host_rpc": rpc.call,
        "ws": ws_sdk,
    }

    # Scrub ctypes modules loaded during integrity lowering before arming the audit hook.
    _scrub_ctypes_modules(sys.modules)

    # Arm the irremovable runtime audit hook and scrub sensitive bootstrap globals right before exec().
    allow_tb = False
    sys.addaudithook(
        make_audit_hook(
            compiled,
            allow_traceback_inspection=lambda: allow_tb,
            allowed_imports=allowed_audit_imports,
        )
    )
    _scrub_bootstrap_globals(globals())

    error_payload: dict[str, Any] | None = None
    try:
        _execute_user_code(compiled, user_globals)
    except BaseException as exc:  # noqa: BLE001
        code, message = _classify_exception(exc)
        allow_tb = True
        try:
            err_lineno, err_code_line, err_tb = _format_user_traceback(exc, script)
        finally:
            allow_tb = False
        error_payload = {
            "code": code,
            "type": type(exc).__name__,
            "message": message,
            "lineno": err_lineno,
            "code_line": err_code_line,
            "traceback": err_tb,
        }

    rpc.send({
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "ok": error_payload is None,
            "stdout": captured_stdout.getvalue(),
            "stderr": captured_stderr.getvalue(),
            "stdout_truncated": captured_stdout.truncated,
            "stderr_truncated": captured_stderr.truncated,
            "emitted": emitted,
            "error": error_payload,
        },
    })
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
