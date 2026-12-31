"""Unit tests for Issue #6: Code Mode isolated Python subprocess runner."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import types
from pathlib import Path
from typing import Any

import psutil
import pytest

from src.codemode.guest.bootstrap import (
    _scrub_bootstrap_globals,
    _scrub_ctypes_modules,
    make_audit_hook,
)
from src.codemode.job_object import WindowsJobObject
from src.codemode.runner import (
    IsolatedRunner,
    RunnerConfig,
    build_minimal_env,
    resolve_base_python_executable,
)
from src.codemode.validator import validate_script

# ---------------------------------------------------------------------------
# 1. Static AST validator tests
# ---------------------------------------------------------------------------


def test_validator_allows_whitelisted_modules_and_pure_pathlib() -> None:
    script = """
import re
import json
import math
import collections
import itertools
import functools
import datetime
import difflib
import ast
import statistics
import fnmatch
from pathlib import PurePath, PureWindowsPath

p = PureWindowsPath("src/codemode/runner.py")
emit("name", p.name)
"""
    res = validate_script(script)
    assert res.ok, res.summary


@pytest.mark.parametrize(
    "bad_script",
    [
        "import os\nprint(os.environ)",
        "import sys\nprint(sys.path)",
        "import subprocess\nsubprocess.Popen(['cmd'])",
        "import socket\nsocket.socket()",
        "import urllib.request",
        "import http.client",
        "import ctypes",
        "import importlib",
        "import shutil",
        "import tempfile",
        "import winreg",
        "import pathlib\npathlib.Path('.env')",
        "from pathlib import Path",
        "from pathlib import WindowsPath",
        "from re import *",
        "from . import foo",
        "open('.env').read()",
        "eval('1+1')",
        "exec('x=1')",
        "compile('1', '<x>', 'eval')",
        "__import__('os')",
        "().__class__.__bases__[0].__subclasses__()",
        "x = __builtins__",
    ],
)
def test_validator_rejects_forbidden_constructs(bad_script: str) -> None:
    res = validate_script(bad_script)
    assert not res.ok
    assert len(res.issues) >= 1


def test_validator_reports_syntax_error_and_empty_script() -> None:
    assert not validate_script("   ").ok
    syn = validate_script("def broken(:\n  pass")
    assert not syn.ok
    assert syn.issues[0].code == "syntax_error"


@pytest.mark.parametrize(
    "attr",
    [
        "gi_frame",
        "gi_code",
        "cr_frame",
        "cr_code",
        "ag_frame",
        "ag_code",
        "tb_frame",
        "tb_next",
        "f_back",
        "f_globals",
        "f_locals",
        "f_builtins",
        "f_code",
        "f_trace",
    ],
)
def test_validator_rejects_frame_introspection_attributes(attr: str) -> None:
    res = validate_script(f"x = obj.{attr}")
    assert not res.ok
    assert any(issue.code == "forbidden_frame_attr" for issue in res.issues)


def test_validator_rejects_generator_frame_escape_chain() -> None:
    script = "g = (x for x in range(1))\nemit('g', list(g.gi_frame.f_back.f_globals))"
    res = validate_script(script)
    assert not res.ok
    assert {issue.code for issue in res.issues} == {"forbidden_frame_attr"}


@pytest.mark.parametrize(
    "attr",
    ["__name__", "__globals__", "__subclasses__", "__self__"],
)
def test_validator_rejects_match_class_dunder_attrs(attr: str) -> None:
    script = f"""match emit:
    case object({attr}=val):
        emit("marker", val)
"""
    res = validate_script(script)
    assert not res.ok
    assert any(issue.code == "forbidden_dunder_attr" for issue in res.issues)


@pytest.mark.parametrize(
    "attr",
    ["f_globals", "gi_frame"],
)
def test_validator_rejects_match_class_frame_attrs(attr: str) -> None:
    script = f"""match obj:
    case object({attr}=val):
        emit("marker", val)
"""
    res = validate_script(script)
    assert not res.ok
    assert any(issue.code == "forbidden_frame_attr" for issue in res.issues)


def test_validator_rejects_nested_match_class_and_forbidden_cls() -> None:
    nested_script = """match obj:
    case Point(inner=object(__globals__=g)):
        emit("g", g)
"""
    nested_res = validate_script(nested_script)
    assert not nested_res.ok
    assert any(issue.code == "forbidden_dunder_attr" for issue in nested_res.issues)

    cls_script = """match obj:
    case eval(x=val):
        emit("v", val)
"""
    cls_res = validate_script(cls_script)
    assert not cls_res.ok
    assert any(issue.code == "forbidden_builtin" for issue in cls_res.issues)


def test_validator_allows_normal_match_class_patterns() -> None:
    script = """class Point:
    __match_args__ = ("x", "y")
    def __init__(self, x, y):
        self.x = x
        self.y = y

p = Point(1, 2)
match p:
    case Point(1, y=val):
        emit("y", val)
"""
    res = validate_script(script)
    assert res.ok, res.summary


# ---------------------------------------------------------------------------
# 2. Minimal whitelist environment tests
# ---------------------------------------------------------------------------


def test_minimal_env_blocks_host_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret_canary_001")
    monkeypatch.setenv("GEMINI_API_KEY", "AIza_secret_canary_002")
    monkeypatch.setenv("OWNER_APPROVAL_PASSWORD", "super_secret_pw")

    env = build_minimal_env(tmp_path)
    assert "GITHUB_TOKEN" not in env
    assert "GEMINI_API_KEY" not in env
    assert "OWNER_APPROVAL_PASSWORD" not in env
    assert "PATH" not in env
    assert env["TEMP"] == str(tmp_path)
    assert env["TMP"] == str(tmp_path)
    assert env["PYTHONUTF8"] == "1"
    if sys.platform == "win32":
        assert "SYSTEMROOT" in env

    # Verify at OS subprocess level with `python -I` that zero host secrets leak.
    proc = subprocess.run(
        [sys.executable, "-I", "-B", "-c", "import os, json; print(json.dumps(dict(os.environ)))"],
        env=env,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    child_env = json.loads(proc.stdout)
    assert "GITHUB_TOKEN" not in child_env
    assert "GEMINI_API_KEY" not in child_env
    assert "OWNER_APPROVAL_PASSWORD" not in child_env


# ---------------------------------------------------------------------------
# 3. Runtime audit hook unit tests
# ---------------------------------------------------------------------------


def test_audit_hook_blocks_dangerous_events() -> None:
    dummy_code = compile("x = 1", "<codemode>", "exec")
    assert isinstance(dummy_code, types.CodeType)
    hook = make_audit_hook(dummy_code)

    # First exec with exact compiled code is allowed; second exec is blocked.
    hook("exec", (dummy_code,))
    with pytest.raises(PermissionError):
        hook("exec", (dummy_code,))

    for event, args in [
        ("socket.connect", (None, ("1.1.1.1", 80))),
        ("os.system", (b"whoami",)),
        ("subprocess.Popen", ("cmd.exe", [], None, None)),
        ("ctypes.dlopen", ("kernel32.dll",)),
        ("winreg.OpenKey", (0, "Software", 0)),
        ("open", (".env", "r", 0)),
        ("import", ("socket", None, None, None, None)),
        ("import", ("subprocess", None, None, None, None)),
        ("import", ("sqlite3", None, None, None, None)),
        ("import", ("tkinter", None, None, None, None)),
        ("import", ("dbm", None, None, None, None)),
        ("import", ()),
        ("sqlite3.connect", (":memory:",)),
        ("sqlite3.enable_load_extension", (None, True)),
        ("object.__getattr__", (object(), "gi_frame")),
        ("gc.get_objects", ()),
        ("marshal.loads", (b"",)),
    ]:
        with pytest.raises(PermissionError):
            hook(event, args)

    # Allowlisted runtime events and pre-imported stdlib module names remain permitted.
    hook("builtins.id", (12345,))
    for allowed_mod in ("re", "json", "math", "datetime", "pathlib", "_strptime"):
        hook("import", (allowed_mod, None, None, None, None))


def test_scrub_bootstrap_globals_removes_sensitive_references() -> None:
    namespace: dict[str, Any] = {
        "builtins": object(),
        "sys": object(),
        "pathlib": object(),
        "io": object(),
        "importlib": object(),
        "_load_workspace_sdk_class": object(),
        "_require_low_integrity": object(),
        "_build_safe_builtins": object(),
        "_scrub_ctypes_modules": object(),
        "_WORKSPACE_SDK_CLS": object(),
        "json": object(),
        "traceback": object(),
    }
    _scrub_bootstrap_globals(namespace)
    for secret_name in ("builtins", "sys", "pathlib", "io", "importlib", "_scrub_ctypes_modules"):
        assert secret_name not in namespace
    assert "json" in namespace
    assert "traceback" in namespace


def test_scrub_ctypes_modules_removes_ctypes_entries_only() -> None:
    modules: dict[str, Any] = {
        "ctypes": object(),
        "ctypes.wintypes": object(),
        "ctypes._endian": object(),
        "_ctypes": object(),
        "json": object(),
        "re": object(),
        "pathlib": object(),
    }
    _scrub_ctypes_modules(modules)
    for removed in ("ctypes", "ctypes.wintypes", "ctypes._endian", "_ctypes"):
        assert removed not in modules
    for kept in ("json", "re", "pathlib"):
        assert kept in modules


def test_runner_config_low_integrity_defaults_by_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CODEMODE_LOW_INTEGRITY", raising=False)
    monkeypatch.setattr(sys, "platform", "win32")
    assert RunnerConfig().require_low_integrity is True

    for opt_out in ("0", "false", "OFF", "no"):
        monkeypatch.setenv("CODEMODE_LOW_INTEGRITY", opt_out)
        assert RunnerConfig().require_low_integrity is False

    monkeypatch.delenv("CODEMODE_LOW_INTEGRITY", raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    assert RunnerConfig().require_low_integrity is False

    monkeypatch.setenv("CODEMODE_LOW_INTEGRITY", "1")
    assert RunnerConfig().require_low_integrity is True


# ---------------------------------------------------------------------------
# 4. End-to-end IsolatedRunner tests
# ---------------------------------------------------------------------------


async def test_runner_happy_path_and_pipe_rpc(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()

    rpc_calls: list[tuple[str, dict[str, Any]]] = []

    async def handler(method: str, params: dict[str, Any]) -> Any:
        rpc_calls.append((method, params))
        if method == "ws.echo":
            return {"echo": params.get("value")}
        if method == "ws.deny":
            raise PermissionError("blocked by host bridge")
        raise ValueError(f"unknown method: {method}")

    script = """
import json
from collections import Counter
from pathlib import PureWindowsPath

res = host_rpc("ws.echo", {"value": 42})
denied = None
try:
    host_rpc("ws.deny", {})
except PermissionError as exc:
    denied = str(exc)

counts = Counter("banana")
p = PureWindowsPath("a/b/c.py")
print("hello from isolated python")
emit("echo", res["echo"])
emit("denied", denied)
emit("a_count", counts["a"])
emit("name", p.name)
"""
    runner = IsolatedRunner(RunnerConfig(timeout_sec=10.0, memory_limit_mb=256))
    result = await runner.run(script, workspace_root=workspace, rpc_handler=handler)

    assert result.ok, result.to_dict()
    assert "hello from isolated python" in result.stdout
    assert result.emitted == {
        "echo": 42,
        "denied": "blocked by host bridge",
        "a_count": 3,
        "name": "c.py",
    }
    assert len(rpc_calls) == 2
    assert result.temp_dir is not None
    assert not Path(result.temp_dir).exists()


@pytest.mark.parametrize(
    "match_attack_script",
    [
        "match emit:\n    case object(__name__=fn_name):\n        emit('marker', fn_name)\n",
        "match emit:\n    case object(__globals__=g):\n        emit('marker', list(g))\n",
        "match object:\n    case type(__subclasses__=sc):\n        emit('marker', len(sc()))\n",
        "match ws.read_file:\n    case object(__self__=s):\n        emit('marker', str(s))\n",
        "g = (x for x in range(1))\nmatch g:\n    case object(gi_frame=f):\n        emit('marker', str(f))\n",
        "match object():\n    case object(f_globals=fg):\n        emit('marker', str(fg))\n",
    ],
)
async def test_runner_rejects_match_class_forbidden_attrs(
    tmp_path: Path,
    match_attack_script: str,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()

    runner = IsolatedRunner(RunnerConfig(timeout_sec=10.0, memory_limit_mb=256))
    result = await runner.run(match_attack_script, workspace_root=workspace)
    assert not result.ok
    assert result.error_code == "ast_validation_failed"
    assert result.pid is None
    assert result.emitted == {}


async def test_runner_allows_normal_match_class_pattern(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()

    script = """class Box:
    def __init__(self, label, value):
        self.label = label
        self.value = value

item = Box("ok", 7)
match item:
    case Box(label="ok", value=v):
        emit("value", v)
"""
    runner = IsolatedRunner(RunnerConfig(timeout_sec=10.0, memory_limit_mb=256))
    result = await runner.run(script, workspace_root=workspace)
    assert result.ok, result.to_dict()
    assert result.emitted == {"value": 7}


@pytest.mark.parametrize(
    "attack_script",
    [
        "import os\nprint(os.environ)",
        "open('.env').read()",
        "import socket\nsocket.socket()",
        "import subprocess\nsubprocess.Popen(['cmd.exe', '/c', 'echo hi'])",
        "import sqlite3\nsqlite3.connect(':memory:')",
        "import dbm\nprint(dbm)",
        "g = (x for x in range(1))\nprint(g.gi_frame.f_back.f_globals)",
    ],
)
async def test_runner_blocks_attacks_static_and_runtime(tmp_path: Path, attack_script: str) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / ".env").write_text("SECRET=should_not_be_read\n", encoding="utf-8")

    runner = IsolatedRunner(RunnerConfig(timeout_sec=10.0, memory_limit_mb=256))

    # Layer 1: Default AST static pre-check blocks before spawning any process.
    static_res = await runner.run(attack_script, workspace_root=workspace)
    assert not static_res.ok
    assert static_res.error_code == "ast_validation_failed"
    assert static_res.pid is None

    # Layer 2: Even if AST check is bypassed, guest runtime builtins + addaudithook block it.
    runtime_res = await runner.run(attack_script, workspace_root=workspace, skip_ast_validation=True)
    assert not runtime_res.ok
    assert runtime_res.error_code in {"security_violation", "runtime_error"}
    assert "should_not_be_read" not in runtime_res.stdout
    assert runtime_res.temp_dir is not None
    assert not Path(runtime_res.temp_dir).exists()


async def test_runner_timeout_kills_process_and_cleans_temp_dir(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()

    runner = IsolatedRunner(RunnerConfig(timeout_sec=1.0, memory_limit_mb=256))
    result = await runner.run("while True:\n    pass", workspace_root=workspace)

    assert not result.ok
    assert result.timed_out is True
    assert result.error_code == "timeout"
    assert result.pid is not None
    assert not psutil.pid_exists(result.pid)
    assert result.temp_dir is not None
    assert not Path(result.temp_dir).exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Object memory limit is Windows-only")
async def test_runner_enforces_memory_limit(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()

    # Cap child process RAM at 64 MB and attempt to allocate 200 MB.
    runner = IsolatedRunner(RunnerConfig(timeout_sec=10.0, memory_limit_mb=64))
    result = await runner.run(
        "buf = bytearray(200 * 1024 * 1024)\nprint(len(buf))",
        workspace_root=workspace,
    )

    assert not result.ok
    assert result.error_code == "memory_limit_exceeded"
    assert result.pid is not None
    assert not psutil.pid_exists(result.pid)
    assert result.temp_dir is not None
    assert not Path(result.temp_dir).exists()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Object ActiveProcessLimit is Windows-only")
def test_windows_job_object_blocks_child_process_spawn(tmp_path: Path) -> None:
    gated_script = (
        "import subprocess, sys\n"
        "sys.stdin.readline()\n"
        "try:\n"
        "    p = subprocess.Popen([sys.executable, '-c', 'pass'])\n"
        "    p.wait()\n"
        "    print('SPAWNED')\n"
        "except OSError as exc:\n"
        "    print(f'BLOCKED:{exc.winerror}')\n"
    )
    with WindowsJobObject(memory_limit_bytes=256 * 1024 * 1024, active_process_limit=1) as job:
        proc = subprocess.Popen(
            [resolve_base_python_executable(), "-I", "-c", gated_script],
            cwd=str(tmp_path),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        job.assign_pid(proc.pid)
        out, _err = proc.communicate("go\n", timeout=10)
        assert "BLOCKED:" in out
        assert "SPAWNED" not in out


@pytest.mark.skipif(sys.platform != "win32", reason="Windows Job Object cleanup is Windows-only")
async def test_background_task_manager_attaches_and_releases_job_object(tmp_path: Path) -> None:
    from src.mcp_server.tasks import BackgroundTaskManager

    mgr = BackgroundTaskManager()
    record = await mgr.start(
        command="sleep",
        shell="python",
        cwd=str(tmp_path),
        argv=[resolve_base_python_executable(), "-I", "-c", "import time; time.sleep(30)"],
    )
    assert record.job is not None
    assert record.job.is_active
    pid = record.process.pid

    await mgr.stop(record.id)
    assert record.job is None
    assert not psutil.pid_exists(pid)


async def test_runner_offloads_temp_dir_and_cleans_up_on_cancellation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()

    loop_thread_id = threading.get_ident()
    created_dirs: list[tuple[Path, int]] = []
    removed_dirs: list[tuple[Path, int]] = []

    real_mkdtemp = tempfile.mkdtemp
    real_rmtree = shutil.rmtree

    def spy_mkdtemp(*args: Any, **kwargs: Any) -> str:
        path_str = real_mkdtemp(*args, **kwargs)
        created_dirs.append((Path(path_str), threading.get_ident()))
        return path_str

    def spy_rmtree(path: Any, *args: Any, **kwargs: Any) -> Any:
        removed_dirs.append((Path(path), threading.get_ident()))
        return real_rmtree(path, *args, **kwargs)

    monkeypatch.setattr(tempfile, "mkdtemp", spy_mkdtemp)
    monkeypatch.setattr(shutil, "rmtree", spy_rmtree)

    rpc_started = asyncio.Event()
    never_finish = asyncio.Event()

    async def blocking_rpc(method: str, params: dict[str, Any]) -> Any:
        rpc_started.set()
        await never_finish.wait()
        return None

    runner = IsolatedRunner(RunnerConfig(timeout_sec=10.0, memory_limit_mb=256))
    task = asyncio.create_task(
        runner.run(
            "host_rpc('ws.block', {})",
            workspace_root=workspace,
            rpc_handler=blocking_rpc,
        )
    )

    await asyncio.wait_for(rpc_started.wait(), timeout=10.0)
    assert len(created_dirs) == 1
    temp_dir, mkdtemp_tid = created_dirs[0]
    assert temp_dir.exists()
    assert mkdtemp_tid != loop_thread_id

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert not temp_dir.exists()
    assert any(path == temp_dir and tid != loop_thread_id for path, tid in removed_dirs)


# ---------------------------------------------------------------------------
# 5. Lazy script-requested stdlib import regression tests
# ---------------------------------------------------------------------------


def test_validator_records_imported_modules() -> None:
    empty_res = validate_script("ws.emit('ok', 1)")
    assert empty_res.ok, empty_res.summary
    assert empty_res.imported_modules == ()

    multi_res = validate_script(
        "import re as rx\n"
        "import math, json\n"
        "from collections import Counter\n"
        "from pathlib import PurePath, PureWindowsPath\n"
        "from re import match\n"
        "ws.emit('ok', bool(rx and math and json and Counter and PurePath and PureWindowsPath and match))\n"
    )
    assert multi_res.ok, multi_res.summary
    assert multi_res.imported_modules == ("collections", "json", "math", "pathlib", "re")

    bad_res = validate_script("import os\nimport math\n")
    assert not bad_res.ok
    assert bad_res.imported_modules == ()


def test_audit_hook_respects_narrow_allowed_imports() -> None:
    dummy_code = compile("x = 1", "<codemode>", "exec")
    assert isinstance(dummy_code, types.CodeType)
    hook = make_audit_hook(dummy_code, allowed_imports=frozenset({"re"}))

    hook("import", ("re", None, None, None, None))
    for blocked in ("math", "datetime", "pathlib", "_strptime", "ast"):
        with pytest.raises(PermissionError):
            hook("import", (blocked, None, None, None, None))


def test_guest_bootstrap_skips_unused_stdlib_imports_for_trivial_script() -> None:
    from src.codemode.runner import BOOTSTRAP_PATH

    req = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "run",
        "params": {"script": "ws.emit('ok', 1)", "imported_modules": []},
    }) + "\n"
    flags = [resolve_base_python_executable(), "-I", "-B", "-X", "utf8", "-X", "importtime"]
    baseline = subprocess.run(
        [*flags, "-c", "pass"], capture_output=True, text=True, timeout=15, check=True,
    )
    proc = subprocess.run(
        [*flags, str(BOOTSTRAP_PATH)],
        input=req,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    resp = json.loads(proc.stdout.strip())
    assert resp["result"]["ok"] is True
    assert resp["result"]["emitted"] == {"ok": 1}

    def import_trace(stderr: str) -> set[str]:
        names = {
            parts[2].strip()
            for line in stderr.splitlines()
            if line.startswith("import time:") and len(parts := line.split("|")) == 3
        }
        assert "encodings" in names, "missing interpreter import trace"
        return names

    # Isolated mode can still run system site initialization. Measure only
    # imports added by the guest, with exactly the same interpreter flags.
    startup = import_trace(baseline.stderr)
    guest = import_trace(proc.stderr)
    assert "json" in guest
    imported = guest - startup

    skipped_modules = {
        "ast",
        "_strptime",
        "pathlib",
        "statistics",
        "traceback",
        "difflib",
        "typing",
        "importlib.util",
        "datetime",
        "fnmatch",
        "math",
    }
    assert imported.isdisjoint(skipped_modules), f"Unexpectedly imported: {sorted(imported & skipped_modules)}"


def test_guest_bootstrap_blocks_unrequested_allowlisted_imports() -> None:
    from src.codemode.runner import BOOTSTRAP_PATH

    req = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "run",
        "params": {"script": "import re\nws.emit('ok', 1)", "imported_modules": []},
    }) + "\n"
    proc = subprocess.run(
        [resolve_base_python_executable(), "-I", "-B", "-X", "utf8", str(BOOTSTRAP_PATH)],
        input=req,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    resp = json.loads(proc.stdout.strip())
    assert resp["result"]["ok"] is False
    assert resp["result"]["error"]["code"] == "security_violation"


async def test_runner_lazy_imports_support_requested_modules_and_fallback(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    runner = IsolatedRunner(RunnerConfig(timeout_sec=10.0, memory_limit_mb=256))

    # datetime.strptime works even when `re` is not requested by the script.
    dt_res = await runner.run(
        "import datetime\n"
        "dt = datetime.datetime.strptime('2026-05-01', '%Y-%m-%d')\n"
        "ws.emit('year', dt.year)\n",
        workspace_root=workspace,
    )
    assert dt_res.ok, dt_res.to_dict()
    assert dt_res.emitted == {"year": 2026}

    # pathlib (PurePath / PureWindowsPath), ast, and re work when requested.
    combo_res = await runner.run(
        "import ast\n"
        "import re\n"
        "from pathlib import PurePath, PureWindowsPath\n"
        "node_dump = ast.dump(ast.Constant(42))\n"
        "m = re.search(r'(\\d+)', 'v42')\n"
        "ws.emit('ast_dump', node_dump)\n"
        "ws.emit('num', int(m.group(1)))\n"
        "ws.emit('pure', PurePath('a/b.txt').name)\n"
        "ws.emit('win', PureWindowsPath(r'C:\\dir\\c.py').suffix)\n",
        workspace_root=workspace,
    )
    assert combo_res.ok, combo_res.to_dict()
    assert combo_res.emitted == {"ast_dump": "Constant(value=42)", "num": 42, "pure": "b.txt", "win": ".py"}

    # skip_ast_validation=True omits imported_modules and falls back to all 12 allowlisted modules.
    fallback_res = await runner.run(
        "import datetime\n"
        "from pathlib import PurePath\n"
        "dt = datetime.datetime.strptime('2026-06-15', '%Y-%m-%d')\n"
        "ws.emit('month', dt.month)\n"
        "ws.emit('name', PurePath('x/y.py').name)\n",
        workspace_root=workspace,
        skip_ast_validation=True,
    )
    assert fallback_res.ok, fallback_res.to_dict()
    assert fallback_res.emitted == {"month": 6, "name": "y.py"}


