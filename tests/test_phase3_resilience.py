"""Phase 3 tests: NTFS Junction blocking, OOM-safe binary/process streaming, >64KB task lines, ReDoS, and OAuth hardening."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from mcp.server.auth.provider import TokenError
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.auth import OAuthClientInformationFull
from pydantic import AnyUrl

from src.config import Settings, StateStore
from src.mcp_server.common import ToolDeps
from src.mcp_server.proc import run_process
from src.mcp_server.tasks import BackgroundTaskManager
from src.mcp_server.tools_fs import list_directory, search_files
from src.mcp_server.tools_transfer import read_binary_file, write_binary_file
from src.oauth.store import OAuthStore


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS Junction test")
def test_ntfs_junction_skipped_by_list_and_search(tmp_path: Path, settings: Settings, store: StateStore) -> None:
    ws = Path(settings.default_workspaces[0])
    ws.mkdir(parents=True, exist_ok=True)
    outside = tmp_path / "outside_secret_dir"
    outside.mkdir()
    (outside / "leaked.txt").write_text("TOP_SECRET_OUTSIDE_CONTENT", encoding="utf-8")
    (ws / "normal.txt").write_text("TOP_SECRET_OUTSIDE_CONTENT_IN_WS", encoding="utf-8")

    junction = ws / "link_out"
    res = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stderr
    assert junction.exists()

    deps = ToolDeps.build(settings, store)
    listed = list_directory(deps, str(ws), max_depth=3)
    paths = [
        (f"{parent}/{name}" if parent else name).rstrip("/")
        for parent, names in listed["dirs"].items()
        for name in names
    ]
    assert "normal.txt" in paths
    assert not any("link_out" in p or "leaked.txt" in p for p in paths)

    searched = search_files(deps, "TOP_SECRET_OUTSIDE", str(ws))
    match_paths = [m["relative"] for m in searched["matches"]]
    assert "normal.txt" in match_paths
    assert not any("leaked.txt" in p for p in match_paths)


def test_write_binary_mismatch_does_not_corrupt_target(settings: Settings, store: StateStore) -> None:
    ws = Path(settings.default_workspaces[0])
    ws.mkdir(parents=True, exist_ok=True)
    deps = ToolDeps.build(settings, store)
    target = ws / "precious.bin"
    target.write_bytes(b"ORIGINAL_DATA")

    # Overwrite mode with wrong sha256 -> must fail BEFORE replacing target
    with pytest.raises(ToolError, match="sha256"):
        write_binary_file(
            deps,
            str(target),
            base64.b64encode(b"NEW_DATA").decode("ascii"),
            append=False,
            expected_sha256="0" * 64,
        )
    assert target.read_bytes() == b"ORIGINAL_DATA"

    # Append mode with wrong sha256 -> must fail BEFORE appending
    with pytest.raises(ToolError, match="sha256"):
        write_binary_file(
            deps,
            str(target),
            base64.b64encode(b"_EXTRA").decode("ascii"),
            append=True,
            expected_sha256="0" * 64,
        )
    assert target.read_bytes() == b"ORIGINAL_DATA"

    # Valid append with exact final sha256 succeeds
    expected = hashlib.sha256(b"ORIGINAL_DATA_OK").hexdigest()
    res = write_binary_file(
        deps,
        str(target),
        base64.b64encode(b"_OK").decode("ascii"),
        append=True,
        expected_sha256=expected,
    )
    assert res["verified"] is True
    assert target.read_bytes() == b"ORIGINAL_DATA_OK"

    # Chunked seek read works cleanly
    chunk = read_binary_file(deps, str(target), chunk_index=0, chunk_size=1024)
    assert isinstance(chunk, dict)
    assert chunk["sha256"] == expected
    assert base64.b64decode(chunk["base64"]) == b"ORIGINAL_DATA_OK"


def test_search_files_blocks_redos_pattern(settings: Settings, store: StateStore) -> None:
    import time

    ws = Path(settings.default_workspaces[0])
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "sample.txt").write_text("a" * 500 + "!\n" + "a" * 500 + "\n", encoding="utf-8")
    deps = ToolDeps.build(settings, store)

    t0 = time.perf_counter()
    res = search_files(deps, "(a+)+$", str(ws), is_regex=True)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 50.0, f"linear-time regex took too long: {elapsed_ms:.2f}ms"
    assert res["count"] == 1
    assert res["matches"][0]["line"] == 2

    with pytest.raises(ToolError, match="is_regex=False"):
        search_files(deps, r"(a+)\1", str(ws), is_regex=True)

    with pytest.raises(ToolError, match="长度超过上限"):
        search_files(deps, "x" * 300, str(ws), is_regex=False)


def test_search_files_prefilter_regex_anchors_and_crlf(settings: Settings, store: StateStore) -> None:
    ws = Path(settings.default_workspaces[0])
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "01_miss.txt").write_text("unrelated line\nanother line\n", encoding="utf-8")
    (ws / "02_crlf.txt").write_bytes(b"header\r\nstart_token middle end_token\r\nfooter\r\n")
    (ws / "03_lf.txt").write_text("alpha\nline_anchor_target\nomega\n", encoding="utf-8")
    deps = ToolDeps.build(settings, store)

    # CRLF '$' anchor must bypass MULTILINE prefilter and match stripped line ending
    dollar_res = search_files(deps, r"end_token$", str(ws), is_regex=True)
    assert dollar_res["scanned_files"] == 3
    assert dollar_res["count"] == 1
    assert dollar_res["matches"][0]["relative"] == "02_crlf.txt"
    assert dollar_res["matches"][0]["line"] == 2

    # CRLF '^' anchor matches via MULTILINE prefilter + per-line match
    caret_res = search_files(deps, r"^start_token", str(ws), is_regex=True)
    assert caret_res["scanned_files"] == 3
    assert caret_res["count"] == 1
    assert caret_res["matches"][0]["relative"] == "02_crlf.txt"
    assert caret_res["matches"][0]["line"] == 2

    # \A and \Z match per-line boundaries (not only whole-file boundaries)
    anchor_a = search_files(deps, r"\Aline_anchor_target", str(ws), is_regex=True)
    assert anchor_a["scanned_files"] == 3
    assert anchor_a["count"] == 1
    assert anchor_a["matches"][0]["relative"] == "03_lf.txt"
    assert anchor_a["matches"][0]["line"] == 2

    anchor_z = search_files(deps, r"line_anchor_target\Z", str(ws), is_regex=True)
    assert anchor_z["scanned_files"] == 3
    assert anchor_z["count"] == 1
    assert anchor_z["matches"][0]["relative"] == "03_lf.txt"
    assert anchor_z["matches"][0]["line"] == 2

    # Scoped (?-m:...) disables MULTILINE inside the pattern and must bypass prefilter
    neg_m = search_files(deps, r"(?-m:^line_anchor_target$)", str(ws), is_regex=True)
    assert neg_m["scanned_files"] == 3
    assert neg_m["count"] == 1
    assert neg_m["matches"][0]["relative"] == "03_lf.txt"
    assert neg_m["matches"][0]["line"] == 2

    # Non-matching literal query still counts all scanned files
    miss = search_files(deps, "definitely_not_present", str(ws), is_regex=False)
    assert miss["scanned_files"] == 3
    assert miss["count"] == 0
    assert miss["truncated"] is False

    # Invalid regex still raises ToolError
    with pytest.raises(ToolError, match="正则表达式无效"):
        search_files(deps, "[unclosed", str(ws), is_regex=True)


def test_codemode_grep_prefilter_regex_anchors_and_crlf(settings: Settings, store: StateStore) -> None:
    from src.codemode.bridge import WorkspaceBridge

    ws = Path(settings.default_workspaces[0]).resolve()
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "01_miss.txt").write_text("unrelated line\nanother line\n", encoding="utf-8")
    (ws / "02_crlf.txt").write_bytes(b"header\r\nstart_token middle end_token\r\nfooter\r\n")
    (ws / "03_lf.txt").write_text("alpha\nline_anchor_target\nomega\n", encoding="utf-8")
    deps = ToolDeps.build(settings, store)
    bridge = WorkspaceBridge(deps, ws, access_mode="read_only")

    # CRLF '$' anchor must bypass MULTILINE prefilter and match stripped line ending
    dollar_res = bridge._op_grep({"pattern": r"end_token$", "path": ".", "is_regex": True})
    assert len(dollar_res) == 1
    assert dollar_res[0]["path"] == "02_crlf.txt"
    assert dollar_res[0]["line"] == 2

    # CRLF '^' anchor matches via MULTILINE prefilter + per-line match
    caret_res = bridge._op_grep({"pattern": r"^start_token", "path": ".", "is_regex": True})
    assert len(caret_res) == 1
    assert caret_res[0]["path"] == "02_crlf.txt"
    assert caret_res[0]["line"] == 2

    # \A and \Z match per-line boundaries (not only whole-file boundaries)
    anchor_a = bridge._op_grep({"pattern": r"\Aline_anchor_target", "path": ".", "is_regex": True})
    assert len(anchor_a) == 1
    assert anchor_a[0]["path"] == "03_lf.txt"
    assert anchor_a[0]["line"] == 2

    anchor_z = bridge._op_grep({"pattern": r"line_anchor_target\Z", "path": ".", "is_regex": True})
    assert len(anchor_z) == 1
    assert anchor_z[0]["path"] == "03_lf.txt"
    assert anchor_z[0]["line"] == 2

    # Scoped (?-m:...) disables MULTILINE inside the pattern and must bypass prefilter
    neg_m = bridge._op_grep({"pattern": r"(?-m:^line_anchor_target$)", "path": ".", "is_regex": True})
    assert len(neg_m) == 1
    assert neg_m[0]["path"] == "03_lf.txt"
    assert neg_m[0]["line"] == 2

    # Case-insensitive literal prefilter hits and misses cleanly
    lit_hit = bridge._op_grep({"pattern": "START_TOKEN", "path": ".", "is_regex": False})
    assert len(lit_hit) == 1
    assert lit_hit[0]["path"] == "02_crlf.txt"

    lit_miss = bridge._op_grep({"pattern": "definitely_not_present", "path": ".", "is_regex": False})
    assert lit_miss == []

    # Invalid regex still raises ValueError
    with pytest.raises(ValueError, match="正则表达式无效"):
        bridge._op_grep({"pattern": "[unclosed", "path": ".", "is_regex": True})


def test_codemode_grep_file_glob_nested_single_file_and_stat_counts(
    settings: Settings, store: StateStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    from pathlib import PurePosixPath

    from src.codemode.bridge import WorkspaceBridge, _matches_glob

    ws = Path(settings.default_workspaces[0]).resolve()
    ws.mkdir(parents=True, exist_ok=True)
    nested = ws / "pkg" / "sub"
    nested.mkdir(parents=True)
    (ws / "root.py").write_text("NEEDLE_GLOB_TEST\n", encoding="utf-8")
    (nested / "deep.py").write_text("NEEDLE_GLOB_TEST\n", encoding="utf-8")
    (nested / "notes.md").write_text("NEEDLE_GLOB_TEST\n", encoding="utf-8")
    for idx in range(10):
        (nested / f"extra_{idx:02d}.txt").write_text("filler\n", encoding="utf-8")

    deps = ToolDeps.build(settings, store)
    bridge = WorkspaceBridge(deps, ws, access_mode="read_only")

    # Nested directories must still be traversed even when file_glob is set
    py_hits = bridge._op_grep({"pattern": "NEEDLE_GLOB_TEST", "path": ".", "file_glob": "**/*.py"})
    assert [m["path"] for m in py_hits] == ["root.py", "pkg/sub/deep.py"]

    sub_py_hits = bridge._op_grep({"pattern": "NEEDLE_GLOB_TEST", "path": ".", "file_glob": r"sub\*.py"})
    assert [m["path"] for m in sub_py_hits] == ["pkg/sub/deep.py"]

    # Single-file path grep with matching and non-matching file_glob
    single_hit = bridge._op_grep({"pattern": "NEEDLE_GLOB_TEST", "path": "pkg/sub/deep.py", "file_glob": "*.py"})
    assert len(single_hit) == 1 and single_hit[0]["path"] == "pkg/sub/deep.py"

    single_miss = bridge._op_grep({"pattern": "NEEDLE_GLOB_TEST", "path": "pkg/sub/deep.py", "file_glob": "*.md"})
    assert single_miss == []

    # Verify _matches_glob avoids PurePosixPath allocations for common globs
    pure_posix_calls = 0
    orig_new = PurePosixPath.__new__

    def spy_pure_posix(cls, *args, **kwargs):
        nonlocal pure_posix_calls
        pure_posix_calls += 1
        return orig_new(cls, *args, **kwargs)

    monkeypatch.setattr(PurePosixPath, "__new__", staticmethod(spy_pure_posix))
    assert _matches_glob("pkg/sub/deep.py", "**/*.py") is True
    assert _matches_glob("pkg/sub/notes.md", "**/*.py") is False
    assert _matches_glob("root.py", "**/*.py") is True
    assert _matches_glob("pkg/sub/deep.py", "*.py") is True
    assert _matches_glob("pkg/sub/notes.md", "*.py") is False
    assert _matches_glob("pkg/sub/deep.py", "deep.py") is True
    assert _matches_glob("pkg/sub/notes.md", "deep.py") is False
    assert _matches_glob("pkg/sub/notes.md", "sub/*.py") is False
    assert _matches_glob("pkg/sub/deep.py", "sub/*.py") is True
    assert _matches_glob("pkg/other/deep.py", "sub/*.py") is False
    assert _matches_glob("root.py", "sub/*.py") is False
    assert _matches_glob("target_pkg/sub/deep.py", "target_pkg/sub/*.py") is True
    assert _matches_glob("other_pkg/sub/deep.py", "target_pkg/sub/*.py") is False
    assert _matches_glob("target_pkg/sub/nested/test_a.py", "target_pkg/sub/test_*.py") is False
    # Wildcard directory patterns must also avoid PurePosixPath allocations
    assert _matches_glob("src/pkg/mod.py", "src/**/*.py") is True
    assert _matches_glob("src/pkg/sub/mod.py", "src/**/*.py") is True
    assert _matches_glob("a/src/pkg/mod.py", "src/**/*.py") is True
    assert _matches_glob("src/a.py", "src/**/*.py") is False
    assert _matches_glob("a/src/pkg/sub/a.py", "src/**/*.py") is False
    assert _matches_glob("other/pkg/mod.py", "src/**/*.py") is False
    assert _matches_glob("tests/unit/test_alpha.py", "tests/**/test_*.py") is True
    assert _matches_glob("tests/unit/helper.py", "tests/**/test_*.py") is False
    assert _matches_glob("other/unit/test_alpha.py", "tests/**/test_*.py") is False
    assert _matches_glob("src/pkg_01/mod.py", "src/pkg_0*/*.py") is True
    assert _matches_glob("src/pkg_10/mod.py", "src/pkg_0*/*.py") is False
    assert _matches_glob("other/src/pkg_02/mod.py", "src/pkg_0*/*.py") is True
    assert pure_posix_calls == 0

    # Verify single-stat per scanned file and zero file stats for non-matching file_glob
    path_stat_calls = 0
    direntry_stat_calls = 0
    orig_path_stat = Path.stat
    orig_scandir = os.scandir

    def spy_path_stat(self: Path, *args: object, **kwargs: object) -> os.stat_result:
        nonlocal path_stat_calls
        path_stat_calls += 1
        return orig_path_stat(self, *args, **kwargs)  # type: ignore[arg-type]

    class _CountingEntry:
        def __init__(self, entry: os.DirEntry[str]) -> None:
            self._e = entry
            self.name = entry.name
            self.path = entry.path

        def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
            nonlocal direntry_stat_calls
            direntry_stat_calls += 1
            return self._e.stat(follow_symlinks=follow_symlinks)

        def is_dir(self, *, follow_symlinks: bool = True) -> bool:
            return self._e.is_dir(follow_symlinks=follow_symlinks)

        def is_symlink(self) -> bool:
            return self._e.is_symlink()

    class _CountingScandir:
        def __init__(self, it: Any) -> None:
            self._it = it

        def __enter__(self) -> _CountingScandir:
            self._it.__enter__()
            return self

        def __exit__(self, *args: object) -> object:
            return self._it.__exit__(*args)

        def __iter__(self) -> _CountingScandir:
            return self

        def __next__(self) -> _CountingEntry:
            return _CountingEntry(next(self._it))

    monkeypatch.setattr(Path, "stat", spy_path_stat)
    monkeypatch.setattr(os, "scandir", lambda p: _CountingScandir(orig_scandir(p)))

    # 13 files + 2 subdirs ("pkg", "pkg/sub") = 15 DirEntry.stat calls, 0 Path.stat calls inside _scan_file
    path_stat_calls = 0
    direntry_stat_calls = 0
    res_all = bridge._op_grep({"pattern": "NEEDLE_GLOB_TEST", "path": "."})
    assert len(res_all) == 3
    assert direntry_stat_calls == 15
    # Only root.exists() + root.is_file() call Path.stat (at most 2); never per-file!
    assert path_stat_calls <= 2

    # Non-matching file_glob: only the 2 directories are stat'd via DirEntry.stat; 0 files stat'd
    path_stat_calls = 0
    direntry_stat_calls = 0
    res_none = bridge._op_grep({"pattern": "NEEDLE_GLOB_TEST", "path": ".", "file_glob": "**/*.rs"})
    assert res_none == []
    assert direntry_stat_calls == 2
    assert path_stat_calls <= 2

    # Single-file path grep with non-matching file_glob skips file_path.stat() inside _scan_file
    path_stat_calls = 0
    res_single_miss = bridge._op_grep({"pattern": "NEEDLE_GLOB_TEST", "path": "pkg/sub/deep.py", "file_glob": "*.rs"})
    assert res_single_miss == []
    assert path_stat_calls <= 2  # root.exists() + root.is_file(), NOT _scan_file's file_path.stat()


def test_matches_glob_precompiled_parity_with_fnmatch_and_pure_posix_path() -> None:
    import fnmatch
    import ntpath
    from pathlib import PurePosixPath

    from src.codemode.bridge import _compile_glob_matcher, _matches_glob, _normalize_glob_pattern

    def _ref_fnmatch(name: str, pat: str, *, case_insensitive: bool) -> bool:
        if case_insensitive:
            return fnmatch.fnmatchcase(ntpath.normcase(name), ntpath.normcase(pat))
        return fnmatch.fnmatchcase(name, pat)

    def _ref_matches(rel_posix: str, pattern: str, *, case_insensitive: bool) -> bool:
        pat = _normalize_glob_pattern(pattern)
        if not pat:
            return True
        if pat.startswith("/"):
            return _ref_fnmatch(rel_posix, pat[1:], case_insensitive=case_insensitive)
        if "/" not in pat:
            if pat.startswith("*"):
                return _ref_fnmatch(rel_posix, pat, case_insensitive=case_insensitive)
            slash = rel_posix.rfind("/")
            name = rel_posix[slash + 1 :] if slash != -1 else rel_posix
            if _ref_fnmatch(name, pat, case_insensitive=case_insensitive):
                return True
            return _ref_fnmatch(rel_posix, pat, case_insensitive=case_insensitive) if "*" in pat else False
        if pat.startswith("**/"):
            rest = pat[3:]
            if "/" not in rest:
                if rest.startswith("*"):
                    return _ref_fnmatch(rel_posix, rest, case_insensitive=case_insensitive)
                slash = rel_posix.rfind("/")
                name = rel_posix[slash + 1 :] if slash != -1 else rel_posix
                if _ref_fnmatch(name, rest, case_insensitive=case_insensitive):
                    return True
                return _ref_fnmatch(rel_posix, pat, case_insensitive=case_insensitive) if "*" in rest else False
        if _ref_fnmatch(rel_posix, pat, case_insensitive=case_insensitive):
            return True
        if pat.startswith("**/") and _ref_fnmatch(rel_posix, pat[3:], case_insensitive=case_insensitive):
            return True
        # The legacy literal-parent shortcut follows host case rules even for a suffix.
        directory, _, leaf = pat.rpartition("/")
        if leaf and leaf != "**":
            parent, _, name = rel_posix.rpartition("/")
            if not _ref_fnmatch(name, leaf, case_insensitive=case_insensitive):
                return False
            if "//" not in directory and all(part not in (".", "..") for part in directory.split("/")) and not any(
                c in directory for c in "*?["
            ):
                if case_insensitive:
                    directory, parent = directory.lower(), parent.lower()
                return parent == directory or parent.endswith("/" + directory)
        try:
            return PurePosixPath(rel_posix).match(pat)
        except ValueError:
            return False

    patterns = [
        "",
        "   ",
        "/",
        "/*.py",
        "/src/*.py",
        "/src/pkg_0*/*.py",
        "*.py",
        "deep.py",
        "mod_*.py",
        "**/*.py",
        "**/test_*.py",
        "**/deep.py",
        "**/",
        "src/**/*.py",
        "tests/**/test_*.py",
        "src/pkg_0*/*.py",
        "sub/*.py",
        "SUB/*.py",
        "pkg/sub/B.py",
        "sub/a.py/",
        "sub//a.py",
        "*/.",
        "*/[!a]",
        "[a-z]",
        "?",
        "./sub/a.py",
        "sub/./a.py",
        ".",
        "./",
        "./.",
        "*/a.py",
        ".env*",
        "dir/.env*",
        "a/[a-z].py",
        "a/[!x]/c.py",
        "a/[!a-z]/c.py",
        "a/[!-a]/c.py",
        "a/[!]a]/c.py",
        "a/[.-0].py",
        "a/[z-a].py",
        "a/[!z-a].py",
        "a/[b.py",
        "a/test_?.py",
        "Src/**/*.PY",
    ]
    paths = [
        "",
        "a.py",
        "deep.py",
        "mod_01.py",
        "test_a.py",
        "src/a.py",
        "src/pkg/a.py",
        "src/pkg/sub/a.py",
        "a/src/pkg/a.py",
        "a/src/pkg/sub/a.py",
        "SRC/pkg/a.PY",
        "x/SRC/pkg/a.py",
        "x/Src/pkg/a.PY",
        "tests/unit/test_1.py",
        "tests/unit/sub/test_1.py",
        "other/tests/unit/test_1.py",
        "other/tests/unit/sub/test_1.py",
        "src/pkg_01/a.py",
        "src/pkg_01/sub/a.py",
        "src/pkg_10/a.py",
        "other/src/pkg_01/a.py",
        "sub/a.py",
        "pkg/sub/a.py",
        "pkg/SUB/a.py",
        "src/sub/B.py",
        "other/Pkg/sUb/b.PY",
        "other/Pkg/A",
        "sub/\u0130",
        "sub/\u212a",
        ".env",
        ".env.local",
        "dir/.env.local",
        "nested/dir/.env.prod",
        "a/b.py",
        "a/0.py",
        "a/c.py",
        "a/b/c.py",
        "a/x/c.py",
        "a/9/c.py",
        "a/-/c.py",
        "a/]/c.py",
        "a/[b.py",
        "a/test_1.py",
        "a/test_12.py",
        "x/a/b/c.py",
        "x/a/x/c.py",
        "x/a/]/c.py",
        "x/a/-/c.py",
        "x/a/[b.py",
        "x/a/0.py",
    ]

    for case_insensitive in (False, True):
        for pattern in patterns:
            norm = _normalize_glob_pattern(pattern)
            matcher = _compile_glob_matcher(norm, case_insensitive)
            for rel_posix in paths:
                expected = _ref_matches(rel_posix, pattern, case_insensitive=case_insensitive)
                actual = matcher(rel_posix)
                assert actual is expected, (
                    f"Mismatch for rel={rel_posix!r}, pattern={pattern!r}, "
                    f"case_insensitive={case_insensitive}: got {actual!r}, expected {expected!r}"
                )
                if case_insensitive == (os.name == "nt"):
                    assert _matches_glob(rel_posix, pattern) is expected


async def test_run_process_bounds_huge_stdout() -> None:
    code = "import sys; sys.stdout.write('A' * 300000); sys.stdout.write('\\nTAIL_MARKER\\n')"
    result = await run_process([sys.executable, "-c", code], max_output_chars=10_000, timeout=15)
    assert result.exit_code == 0
    assert result.truncated is True
    assert len(result.stdout) <= 10_100
    assert "TAIL_MARKER" in result.stdout


async def test_background_task_handles_over_64kb_single_line_and_concurrency_cap() -> None:
    mgr = BackgroundTaskManager(max_concurrent=1, max_stored=10)
    code = "import sys; sys.stdout.write('X' * 100000 + '\\nAFTER_LONG_LINE\\n'); sys.stdout.flush()"
    rec = await mgr.start(command="long-line", shell="python", cwd=None, argv=[sys.executable, "-c", code])
    assert rec.waiter_task is not None
    await asyncio.wait_for(rec.waiter_task, timeout=10)
    detail = mgr.status(rec.id, tail_lines=10)
    assert detail["exit_code"] == 0
    assert "AFTER_LONG_LINE" in detail["tail"]
    assert "行过长已截断" in detail["tail"]

    # Concurrency cap enforced
    await mgr.start(
        command="sleep", shell="python", cwd=None, argv=[sys.executable, "-c", "import time; time.sleep(10)"]
    )
    try:
        with pytest.raises(ToolError, match="并发后台任务已达上限"):
            await mgr.start(command="second", shell="python", cwd=None, argv=[sys.executable, "-c", "print(1)"])
    finally:
        await mgr.stop_all()


async def test_background_task_defers_console_decoding_until_detail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from src.mcp_server import tasks as tasks_mod

    class _FakeStream:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = list(chunks)

        async def read(self, _n: int = 8192) -> bytes:
            if not self._chunks:
                return b""
            return self._chunks.pop(0)

    class _FakeProcess:
        def __init__(self, chunks: list[bytes]) -> None:
            self.pid = 4242
            self.returncode = 0
            self.stdout = _FakeStream(chunks)

    decode_calls: list[tuple[bytes, bool]] = []
    real_decode = tasks_mod.decode_console

    def _spy_decode(data: bytes, *, truncated: bool = False) -> str:
        decode_calls.append((data, truncated))
        return real_decode(data, truncated=truncated)

    monkeypatch.setattr(tasks_mod, "decode_console", _spy_decode)

    total_lines = tasks_mod.MAX_RING_LINES + 200
    payload = b"".join(
        (f"第{i}行-utf8\n".encode("utf-8") if i % 2 == 0 else f"第{i}行-gbk\n".encode("gbk"))
        for i in range(total_lines)
    )
    chunks = [payload[i : i + 4096] for i in range(0, len(payload), 4096)]

    mgr = BackgroundTaskManager(max_concurrent=4, max_stored=8)
    rec = tasks_mod.TaskRecord(
        id="defer-test",
        command="emit",
        shell="python",
        cwd=None,
        process=_FakeProcess(chunks),  # type: ignore[arg-type]
    )

    await mgr._read_output(rec)

    assert decode_calls == []
    assert len(rec.lines) == tasks_mod.MAX_RING_LINES
    assert rec.dropped_lines == 200
    summary = rec.summary()
    assert summary["output_lines"] == tasks_mod.MAX_RING_LINES
    assert summary["dropped_lines"] == 200
    assert decode_calls == []

    detail = rec.detail(tail_lines=5)
    assert len(decode_calls) == 5
    expected_tail = "\n".join(
        f"第{i}行-utf8" if i % 2 == 0 else f"第{i}行-gbk"
        for i in range(total_lines - 5, total_lines)
    )
    assert detail["tail"] == expected_tail


@pytest.mark.parametrize("tail_lines", [200, 500])
def test_task_detail_decodes_only_visible_ends_of_long_logs(monkeypatch, tail_lines: int) -> None:
    from types import SimpleNamespace

    from src.mcp_server import tasks

    rec = tasks.TaskRecord("large", "emit", "python", None, SimpleNamespace(pid=1))
    lines = []
    for i in range(510):
        line = f"{i:04d}" + "中文" * 4095
        raw = line.encode("gbk")
        assert len(raw) == tasks.MAX_LINE_BYTES
        rec.append_line(raw, truncated=i % 5 == 0)
        lines.append(line + ("…[行过长已截断]" if i % 5 == 0 else ""))
    expected, truncated = tasks.truncate_text("\n".join(lines[-tail_lines:]), tasks.MAX_TAIL_CHARS)
    real_decode = tasks.decode_console
    decoded = []

    def observe(data, **kwargs):
        decoded.append(data[:4])
        return real_decode(data, **kwargs)

    monkeypatch.setattr(tasks, "decode_console", observe)
    for _ in range(2):
        decoded.clear()
        detail = rec.detail(tail_lines)
        assert detail["tail"] == expected and detail["tail_truncated"] is truncated is True
        assert detail["dropped_lines"] == 10 and detail["output_lines"] == 500
        assert len(decoded) <= 16  # eight visible 16 KiB lines at each end
    rec.append_line("最新一行\r".encode())
    latest = rec.detail(tail_lines)
    assert latest["tail"].endswith("\n最新一行") and latest["dropped_lines"] == 11


@pytest.mark.parametrize("limit", [7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17])
def test_task_detail_matches_exact_join_at_truncation_boundaries(monkeypatch, limit: int) -> None:
    from types import SimpleNamespace

    from src.mcp_server import tasks

    monkeypatch.setattr(tasks, "MAX_TAIL_CHARS", limit)
    rec = tasks.TaskRecord("edges", "emit", "python", None, SimpleNamespace(pid=1))
    lines = ["", "甲", "bb", "", "ab", "c", "", "尾", ""]
    for i, line in enumerate(lines):
        rec.append_line((line + "\r").encode("gbk" if i == 1 else "utf-8"))
    expected = tasks.truncate_text("\n".join(lines), limit)
    detail = rec.detail(500)
    assert (detail["tail"], detail["tail_truncated"]) == expected
    # These bytes are also valid UTF-8. Preserve the console's UTF-8-first rule.
    rec.append_line("尾".encode("gbk"))
    assert rec.detail(1)["tail"] == "β"


async def test_background_task_deferred_decoding_encodings_crlf_truncation_and_trailing() -> None:
    from src.mcp_server import tasks as tasks_mod

    class _FakeStream:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = list(chunks)

        async def read(self, _n: int = 8192) -> bytes:
            if not self._chunks:
                return b""
            return self._chunks.pop(0)

    class _FakeProcess:
        def __init__(self, chunks: list[bytes]) -> None:
            self.pid = 4243
            self.returncode = 0
            self.stdout = _FakeStream(chunks)

    max_bytes = tasks_mod.MAX_LINE_BYTES
    # 3-byte UTF-8 char '中' split at MAX_LINE_BYTES boundary (1 byte before limit, 2 bytes after)
    split_utf8_line = b"a" * (max_bytes - 1) + "中".encode("utf-8") + b"extra\r\n"
    # '\r' right at the end of the kept slice before truncation
    crlf_truncated_line = b"b" * (max_bytes - 1) + b"\rEXTRA\n"
    # Single-chunk over-limit line
    single_chunk_over_limit = b"c" * (max_bytes + 50) + b"\n"

    chunks = [
        "你好UTF8\n".encode("utf-8") + "中文GBK\n".encode("gbk") + b"crlf-value\r\n",
        b"multi-chunk-",
        b"joined\r\n",
        split_utf8_line[:8192],
        split_utf8_line[8192:],
        crlf_truncated_line[:8192],
        crlf_truncated_line[8192:],
        single_chunk_over_limit,
        "尾部无换行".encode("gbk"),
    ]

    mgr = BackgroundTaskManager(max_concurrent=4, max_stored=8)
    rec = tasks_mod.TaskRecord(
        id="edge-cases",
        command="edge",
        shell="python",
        cwd=None,
        process=_FakeProcess(chunks),  # type: ignore[arg-type]
    )
    await mgr._read_output(rec)

    detail = rec.detail(tail_lines=20)
    lines = detail["tail"].split("\n")
    assert lines == [
        "你好UTF8",
        "中文GBK",
        "crlf-value",
        "multi-chunk-joined",
        "a" * (max_bytes - 1) + "…[行过长已截断]",
        "b" * (max_bytes - 1) + "…[行过长已截断]",
        "c" * max_bytes + "…[行过长已截断]",
        "尾部无换行",
    ]

    # Trailing bytes exceeding MAX_LINE_BYTES without a final newline
    over_trailing = b"z" * (max_bytes + 20)
    rec_trailing = tasks_mod.TaskRecord(
        id="trailing-trunc",
        command="edge2",
        shell="python",
        cwd=None,
        process=_FakeProcess([over_trailing[:8192], over_trailing[8192:]]),  # type: ignore[arg-type]
    )
    await mgr._read_output(rec_trailing)
    trailing_detail = rec_trailing.detail(tail_lines=5)
    assert trailing_detail["tail"] == "z" * max_bytes + "…[行过长已截断]"


async def test_background_task_stop_all_runs_concurrently_and_isolates_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from src.mcp_server import tasks as tasks_mod

    class _FakeJob:
        def __init__(self) -> None:
            self.terminated = False
            self.closed = False

        def terminate(self, exit_code: int = 1) -> None:
            self.terminated = True

        def close(self) -> None:
            self.closed = True

    class _FakeProcess:
        def __init__(self, pid: int, returncode: int | None = None) -> None:
            self.pid = pid
            self.returncode = returncode
            self._transport = None

    mgr = BackgroundTaskManager(max_concurrent=8, max_stored=16)
    active_records: list[tasks_mod.TaskRecord] = []
    jobs: list[_FakeJob] = []

    for idx in range(5):
        job = _FakeJob()
        jobs.append(job)
        rec = tasks_mod.TaskRecord(
            id=f"active-{idx}",
            command=f"cmd-{idx}",
            shell="python",
            cwd=None,
            process=_FakeProcess(pid=1000 + idx),  # type: ignore[arg-type]
            job=job,  # type: ignore[arg-type]
        )
        rec.reader_task = asyncio.create_task(asyncio.sleep(60))
        rec.waiter_task = asyncio.create_task(asyncio.sleep(60))
        mgr._tasks[rec.id] = rec
        active_records.append(rec)

    exited_rec = tasks_mod.TaskRecord(
        id="already-exited",
        command="done",
        shell="python",
        cwd=None,
        process=_FakeProcess(pid=2000, returncode=0),  # type: ignore[arg-type]
        status="exited",
        exit_code=0,
        finished_at=123.0,
    )
    mgr._tasks[exited_rec.id] = exited_rec

    in_flight = 0
    max_in_flight = 0
    failing_pid = active_records[2].process.pid

    async def _fake_terminate(process: Any, grace: float = 5.0) -> None:
        nonlocal in_flight, max_in_flight
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        try:
            await asyncio.sleep(0.2)
            if process.pid == failing_pid:
                raise RuntimeError("simulated terminate failure")
            process.returncode = -9
        finally:
            in_flight -= 1

    monkeypatch.setattr(tasks_mod, "terminate_process_tree", _fake_terminate)

    t0 = time.monotonic()
    stopped = await mgr.stop_all()
    elapsed = time.monotonic() - t0

    assert stopped == 5
    assert max_in_flight == 5
    assert elapsed < 0.75, f"stop_all should run concurrently, took {elapsed:.3f}s"

    for idx, (rec, job) in enumerate(zip(active_records, jobs, strict=True)):
        assert rec.status == "stopped"
        assert rec.finished_at is not None
        assert rec.job is None
        assert job.terminated is True
        assert job.closed is True
        assert rec.reader_task is not None and rec.reader_task.done()
        assert rec.waiter_task is not None and rec.waiter_task.done()
        if idx == 2:
            assert rec.exit_code is None
        else:
            assert rec.exit_code == -9

    assert exited_rec.status == "exited"
    assert exited_rec.exit_code == 0
    assert exited_rec.finished_at == 123.0


def test_background_task_kill_all_sync_spawns_concurrently_with_shared_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from src.mcp_server import tasks as tasks_mod

    class _FakeJob:
        def __init__(self) -> None:
            self.terminated = False
            self.closed = False

        def terminate(self, exit_code: int = 1) -> None:
            self.terminated = True

        def close(self) -> None:
            self.closed = True

    class _FakeProcess:
        def __init__(self, pid: int, returncode: int | None = None) -> None:
            self.pid = pid
            self.returncode = returncode

    now = [100.0]
    events: list[str] = []
    wait_timeouts: list[tuple[int, float]] = []
    spawned: list[Any] = []

    class _FakeKiller:
        def __init__(self, pid: int) -> None:
            self.pid = pid
            self.terminated = False

        def wait(self, timeout: float | None = None) -> int:
            assert timeout is not None
            events.append(f"wait:{self.pid}")
            wait_timeouts.append((self.pid, timeout))
            if self.pid == 101:
                now[0] += 3.0
                return 0
            if self.pid == 102:
                now[0] += 2.5
                raise subprocess.TimeoutExpired(cmd=["taskkill", str(self.pid)], timeout=timeout)
            return 0

        def terminate(self) -> None:
            self.terminated = True
            events.append(f"terminate:{self.pid}")

    def _fake_spawn(args: list[str], **kwargs: Any) -> _FakeKiller:
        pid = int(args[-1])
        events.append(f"spawn:{pid}")
        killer = _FakeKiller(pid)
        spawned.append(killer)
        return killer

    monkeypatch.setattr(tasks_mod, "spawn_hidden_subprocess", _fake_spawn)
    monkeypatch.setattr(tasks_mod.time, "monotonic", lambda: now[0])

    mgr = BackgroundTaskManager(max_concurrent=8, max_stored=16)
    jobs: list[_FakeJob] = []
    active_records: list[tasks_mod.TaskRecord] = []
    for pid in (101, 102, 103):
        job = _FakeJob()
        jobs.append(job)
        rec = tasks_mod.TaskRecord(
            id=f"sync-{pid}",
            command=f"cmd-{pid}",
            shell="python",
            cwd=None,
            process=_FakeProcess(pid=pid),  # type: ignore[arg-type]
            job=job,  # type: ignore[arg-type]
        )
        mgr._tasks[rec.id] = rec
        active_records.append(rec)

    exited_rec = tasks_mod.TaskRecord(
        id="sync-exited",
        command="done",
        shell="python",
        cwd=None,
        process=_FakeProcess(pid=999, returncode=0),  # type: ignore[arg-type]
        status="exited",
        exit_code=0,
    )
    mgr._tasks[exited_rec.id] = exited_rec

    killed = mgr.kill_all_sync()

    assert killed == 3
    assert events == [
        "spawn:101",
        "spawn:102",
        "spawn:103",
        "wait:101",
        "wait:102",
        "terminate:102",
        "wait:103",
    ]
    assert wait_timeouts == [
        (101, pytest.approx(5.0)),
        (102, pytest.approx(2.0)),
        (103, pytest.approx(0.0)),
    ]
    assert spawned[0].terminated is False
    assert spawned[1].terminated is True
    assert spawned[2].terminated is False

    for rec, job in zip(active_records, jobs, strict=True):
        assert rec.status == "stopped"
        assert rec.job is None
        assert job.terminated is True
        assert job.closed is True

    assert exited_rec.status == "exited"


def test_oauth_store_blocks_refresh_scope_escalation_and_evicts_stale_dcr(tmp_path: Path) -> None:
    store = OAuthStore(tmp_path / "oauth.json", "s" * 64, "http://127.0.0.1:18765")
    code = store.issue_authorization_code(
        client_id="c1",
        scopes=["mcp"],
        code_challenge="ch",
        redirect_uri="https://example.com/cb",
        redirect_uri_provided_explicitly=True,
        resource="http://127.0.0.1:18765/mcp",
    )
    loaded_code = store.load_authorization_code("c1", code)
    assert loaded_code is not None
    tokens = store.exchange_authorization_code(loaded_code)
    assert tokens.refresh_token is not None

    loaded_rt = store.load_refresh_token("c1", tokens.refresh_token)
    assert loaded_rt is not None
    with pytest.raises(TokenError) as exc_info:
        store.exchange_refresh_token(loaded_rt, ["mcp", "admin"])
    assert exc_info.value.error == "invalid_scope"

    # Stale DCR client eviction when cap=2
    old_ts = int(time.time()) - 7200
    for cid in ("stale-1", "stale-2"):
        info = OAuthClientInformationFull(
            client_id=cid,
            redirect_uris=[AnyUrl("https://example.com/cb")],
            client_id_issued_at=old_ts,
        )
        store.register_client_atomic(info, max_clients=2)
    fresh = OAuthClientInformationFull(
        client_id="fresh-3",
        redirect_uris=[AnyUrl("https://example.com/cb")],
        client_id_issued_at=int(time.time()),
    )
    store.register_client_atomic(fresh, max_clients=2)
    assert store.get_client("fresh-3") is not None
    assert len(store.list_clients()) == 2
