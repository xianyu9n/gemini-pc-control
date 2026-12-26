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
    paths = [e["path"] for e in listed["entries"]]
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
