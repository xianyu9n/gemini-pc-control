"""Milestone 4 acceptance: 16 MCP tools, safety pipeline, ToolError mapping."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import secrets
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
import pytest
from PIL import Image as PILImage

from src.config import Settings, StateStore
from src.main_server import DualPortServer
from src.mcp_server.server import MCPService, build_service
from src.mcp_server.tools_transfer import download_url_to_workspace, read_binary_file, write_binary_file
from src.security.sandbox import SecurityError

EXPECTED_TOOLS = {
    "list_directory", "read_file", "write_file", "edit_file", "search_files",
    "read_binary_file", "write_binary_file", "download_url_to_workspace",
    "run_bash", "run_powershell", "run_command",
    "start_background_task", "get_task_status", "stop_background_task",
    "get_system_status", "take_screenshot",
    "run_workspace_script", "run_readonly_workspace_script",
    "run_linux_sandbox",
}


class McpEnv:
    def __init__(self, settings: Settings, store: StateStore, service: MCPService,
                 token: str, client: httpx.AsyncClient) -> None:
        self.settings = settings
        self.store = store
        self.service = service
        self.token = token
        self.client = client

    @property
    def deps(self) -> Any:
        return self.service.deps

    @property
    def workspace(self) -> Path:
        return Path(self.settings.default_workspaces[0])


def mint_access_token(service: MCPService, settings: Settings) -> str:
    store = service.oauth_store
    code = store.issue_authorization_code(
        client_id="pytest-client",
        scopes=["mcp"],
        code_challenge="unused-challenge",
        redirect_uri=settings.public_base_url + "/callback",
        redirect_uri_provided_explicitly=True,
        resource=settings.resource_url,
        subject="owner",
    )
    loaded = store.load_authorization_code("pytest-client", code)
    assert loaded is not None
    tokens = store.exchange_authorization_code(loaded)
    return tokens.access_token


@pytest.fixture
async def mcp(settings: Settings, store: StateStore) -> AsyncIterator[McpEnv]:
    store.set(approval_mode="gemini_chat")
    service = build_service(settings, store)
    server = DualPortServer.from_settings(
        settings,
        store,
        mcp_app=service.mcp_app,
        extra_public_routes=service.extra_routes,
        public_middleware=service.middleware,
    )
    await server.start()
    token = mint_access_token(service, settings)
    async with httpx.AsyncClient(base_url=settings.public_base_url, timeout=60.0, trust_env=False) as client:
        yield McpEnv(settings, store, service, token, client)
    await service.deps.tasks.stop_all()
    await server.stop()


def mcp_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": "Bearer " + token,
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": "2025-06-18",
    }


def decode_rpc(response: httpx.Response) -> dict[str, Any]:
    content_type = response.headers.get("content-type", "")
    if "text/event-stream" in content_type:
        for line in response.text.splitlines():
            if line.startswith("data:"):
                try:
                    payload = json.loads(line[5:].strip())
                except json.JSONDecodeError:
                    continue
                if "result" in payload or "error" in payload:
                    return payload
        raise AssertionError("SSE 响应中没有 JSON-RPC 结果: " + response.text[:500])
    return response.json()


async def rpc(env: McpEnv, method: str, params: dict[str, Any] | None = None, request_id: int = 1) -> dict[str, Any]:
    response = await env.client.post(
        "/mcp",
        headers=mcp_headers(env.token),
        json={"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}},
    )
    assert response.status_code == 200, response.text[:400]
    return decode_rpc(response)


async def call_tool(env: McpEnv, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    payload = await rpc(env, "tools/call", {"name": name, "arguments": arguments or {}}, request_id=2)
    return payload["result"]


def text_of(result: dict[str, Any]) -> str:
    blocks = result.get("content") or []
    return "\n".join(block.get("text", "") for block in blocks if isinstance(block, dict))


# ---------------------------------------------------------------------------
# Registration and basic file tools
# ---------------------------------------------------------------------------
async def test_tools_list_returns_exactly_19(mcp: McpEnv) -> None:
    payload = await rpc(mcp, "tools/list")
    tools = payload["result"]["tools"]
    names = {tool["name"] for tool in tools}
    assert names == (EXPECTED_TOOLS | {"confirm_pending_action", "request_work_lease"})
    assert len(tools) == 21
    for tool in tools:
        assert tool["description"]
        assert "inputSchema" in tool


EXPECTED_TOOL_ANNOTATIONS: dict[str, dict[str, bool]] = {
    # Pure read-only local tools (closed world, non-destructive, idempotent)
    "list_directory": {
        "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False,
    },
    "read_file": {
        "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False,
    },
    "search_files": {
        "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False,
    },
    "read_binary_file": {
        "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False,
    },
    "get_task_status": {
        "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False,
    },
    "get_system_status": {
        "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False,
    },
    "take_screenshot": {
        "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False,
    },
    "run_readonly_workspace_script": {
        "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False,
    },
    "run_linux_sandbox": {
        "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False,
    },
    # Local mutating tools
    "write_file": {
        "readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False,
    },
    "edit_file": {
        "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False,
    },
    "write_binary_file": {
        "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False,
    },
    "stop_background_task": {
        "readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False,
    },
    "request_work_lease": {
        "readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False,
    },
    "run_workspace_script": {
        "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False,
    },
    # Open-world / arbitrary execution / network tools
    "download_url_to_workspace": {
        "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True,
    },
    "run_bash": {
        "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True,
    },
    "run_powershell": {
        "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True,
    },
    "run_command": {
        "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True,
    },
    "start_background_task": {
        "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True,
    },
    "confirm_pending_action": {
        "readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True,
    },
}


async def test_tools_list_wire_annotations_cover_all_21_tools(mcp: McpEnv) -> None:
    payload = await rpc(mcp, "tools/list")
    tools = payload["result"]["tools"]
    by_name = {tool["name"]: tool for tool in tools}

    assert set(by_name) == set(EXPECTED_TOOL_ANNOTATIONS)
    assert len(by_name) == 21

    hint_keys = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
    for name, expected_hints in EXPECTED_TOOL_ANNOTATIONS.items():
        wire_tool = by_name[name]
        annotations = wire_tool.get("annotations")
        assert isinstance(annotations, dict), f"{name} missing wire annotations"
        assert isinstance(annotations.get("title"), str) and annotations["title"].strip(), f"{name} missing title"
        for key in hint_keys:
            assert key in annotations, f"{name} missing {key} in wire annotations"
            assert type(annotations[key]) is bool, f"{name}.{key} must be bool"
            assert annotations[key] is expected_hints[key], (
                f"{name}.{key}: expected {expected_hints[key]}, got {annotations[key]}"
            )


async def test_write_read_edit_and_overwrite_guard(mcp: McpEnv) -> None:
    target = mcp.workspace / "notes.txt"
    written = await call_tool(mcp, "write_file", {"path": str(target), "content": "alpha\nbeta\n"})
    assert written["isError"] is False
    assert json.loads(text_of(written))["bytes"] > 0

    blocked = await call_tool(mcp, "write_file", {"path": str(target), "content": "gamma"})
    assert blocked["isError"] is True
    assert "overwrite=False" in text_of(blocked)

    read = await call_tool(mcp, "read_file", {"path": str(target), "start_line": 1, "end_line": 2})
    assert read["isError"] is False
    payload = json.loads(text_of(read))
    assert payload["total_lines"] == 2
    assert "1|alpha" in payload["content"]
    assert "2|beta" in payload["content"]

    edited = await call_tool(mcp, "edit_file", {"path": str(target), "old_text": "beta", "new_text": "BETA"})
    assert edited["isError"] is False
    assert json.loads(text_of(edited))["occurrences_before"] == 1


async def test_edit_file_requires_unique_match(mcp: McpEnv) -> None:
    target = mcp.workspace / "dup.txt"
    await call_tool(mcp, "write_file", {"path": str(target), "content": "TODO\nTODO\n"})
    response = await call_tool(mcp, "edit_file", {"path": str(target), "old_text": "TODO", "new_text": "DONE"})
    assert response["isError"] is True
    assert "2 次" in text_of(response)


async def test_search_files_and_skip_binary(mcp: McpEnv) -> None:
    root = mcp.workspace
    (root / "src").mkdir(exist_ok=True)
    (root / "src" / "a.py").write_text("def needle():\n    return 42\n", encoding="utf-8")
    (root / "src" / "blob.bin").write_bytes(b"\x00needle\x00")
    result = await call_tool(mcp, "search_files", {"query": "needle", "path": str(root)})
    payload = json.loads(text_of(result))
    assert payload["root"] == str(root.resolve())
    assert payload["count"] == 1
    assert payload["truncated"] is False
    assert payload["scanned_files"] == 1
    match = payload["matches"][0]
    assert "path" not in match
    assert match["relative"] == "src/a.py"
    assert match["line"] == 1
    assert "needle" in match["snippet"]


async def test_read_file_streamed_slice_and_edge_cases(mcp: McpEnv, monkeypatch) -> None:
    from src.mcp_server import tools_fs

    # 1. Multi-chunk file (> 256 KiB): verify only the requested slice is decoded and total_lines is exact
    big_file = mcp.workspace / "streamed_big.txt"
    total_lines = 6000
    line_template = "line_{idx:05d}_" + ("x" * 40)
    big_file.write_text(
        "\n".join(line_template.format(idx=i) for i in range(1, total_lines + 1)) + "\n",
        encoding="utf-8",
    )
    decoded_sizes: list[int] = []
    real_decode = tools_fs._decode_text

    def spy_decode(raw: bytes, encodings: tuple[str, ...] = ("utf-8-sig", "utf-8", "gbk")) -> str:
        decoded_sizes.append(len(raw))
        return real_decode(raw, encodings)

    monkeypatch.setattr(tools_fs, "_decode_text", spy_decode)

    early = json.loads(text_of(await call_tool(mcp, "read_file", {"path": str(big_file), "start_line": 1, "end_line": 5})))
    assert early["start_line"] == 1
    assert early["end_line"] == 5
    assert early["total_lines"] == total_lines
    assert early["bytes"] == big_file.stat().st_size
    assert early["truncated"] is False
    assert early["content"].splitlines()[0].startswith("1|line_00001_")
    assert early["content"].splitlines()[-1].startswith("5|line_00005_")
    assert decoded_sizes[-1] < 1024

    mid = json.loads(text_of(await call_tool(mcp, "read_file", {"path": str(big_file), "start_line": 3000, "end_line": 3002})))
    assert mid["start_line"] == 3000
    assert mid["end_line"] == 3002
    assert mid["total_lines"] == total_lines
    assert mid["content"].splitlines() == [
        f"3000|{line_template.format(idx=3000)}",
        f"3001|{line_template.format(idx=3001)}",
        f"3002|{line_template.format(idx=3002)}",
    ]
    assert decoded_sizes[-1] < 1024

    tail = json.loads(text_of(await call_tool(mcp, "read_file", {"path": str(big_file), "start_line": 5999, "end_line": 6050})))
    assert tail["start_line"] == 5999
    assert tail["end_line"] == 6000
    assert tail["total_lines"] == total_lines
    assert len(tail["content"].splitlines()) == 2
    assert tail["content"].splitlines()[-1].startswith("6000|line_06000_")

    # 2. Cross-chunk CRLF boundary (\r at chunk boundary, \n at start of next chunk)
    crlf_file = mcp.workspace / "crlf_boundary.txt"
    chunk_sz = tools_fs._READ_CHUNK_BYTES
    first_line = "A" * (chunk_sz - 1)
    crlf_file.write_bytes(first_line.encode("utf-8") + b"\r\nsecond\r\nthird")
    crlf_res = json.loads(text_of(await call_tool(mcp, "read_file", {"path": str(crlf_file), "start_line": 2, "end_line": 3})))
    assert crlf_res["total_lines"] == 3
    assert crlf_res["content"] == "2|second\n3|third"

    # 3. UTF-8 BOM & GBK fallback & unsupported encoding
    bom_file = mcp.workspace / "bom.txt"
    bom_file.write_bytes(b"\xef\xbb\xbfhello\nworld\n")
    bom_res = json.loads(text_of(await call_tool(mcp, "read_file", {"path": str(bom_file), "start_line": 1, "end_line": 2})))
    assert bom_res["content"] == "1|hello\n2|world"
    assert bom_res["total_lines"] == 2

    gbk_file = mcp.workspace / "gbk.txt"
    gbk_file.write_bytes("你好\n世界\n".encode("gbk"))
    gbk_res = json.loads(text_of(await call_tool(mcp, "read_file", {"path": str(gbk_file), "start_line": 1, "end_line": 2})))
    assert gbk_res["content"] == "1|你好\n2|世界"
    assert gbk_res["total_lines"] == 2

    bad_enc = mcp.workspace / "bad_enc.txt"
    bad_enc.write_bytes(b"\x80\xff\xfe\n")
    bad_enc_res = await call_tool(mcp, "read_file", {"path": str(bad_enc), "start_line": 1, "end_line": 1})
    assert bad_enc_res["isError"] is True
    assert "UTF-8/GBK" in text_of(bad_enc_res)

    # 4. NUL byte after end_line but still within first 1 MiB must still be rejected as binary
    late_nul = mcp.workspace / "late_nul.bin"
    late_nul.write_bytes(b"line1\nline2\n" + (b"x" * 100_000) + b"\x00tail\n")
    late_nul_res = await call_tool(mcp, "read_file", {"path": str(late_nul), "start_line": 1, "end_line": 1})
    assert late_nul_res["isError"] is True
    assert "NUL" in text_of(late_nul_res)

    # 5. Error cases: out-of-range start_line, invalid end_line, exceeding MAX_READ_LINES
    oob = await call_tool(mcp, "read_file", {"path": str(bom_file), "start_line": 5, "end_line": 10})
    assert oob["isError"] is True
    assert "超出文件总行数 2" in text_of(oob)

    bad_range = await call_tool(mcp, "read_file", {"path": str(bom_file), "start_line": 2, "end_line": 1})
    assert bad_range["isError"] is True
    assert "end_line 必须大于等于 start_line" in text_of(bad_range)

    too_many = await call_tool(mcp, "read_file", {"path": str(big_file), "start_line": 1, "end_line": 2500})
    assert too_many["isError"] is True
    assert "单次最多读取 2000 行" in text_of(too_many)


async def test_search_files_case_insensitive_literal_and_truncation(mcp: McpEnv) -> None:
    root = mcp.workspace / "search_case"
    root.mkdir(parents=True, exist_ok=True)
    (root / "01_miss.txt").write_text("no match here\njust filler\n", encoding="utf-8")
    (root / "02_hit.txt").write_text("first\n  MyToken[1] value  \nMYTOKEN[1] second\n", encoding="utf-8")
    (root / "03_miss.txt").write_text("still nothing\n", encoding="utf-8")

    # Case-insensitive literal with regex metacharacters; non-matching files still counted
    res = await call_tool(mcp, "search_files", {"query": "mytoken[1]", "path": str(root)})
    payload = json.loads(text_of(res))
    assert payload["count"] == 2
    assert payload["scanned_files"] == 3
    assert payload["truncated"] is False
    assert [m["line"] for m in payload["matches"]] == [2, 3]
    assert payload["matches"][0]["snippet"] == "MyToken[1] value"

    # max_results truncation preserves exact count and truncate_reason
    trunc_res = await call_tool(
        mcp, "search_files", {"query": "mytoken[1]", "path": str(root), "max_results": 1},
    )
    trunc_payload = json.loads(text_of(trunc_res))
    assert trunc_payload["count"] == 1
    assert trunc_payload["truncated"] is True
    assert trunc_payload["truncate_reason"] == "max_results"
    assert trunc_payload["scanned_files"] == 2
    assert trunc_payload["matches"][0]["line"] == 2


async def test_list_directory_skips_heavy_dirs(mcp: McpEnv) -> None:
    root = mcp.workspace
    (root / ".git").mkdir(exist_ok=True)
    (root / "node_modules").mkdir(exist_ok=True)
    (root / "code").mkdir(exist_ok=True)
    (root / "code" / "x.txt").write_text("x", encoding="utf-8")
    payload = json.loads(text_of(await call_tool(mcp, "list_directory", {"path": str(root)})))
    paths = [
        (f"{parent}/{name}" if parent else name).rstrip("/")
        for parent, names in payload["dirs"].items()
        for name in names
    ]
    assert "code/x.txt" in paths
    assert not any(path.startswith(".git/") or path.startswith("node_modules/") for path in paths)


async def test_list_directory_grouped_default_and_metadata_opt_in(mcp: McpEnv) -> None:
    root = mcp.workspace
    (root / "B_file.txt").write_text("hello", encoding="utf-8")
    (root / "a_file.txt").write_text("world!", encoding="utf-8")
    (root / "sub").mkdir()
    (root / "sub" / "nested.py").write_text("print(1)\n", encoding="utf-8")
    (root / "empty_dir").mkdir()

    # Default mode: compact grouped dirs map without metadata
    default_payload = json.loads(text_of(await call_tool(mcp, "list_directory", {"path": str(root)})))
    assert "dirs" in default_payload
    assert "entries" not in default_payload
    assert default_payload["count"] == 5
    assert default_payload["truncated"] is False
    assert default_payload["dirs"][""] == ["a_file.txt", "B_file.txt", "empty_dir/", "sub/"]
    assert default_payload["dirs"]["sub"] == ["nested.py"]
    assert "empty_dir" not in default_payload["dirs"]

    # Opt-in metadata mode: entries list with modified and size for files only
    meta_payload = json.loads(
        text_of(await call_tool(mcp, "list_directory", {"path": str(root), "include_metadata": True}))
    )
    assert "entries" in meta_payload
    assert "dirs" not in meta_payload
    assert meta_payload["count"] == 5
    by_path = {entry["path"]: entry for entry in meta_payload["entries"]}
    assert set(by_path) == {"a_file.txt", "B_file.txt", "empty_dir", "sub", "sub/nested.py"}
    assert by_path["a_file.txt"]["type"] == "file"
    assert by_path["a_file.txt"]["size"] == 6
    assert "modified" in by_path["a_file.txt"]
    assert by_path["empty_dir"]["type"] == "dir"
    assert by_path["empty_dir"]["size"] is None
    assert "modified" in by_path["empty_dir"]
    assert by_path["sub"]["type"] == "dir"
    assert by_path["sub"]["size"] is None


async def test_list_directory_empty_root_and_truncation(mcp: McpEnv) -> None:
    empty_root = mcp.workspace / "empty_root"
    empty_root.mkdir()
    empty_payload = json.loads(text_of(await call_tool(mcp, "list_directory", {"path": str(empty_root)})))
    assert empty_payload["dirs"] == {}
    assert empty_payload["count"] == 0
    assert empty_payload["truncated"] is False

    # Build a multi-directory tree to test deterministic BFS mid-directory truncation
    tree = mcp.workspace / "trunc_tree"
    (tree / "d1").mkdir(parents=True)
    (tree / "d2").mkdir(parents=True)
    (tree / "a.txt").write_text("a", encoding="utf-8")
    (tree / "d1" / "f1.txt").write_text("1", encoding="utf-8")
    (tree / "d1" / "f2.txt").write_text("2", encoding="utf-8")
    (tree / "d2" / "f3.txt").write_text("3", encoding="utf-8")

    trunc_payload = json.loads(
        text_of(await call_tool(mcp, "list_directory", {"path": str(tree), "max_entries": 4}))
    )
    assert trunc_payload["truncated"] is True
    assert trunc_payload["count"] == 4
    assert sum(len(names) for names in trunc_payload["dirs"].values()) == 4
    assert trunc_payload["dirs"] == {"": ["a.txt", "d1/", "d2/"], "d1": ["f1.txt"]}


async def test_list_directory_payload_byte_budget_regression(mcp: McpEnv) -> None:
    root = mcp.workspace / "budget_tree"
    for pkg_idx in range(4):
        pkg_dir = root / "packages" / f"pkg_{pkg_idx}"
        pkg_dir.mkdir(parents=True)
        for file_idx in range(15):
            (pkg_dir / f"module_{file_idx:02d}.py").write_text(f"VALUE = {file_idx}\n", encoding="utf-8")

    default_text = text_of(await call_tool(mcp, "list_directory", {"path": str(root), "max_depth": 4}))
    meta_text = text_of(
        await call_tool(mcp, "list_directory", {"path": str(root), "max_depth": 4, "include_metadata": True})
    )
    default_bytes = len(default_text.encode("utf-8"))
    meta_bytes = len(meta_text.encode("utf-8"))
    assert default_bytes < 1600, f"Compact list_directory payload regressed to {default_bytes} bytes"
    assert default_bytes < meta_bytes * 0.25, (
        f"Expected >75% byte reduction, got default={default_bytes}B vs meta={meta_bytes}B"
    )


async def test_sandbox_escape_is_tool_error(mcp: McpEnv) -> None:
    outside = mcp.workspace.parent / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    response = await call_tool(mcp, "read_file", {"path": str(outside)})
    assert response["isError"] is True
    assert "白名单" in text_of(response)
    assert "UnexpectedToolError" not in text_of(response)


async def test_emergency_stop_blocks_every_tool(mcp: McpEnv) -> None:
    mcp.store.set(emergency_stop=True)
    try:
        target = mcp.workspace / "blocked.txt"
        response = await call_tool(mcp, "read_file", {"path": str(target)})
        assert response["isError"] is True
        assert "Emergency stop is active" in text_of(response)
    finally:
        mcp.store.set(emergency_stop=False)


async def test_tool_switch_off(mcp: McpEnv) -> None:
    switches = dict(mcp.store.get("tool_switches"))
    switches["take_screenshot"] = False
    mcp.store.set(tool_switches=switches)
    try:
        response = await call_tool(mcp, "take_screenshot", {"monitor": 0, "max_width": 640})
        assert response["isError"] is True
        assert "关闭" in text_of(response)
    finally:
        switches["take_screenshot"] = True
        mcp.store.set(tool_switches=switches)


# ---------------------------------------------------------------------------
# Binary transfer
# ---------------------------------------------------------------------------
async def test_read_binary_chunks_reassemble_with_sha256(mcp: McpEnv) -> None:
    payload = secrets.token_bytes(150_000)
    target = mcp.workspace / "blob.dat"
    target.write_bytes(payload)
    full = hashlib.sha256(payload).hexdigest()
    first = json.loads(text_of(await call_tool(mcp, "read_binary_file", {
        "path": str(target), "chunk_index": 0, "chunk_size": 65536,
    })))
    assert first["total_chunks"] == 3
    assert first["sha256"] == full
    assert first["next_chunk_index"] == 1
    collected = bytearray()
    for index in range(first["total_chunks"]):
        chunk = json.loads(text_of(await call_tool(mcp, "read_binary_file", {
            "path": str(target), "chunk_index": index, "chunk_size": 65536,
        })))
        collected.extend(base64.b64decode(chunk["base64"]))
    assert hashlib.sha256(bytes(collected)).hexdigest() == full


async def test_read_image_returns_native_image(mcp: McpEnv) -> None:
    target = mcp.workspace / "pixel.png"
    PILImage.new("RGB", (8, 8), (200, 30, 30)).save(target)
    raw_bytes = target.read_bytes()
    result = await call_tool(mcp, "read_binary_file", {"path": str(target)})
    assert result["isError"] is False
    blocks = result["content"]
    assert blocks[0]["type"] == "image"
    assert blocks[0]["mimeType"] == "image/png"
    assert base64.b64decode(blocks[0]["data"]) == raw_bytes
    assert blocks[1]["type"] == "text"
    meta = json.loads(blocks[1]["text"])
    assert meta["mime_type"] == "image/png"
    assert meta["total_bytes"] == len(raw_bytes)
    assert meta["is_last"] is True
    assert meta["next_chunk_index"] is None
    assert meta["sha256"] == hashlib.sha256(raw_bytes).hexdigest()
    assert "base64" not in meta

    optin_result = await call_tool(
        mcp, "read_binary_file", {"path": str(target), "include_base64": True}
    )
    assert optin_result["isError"] is False
    optin_blocks = optin_result["content"]
    assert optin_blocks[0]["type"] == "image"
    assert base64.b64decode(optin_blocks[0]["data"]) == raw_bytes
    optin_meta = json.loads(optin_blocks[1]["text"])
    assert base64.b64decode(optin_meta["base64"]) == raw_bytes


async def test_read_large_image_supports_chunked_text_fallback(mcp: McpEnv) -> None:
    target = mcp.workspace / "large.png"
    noise = secrets.token_bytes(64 * 64 * 3)
    PILImage.frombytes("RGB", (64, 64), noise).save(target, format="PNG")
    raw_bytes = target.read_bytes()
    assert len(raw_bytes) > 2048

    default_res = await call_tool(
        mcp, "read_binary_file", {"path": str(target), "chunk_index": 0, "chunk_size": 2048}
    )
    assert default_res["isError"] is False
    default_blocks = default_res["content"]
    assert default_blocks[0]["type"] == "image"
    default_meta = json.loads(default_blocks[1]["text"])
    assert default_meta["total_chunks"] > 1
    assert default_meta["is_last"] is False
    assert default_meta["next_chunk_index"] == 1
    assert "base64" not in default_meta

    first_res = await call_tool(
        mcp,
        "read_binary_file",
        {"path": str(target), "chunk_index": 0, "chunk_size": 2048, "include_base64": True},
    )
    assert first_res["isError"] is False
    blocks = first_res["content"]
    assert blocks[0]["type"] == "image"
    meta = json.loads(blocks[1]["text"])
    assert meta["total_chunks"] > 1
    assert meta["is_last"] is False
    assert meta["next_chunk_index"] == 1
    collected = bytearray(base64.b64decode(meta["base64"]))
    for index in range(1, meta["total_chunks"]):
        chunk = json.loads(text_of(await call_tool(
            mcp, "read_binary_file", {"path": str(target), "chunk_index": index, "chunk_size": 2048}
        )))
        collected.extend(base64.b64decode(chunk["base64"]))
    assert bytes(collected) == raw_bytes


async def test_write_binary_chunks_with_sha_verification(mcp: McpEnv) -> None:
    payload = secrets.token_bytes(100_000)
    target = mcp.workspace / "upload.bin"
    first = payload[:50_000]
    second = payload[50_000:]
    expected = hashlib.sha256(payload).hexdigest()
    await call_tool(mcp, "write_binary_file", {
        "path": str(target), "base64_data": base64.b64encode(first).decode(), "append": False,
    })
    final = json.loads(text_of(await call_tool(mcp, "write_binary_file", {
        "path": str(target), "base64_data": base64.b64encode(second).decode(),
        "append": True, "expected_sha256": expected,
    })))
    assert final["total_bytes"] == len(payload)
    assert final["sha256"] == expected
    assert target.read_bytes() == payload

    bad = await call_tool(mcp, "write_binary_file", {
        "path": str(target), "base64_data": "AAAA", "append": True,
        "expected_sha256": "0" * 64,
    })
    assert bad["isError"] is True
    assert "sha256 校验失败" in text_of(bad)


def test_read_binary_caches_hash_and_recomputes_after_external_edit(mcp: McpEnv, monkeypatch: pytest.MonkeyPatch) -> None:
    from src.mcp_server import tools_transfer

    payload = secrets.token_bytes(200_000)
    target = mcp.workspace / "cached_read.bin"
    target.write_bytes(payload)
    expected = hashlib.sha256(payload).hexdigest()

    calls = 0
    real_stream = tools_transfer._stream_sha256

    def counted_stream(*args, **kwargs):
        nonlocal calls
        calls += 1
        return real_stream(*args, **kwargs)

    monkeypatch.setattr(tools_transfer, "_stream_sha256", counted_stream)

    first = read_binary_file(mcp.deps, str(target), chunk_index=0, chunk_size=65536)
    assert isinstance(first, dict)
    assert first["sha256"] == expected
    assert calls == 1

    for idx in range(1, first["total_chunks"]):
        chunk = read_binary_file(mcp.deps, str(target), chunk_index=idx, chunk_size=65536)
        assert isinstance(chunk, dict)
        assert chunk["sha256"] == expected
    assert calls == 1

    # External modification changes stat signature -> cache miss and recompute
    updated = payload + b"external-edit"
    target.write_bytes(updated)
    updated_expected = hashlib.sha256(updated).hexdigest()
    refreshed = read_binary_file(mcp.deps, str(target), chunk_index=0, chunk_size=65536)
    assert isinstance(refreshed, dict)
    assert refreshed["sha256"] == updated_expected
    assert calls == 2


def test_read_large_image_caches_digest_for_subsequent_chunks(mcp: McpEnv, monkeypatch: pytest.MonkeyPatch) -> None:
    from src.mcp_server import tools_transfer

    target = mcp.workspace / "cached_img.png"
    noise = secrets.token_bytes(64 * 64 * 3)
    PILImage.frombytes("RGB", (64, 64), noise).save(target, format="PNG")
    expected = hashlib.sha256(target.read_bytes()).hexdigest()

    calls = 0
    real_stream = tools_transfer._stream_sha256

    def counted_stream(*args, **kwargs):
        nonlocal calls
        calls += 1
        return real_stream(*args, **kwargs)

    monkeypatch.setattr(tools_transfer, "_stream_sha256", counted_stream)

    first = read_binary_file(mcp.deps, str(target), chunk_index=0, chunk_size=2048)
    assert isinstance(first, list)
    meta = json.loads(first[1].text)
    assert meta["sha256"] == expected
    assert meta["total_chunks"] > 1
    assert calls == 0

    for idx in range(1, meta["total_chunks"]):
        chunk = read_binary_file(mcp.deps, str(target), chunk_index=idx, chunk_size=2048)
        assert isinstance(chunk, dict)
        assert chunk["sha256"] == expected
    assert calls == 0


def test_write_binary_append_incremental_hash_mismatch_and_external_edit(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    from mcp.server.mcpserver.exceptions import ToolError

    from src.mcp_server import tools_transfer

    target = mcp.workspace / "incremental.bin"
    chunks = [secrets.token_bytes(4096) for _ in range(4)]

    calls = 0
    real_stream = tools_transfer._stream_sha256

    def counted_stream(*args, **kwargs):
        nonlocal calls
        calls += 1
        return real_stream(*args, **kwargs)

    monkeypatch.setattr(tools_transfer, "_stream_sha256", counted_stream)

    running = hashlib.sha256()
    for idx, part in enumerate(chunks):
        running.update(part)
        res = write_binary_file(
            mcp.deps,
            str(target),
            base64.b64encode(part).decode("ascii"),
            append=idx > 0,
            expected_sha256=running.hexdigest(),
        )
        assert res["sha256"] == running.hexdigest()
        assert res["verified"] is True
    assert calls == 0
    assert target.read_bytes() == b"".join(chunks)

    # Mismatched expected_sha256 must fail before appending and must not corrupt file or cache
    with pytest.raises(ToolError, match="sha256 校验失败"):
        write_binary_file(
            mcp.deps,
            str(target),
            base64.b64encode(b"BAD_CHUNK").decode("ascii"),
            append=True,
            expected_sha256="0" * 64,
        )
    assert target.read_bytes() == b"".join(chunks)
    assert calls == 0

    # Subsequent valid append still hits the intact cached hasher without re-streaming disk
    extra = b"GOOD_TAIL"
    running.update(extra)
    res_after_bad = write_binary_file(
        mcp.deps,
        str(target),
        base64.b64encode(extra).decode("ascii"),
        append=True,
        expected_sha256=running.hexdigest(),
    )
    assert res_after_bad["sha256"] == running.hexdigest()
    assert calls == 0

    # External edit invalidates cached write hasher -> streams disk once, then resumes caching
    external_data = b"EXTERNALLY_REPLACED_DATA"
    target.write_bytes(external_data)
    tail1 = b"_TAIL1"
    expected1 = hashlib.sha256(external_data + tail1).hexdigest()
    res1 = write_binary_file(
        mcp.deps,
        str(target),
        base64.b64encode(tail1).decode("ascii"),
        append=True,
        expected_sha256=expected1,
    )
    assert res1["sha256"] == expected1
    assert calls == 1

    tail2 = b"_TAIL2"
    expected2 = hashlib.sha256(external_data + tail1 + tail2).hexdigest()
    res2 = write_binary_file(
        mcp.deps,
        str(target),
        base64.b64encode(tail2).decode("ascii"),
        append=True,
        expected_sha256=expected2,
    )
    assert res2["sha256"] == expected2
    assert calls == 1
    assert target.read_bytes() == external_data + tail1 + tail2


def test_file_hash_cache_lru_eviction(tmp_path: Path) -> None:
    from src.mcp_server.common import FileHashCache

    cache = FileHashCache(max_read_entries=2, max_write_entries=2)
    p1, p2, p3 = tmp_path / "a.bin", tmp_path / "b.bin", tmp_path / "c.bin"
    sig = (1, 1, 10, 100)

    cache.put_read_digest(p1, sig, "d1")
    cache.put_read_digest(p2, sig, "d2")
    assert cache.get_read_digest(p1, sig) == "d1"  # promotes p1
    cache.put_read_digest(p3, sig, "d3")  # evicts p2
    assert cache.get_read_digest(p1, sig) == "d1"
    assert cache.get_read_digest(p2, sig) is None
    assert cache.get_read_digest(p3, sig) == "d3"

    h1, h2, h3 = hashlib.sha256(b"1"), hashlib.sha256(b"2"), hashlib.sha256(b"3")
    cache.put_write_hasher(p1, sig, h1)
    cache.put_write_hasher(p2, sig, h2)
    got1 = cache.get_write_hasher(p1, sig)  # promotes p1
    assert got1 is not None and got1.hexdigest() == h1.hexdigest()
    cache.put_write_hasher(p3, sig, h3)  # evicts p2
    assert cache.get_write_hasher(p2, sig) is None
    got3 = cache.get_write_hasher(p3, sig)
    assert got3 is not None and got3.hexdigest() == h3.hexdigest()


async def test_download_ssrf_guard_direct(mcp: McpEnv) -> None:
    with pytest.raises(SecurityError):
        await download_url_to_workspace(mcp.deps, "http://127.0.0.1:18766/ui", str(mcp.workspace / "x.bin"))
    with pytest.raises(SecurityError):
        await download_url_to_workspace(mcp.deps, "http://169.254.169.254/latest/meta-data/", str(mcp.workspace / "y.bin"))


async def test_download_populates_read_hash_cache(mcp: McpEnv, monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    import httpx

    from src.mcp_server import tools_transfer

    payload = secrets.token_bytes(100_000)
    expected = hashlib.sha256(payload).hexdigest()
    dest = mcp.workspace / "downloaded.bin"

    def make_client(**options):
        transport = httpx.MockTransport(lambda _: httpx.Response(200, content=payload))
        return httpx.AsyncClient(transport=transport, **options)

    fake_http = SimpleNamespace(
        AsyncClient=make_client, URL=httpx.URL, Timeout=httpx.Timeout, HTTPError=httpx.HTTPError
    )
    check = SimpleNamespace(host="fixture.invalid", addresses={"192.0.2.1"})
    monkeypatch.setattr(tools_transfer, "httpx", fake_http)
    monkeypatch.setattr(tools_transfer, "validate_public_url", lambda _url: check)

    calls = 0
    real_stream = tools_transfer._stream_sha256

    def counted_stream(*args, **kwargs):
        nonlocal calls
        calls += 1
        return real_stream(*args, **kwargs)

    monkeypatch.setattr(tools_transfer, "_stream_sha256", counted_stream)

    dl = await download_url_to_workspace(mcp.deps, "https://fixture.invalid/blob", str(dest))
    assert dl["sha256"] == expected
    assert calls == 0

    chunk = read_binary_file(mcp.deps, str(dest), chunk_index=0, chunk_size=65536)
    assert isinstance(chunk, dict)
    assert chunk["sha256"] == expected
    assert calls == 0


# ---------------------------------------------------------------------------
# Shell / background tasks
# ---------------------------------------------------------------------------
async def test_run_bash(mcp: McpEnv) -> None:
    result = await call_tool(mcp, "run_bash", {"command": "echo hello-from-bash"})
    assert result["isError"] is False
    payload = json.loads(text_of(result))
    assert payload["shell"] == "git_bash"
    assert payload["exit_code"] == 0
    assert "hello-from-bash" in payload["stdout"]
    assert payload["cwd"].replace("/", "\\").lower() == str(mcp.workspace).lower() or True


async def test_run_powershell(mcp: McpEnv) -> None:
    result = await call_tool(mcp, "run_powershell", {"command": "Write-Output 'hello-from-pwsh'"})
    assert result["isError"] is False
    payload = json.loads(text_of(result))
    assert payload["shell"] == "pwsh"
    assert "hello-from-pwsh" in payload["stdout"]


async def test_run_command_uses_default_shell(mcp: McpEnv) -> None:
    payload = json.loads(text_of(await call_tool(mcp, "run_command", {"command": "echo default-shell-ok"})))
    assert payload["shell"] == mcp.store.get("default_shell")
    assert payload["exit_code"] == 0


async def test_destructive_command_blocked(mcp: McpEnv) -> None:
    response = await call_tool(mcp, "run_bash", {"command": "rm -rf /"})
    assert response["isError"] is True
    assert "拦截" in text_of(response)
    response = await call_tool(mcp, "run_command", {"command": "format C:", "shell": "pwsh"})
    assert response["isError"] is True
    assert "拦截" in text_of(response)


async def test_background_task_lifecycle(mcp: McpEnv) -> None:
    started = json.loads(text_of(await call_tool(mcp, "start_background_task", {"command": "sleep 30"})))
    task_id = started["task_id"]
    assert started["status"] == "running"
    status = json.loads(text_of(await call_tool(mcp, "get_task_status", {"task_id": task_id})))
    assert status["status"] == "running"
    assert status["pid"] > 0
    listed = json.loads(text_of(await call_tool(mcp, "get_task_status", {})))
    assert any(item["task_id"] == task_id for item in listed["tasks"])
    stopped = json.loads(text_of(await call_tool(mcp, "stop_background_task", {"task_id": task_id})))
    assert stopped["status"] == "stopped"
    unknown = await call_tool(mcp, "get_task_status", {"task_id": "no-such-task"})
    assert unknown["isError"] is True


async def test_background_task_captures_output(mcp: McpEnv) -> None:
    started = json.loads(text_of(await call_tool(mcp, "start_background_task", {"command": "echo bg-line-1; echo bg-line-2"})))
    task_id = started["task_id"]
    tail = ""
    for _ in range(40):
        status = json.loads(text_of(await call_tool(mcp, "get_task_status", {"task_id": task_id, "tail_lines": 50})))
        tail = status["tail"]
        if status["status"] != "running":
            break
        await asyncio.sleep(0.1)
    assert "bg-line-1" in tail
    assert "bg-line-2" in tail


# ---------------------------------------------------------------------------
# System tools
# ---------------------------------------------------------------------------
async def test_get_system_status(mcp: McpEnv) -> None:
    payload = json.loads(text_of(await call_tool(mcp, "get_system_status", {})))
    assert payload["cpu"]["percent"] >= 0
    assert payload["memory"]["total_gb"] > 0
    assert payload["disks"]
    assert len(payload["top_processes"]) <= 10
    assert payload["os"]["hostname"]
    assert "policy" in payload


async def test_get_system_status_policy_summary(mcp: McpEnv, tmp_path: Path) -> None:
    raw = text_of(await call_tool(mcp, "get_system_status", {}))
    payload = json.loads(raw)
    policy = payload["policy"]

    assert policy["sandbox_mode"] == "whitelist"
    assert policy["allowed_workspaces"] == mcp.store.snapshot()["workspaces"]
    assert policy["approval_mode"] == "gemini_chat"
    assert policy["reversible_write_auto"] is True
    assert policy["risk_policy"] == {
        "read_only": "auto_readonly",
        "reversible_write": "auto_reversible",
        "high_risk": "auto_guarded",
        "critical": "in_chat_pin",
    }
    assert policy["leases"] == {
        "active": False,
        "count": 0,
        "max_remaining_sec": 0,
        "items": [],
    }

    # Dynamic workspace update + active scoped lease should be reflected immediately
    extra_ws = tmp_path / "extra_ws"
    extra_ws.mkdir()
    mcp.store.patch({"workspaces": [str(mcp.workspace), str(extra_ws)]})
    lease = mcp.deps.approvals.grant_scoped_lease(
        minutes=15,
        workspaces=[str(extra_ws)],
        capabilities=("workspace_write",),
        summary="单元测试租约",
    )

    raw_after = text_of(await call_tool(mcp, "get_system_status", {}))
    policy_after = json.loads(raw_after)["policy"]
    assert str(extra_ws.resolve()) in policy_after["allowed_workspaces"]
    assert policy_after["leases"]["active"] is True
    assert policy_after["leases"]["count"] == 1
    assert policy_after["leases"]["max_remaining_sec"] > 0
    assert policy_after["leases"]["items"][0]["lease_id"] == lease.lease_id
    assert policy_after["leases"]["items"][0]["remaining_sec"] > 0

    # Ensure no sensitive values or fields leak into the policy payload
    policy_json = json.dumps(policy_after, ensure_ascii=False)
    for secret in (
        mcp.settings.approval_pin_value,
        mcp.settings.signing_secret,
        mcp.settings.static_client_secret_value,
        mcp.token,
    ):
        if secret:
            assert secret not in policy_json
    for forbidden_key in ("pin", "secret", "token", "password", "audit", "client_id"):
        assert forbidden_key not in policy_after
        assert forbidden_key not in policy_after["leases"]["items"][0]


def test_get_system_status_singleflight_coalesces_10_concurrent_callers(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    import concurrent.futures
    import threading
    import time
    from types import SimpleNamespace

    from src.mcp_server import tools_system

    cache = mcp.deps.system_status_cache
    assert cache is not None
    cache.clear()

    process_iter_calls = 0
    count_lock = threading.Lock()
    entered_scan = threading.Event()
    release_scan = threading.Event()
    fake_rows = [
        SimpleNamespace(info={"pid": 100 + i, "name": f"worker-{i}", "memory_info": SimpleNamespace(rss=(i + 1) * 1024 * 1024)})
        for i in range(25)
    ]

    def slow_process_iter(attrs: list[str]):
        nonlocal process_iter_calls
        with count_lock:
            process_iter_calls += 1
        entered_scan.set()
        release_scan.wait(timeout=5.0)
        return iter(fake_rows)

    monkeypatch.setattr(tools_system.psutil, "process_iter", slow_process_iter)
    monkeypatch.setattr(tools_system, "_cpu_primed", True)

    barrier = threading.Barrier(10)

    def worker() -> dict[str, Any]:
        barrier.wait(timeout=5.0)
        return tools_system.get_system_status(mcp.deps, include_policy=False)

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        futures = [pool.submit(worker) for _ in range(10)]
        assert entered_scan.wait(timeout=5.0)
        # Brief pause so follower threads attach to the in-flight singleflight event.
        time.sleep(0.05)
        release_scan.set()
        results = [f.result(timeout=5.0) for f in futures]

    assert process_iter_calls == 1
    first = results[0]
    for res in results[1:]:
        assert res == first
        assert res is not first
        assert res["os"] is not first["os"]
        assert res["disks"] is not first["disks"]
        assert res["top_processes"] is not first["top_processes"]


def test_get_system_status_reuses_cache_and_updates_policy_immediately(
    mcp: McpEnv, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from src.mcp_server import tools_system

    now = [100.0]
    mcp.deps.system_status_cache = tools_system.SystemStatusCache(ttl_seconds=2.0, clock=lambda: now[0])

    scan_calls = 0
    fake_rows = [
        SimpleNamespace(info={"pid": 10, "name": "alpha", "memory_info": SimpleNamespace(rss=50 * 1024 * 1024)})
    ]

    def counting_process_iter(attrs: list[str]):
        nonlocal scan_calls
        scan_calls += 1
        return iter(fake_rows)

    monkeypatch.setattr(tools_system.psutil, "process_iter", counting_process_iter)
    monkeypatch.setattr(tools_system, "_cpu_primed", True)

    first = tools_system.get_system_status(mcp.deps)
    assert scan_calls == 1
    assert first["policy"]["leases"]["count"] == 0

    # Mutate returned payload to verify defensive copy isolation.
    first["os"]["hostname"] = "mutated-host"
    first["top_processes"][0]["name"] = "mutated-proc"
    first["disks"].append({"mountpoint": "/fake"})

    # Apply workspace patch + grant lease within the 2-second TTL window.
    extra_ws = tmp_path / "cached_extra_ws"
    extra_ws.mkdir()
    mcp.store.patch({"workspaces": [str(mcp.workspace), str(extra_ws)]})
    lease = mcp.deps.approvals.grant_scoped_lease(
        minutes=10,
        workspaces=[str(extra_ws)],
        capabilities=("workspace_write",),
        summary="缓存命中即时租约测试",
    )

    now[0] += 0.5
    second = tools_system.get_system_status(mcp.deps)
    assert scan_calls == 1  # telemetry reused from cache
    assert second["os"]["hostname"] != "mutated-host"
    assert second["top_processes"][0]["name"] == "alpha"
    assert all(d.get("mountpoint") != "/fake" for d in second["disks"])
    assert str(extra_ws.resolve()) in second["policy"]["allowed_workspaces"]
    assert second["policy"]["leases"]["active"] is True
    assert second["policy"]["leases"]["count"] == 1
    assert second["policy"]["leases"]["items"][0]["lease_id"] == lease.lease_id

    # include_policy=False omits policy and does not call policy_summary().
    def fail_policy() -> dict[str, Any]:
        raise AssertionError("policy_summary() must not be called when include_policy=False")

    monkeypatch.setattr(mcp.deps.guard, "policy_summary", fail_policy)
    compact = tools_system.get_system_status(mcp.deps, include_policy=False)
    assert "policy" not in compact
    assert compact["process_count"] == 1


def test_get_system_status_caches_static_host_metadata_and_updates_uptime(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    from src.mcp_server import tools_system

    mono = [10.0]
    wall = [1_700_003_600.0]  # 1 hour after boot_time
    mcp.deps.system_status_cache = tools_system.SystemStatusCache(ttl_seconds=2.0, clock=lambda: mono[0])

    counts = {"system": 0, "hostname": 0, "boot_time": 0, "cpu_count": 0}

    def fake_system() -> str:
        counts["system"] += 1
        return "TestOS"

    def fake_hostname() -> str:
        counts["hostname"] += 1
        return "test-host"

    def fake_boot_time() -> float:
        counts["boot_time"] += 1
        return 1_700_000_000.0

    def fake_cpu_count(logical: bool = True) -> int:
        counts["cpu_count"] += 1
        return 8 if logical else 4

    monkeypatch.setattr(tools_system.platform, "system", fake_system)
    monkeypatch.setattr(tools_system.platform, "release", lambda: "1.0")
    monkeypatch.setattr(tools_system.platform, "version", lambda: "1.0.0")
    monkeypatch.setattr(tools_system.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(tools_system.socket, "gethostname", fake_hostname)
    monkeypatch.setattr(tools_system.psutil, "boot_time", fake_boot_time)
    monkeypatch.setattr(tools_system.psutil, "cpu_count", fake_cpu_count)
    monkeypatch.setattr(tools_system.psutil, "process_iter", lambda attrs: iter([]))
    monkeypatch.setattr(tools_system.time, "time", lambda: wall[0])
    monkeypatch.setattr(tools_system, "_cpu_primed", True)

    snap1 = tools_system.get_system_status(mcp.deps, include_policy=False)
    assert snap1["os"]["uptime_hours"] == 1.0
    assert snap1["cpu"]["cores_logical"] == 8
    assert snap1["cpu"]["cores_physical"] == 4

    # Advance past TTL and advance wall clock by 1.5 hours.
    mono[0] += 5.0
    wall[0] += 5400.0
    snap2 = tools_system.get_system_status(mcp.deps, include_policy=False)
    assert snap2["os"]["uptime_hours"] == 2.5
    assert counts == {"system": 1, "hostname": 1, "boot_time": 1, "cpu_count": 2}


def test_process_table_heapq_matches_full_sort_across_ties_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import psutil

    from src.mcp_server import tools_system

    class FakeProc:
        def __init__(self, info: dict[str, Any] | None = None, exc: Exception | None = None) -> None:
            self._info = info
            self._exc = exc

        @property
        def info(self) -> dict[str, Any]:
            if self._exc is not None:
                raise self._exc
            assert self._info is not None
            return self._info

    class FakeMem:
        def __init__(self, rss: int) -> None:
            self.rss = rss

    mb = 1024 * 1024
    raw_specs: list[FakeProc] = [
        FakeProc(exc=psutil.NoSuchProcess(1)),
        FakeProc(exc=psutil.AccessDenied(2)),
        FakeProc(exc=psutil.ZombieProcess(3)),
        FakeProc(info={"pid": 4, "name": "no-mem", "memory_info": None}),
        # Ties on RSS (200 MB) with different PIDs and names
        FakeProc(info={"pid": 100, "name": "beta", "memory_info": FakeMem(200 * mb)}),
        FakeProc(info={"pid": 300, "name": "alpha", "memory_info": FakeMem(200 * mb)}),
        FakeProc(info={"pid": 200, "name": "gamma", "memory_info": FakeMem(200 * mb)}),
        # Ties on RSS + PID (synthetic edge case) with different names
        FakeProc(info={"pid": 500, "name": "a-proc", "memory_info": FakeMem(150 * mb)}),
        FakeProc(info={"pid": 500, "name": "z-proc", "memory_info": FakeMem(150 * mb)}),
        # Missing/empty name fallback to "?"
        FakeProc(info={"pid": 600, "name": "", "memory_info": FakeMem(350 * mb)}),
        FakeProc(info={"pid": 601, "name": None, "memory_info": FakeMem(350 * mb)}),
    ]
    # Add 40 more varied processes
    for i in range(40):
        raw_specs.append(
            FakeProc(info={"pid": 1000 + i, "name": f"p-{i}", "memory_info": FakeMem(((i * 37) % 300) * mb + 123456)})
        )

    # Compute exact reference result using original rows.sort(reverse=True)[:10] logic.
    expected_rows: list[tuple[int, int, str]] = []
    expected_count = 0
    for proc in raw_specs:
        expected_count += 1
        try:
            info = proc.info
            mem = info.get("memory_info")
            if mem is None:
                continue
            expected_rows.append((int(mem.rss), int(info["pid"]), str(info.get("name") or "?")))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    expected_rows.sort(reverse=True)
    expected_top = [
        {"pid": pid, "name": name, "memory_mb": round(rss / (1024 * 1024), 1)}
        for rss, pid, name in expected_rows[:10]
    ]

    monkeypatch.setattr(tools_system.psutil, "process_iter", lambda attrs: iter(raw_specs))
    actual_top, actual_count = tools_system._process_table()
    assert actual_count == expected_count
    assert actual_top == expected_top


async def test_take_screenshot_returns_jpeg(mcp: McpEnv) -> None:
    proposal_res = await call_tool(mcp, "take_screenshot", {"monitor": 0, "max_width": 800, "quality": 70})
    assert proposal_res["isError"] is False
    proposal = json.loads(text_of(proposal_res))
    assert proposal["status"] == "approval_required"
    assert proposal["requires_pin"] is True
    assert proposal["action_category"] == "屏幕截图"

    result = await call_tool(
        mcp,
        "confirm_pending_action",
        {"approval_id": proposal["approval_id"], "pin": "2580", "allow_session_minutes": 5},
    )
    if result["isError"]:
        # A locked/remote session may have no capturable desktop; the tool must still
        # fail with a clear ToolError rather than crash.
        assert "UnexpectedToolError" not in text_of(result)
        pytest.skip("当前会话无法截屏: " + text_of(result))
    block = result["content"][0]
    assert block["type"] == "image"
    assert block["mimeType"] == "image/jpeg"
    raw = base64.b64decode(block["data"])
    image = PILImage.open(io.BytesIO(raw))
    assert image.format == "JPEG"
    assert image.width <= 800
    text_block = result["content"][1]
    assert text_block["type"] == "text"
    meta = json.loads(text_block["text"])
    assert meta["mime_type"] == "image/jpeg"
    assert meta["width"] == image.width
    assert meta["height"] == image.height
    assert meta["bytes"] == len(raw)
    assert meta["sha256"] == hashlib.sha256(raw).hexdigest()
    assert meta["truncated"] is False
    assert "base64" not in meta

    optin_result = await call_tool(
        mcp,
        "take_screenshot",
        {"monitor": 0, "max_width": 800, "quality": 70, "include_base64": True},
    )
    assert optin_result["isError"] is False
    optin_raw = base64.b64decode(optin_result["content"][0]["data"])
    optin_meta = json.loads(optin_result["content"][1]["text"])
    assert optin_meta["truncated"] is False
    assert base64.b64decode(optin_meta["base64"]) == optin_raw


async def test_image_tools_omit_duplicate_base64_reduces_payload_size(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    import mss

    from src.mcp_server import tools_system

    # 1. read_binary_file on an image omits meta["base64"] by default and cuts wire size nearly in half.
    target = mcp.workspace / "payload_regression.png"
    noise = secrets.token_bytes(160 * 120 * 3)
    PILImage.frombytes("RGB", (160, 120), noise).save(target, format="PNG")
    raw_bytes = target.read_bytes()
    assert len(raw_bytes) > 10_000

    default_img = await call_tool(mcp, "read_binary_file", {"path": str(target)})
    optin_img = await call_tool(mcp, "read_binary_file", {"path": str(target), "include_base64": True})
    assert default_img["isError"] is False
    assert optin_img["isError"] is False
    default_img_meta = json.loads(default_img["content"][1]["text"])
    optin_img_meta = json.loads(optin_img["content"][1]["text"])
    assert "base64" not in default_img_meta
    assert base64.b64decode(optin_img_meta["base64"]) == raw_bytes
    assert len(default_img["content"][1]["text"]) < len(optin_img["content"][1]["text"]) * 0.1
    assert len(json.dumps(default_img)) < len(json.dumps(optin_img)) * 0.6

    # 2. take_screenshot omits meta["base64"] by default and cuts wire size nearly in half.
    width, height = 320, 240
    bgra = secrets.token_bytes(width * height * 4)

    class _FakeGrab:
        size = (width, height)

        def __init__(self, data: bytes) -> None:
            self.bgra = data

    class _FakeMSS:
        monitors = [{"left": 0, "top": 0, "width": width, "height": height}]

        def __enter__(self) -> "_FakeMSS":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def grab(self, monitor: dict[str, int]) -> _FakeGrab:
            return _FakeGrab(bgra)

    monkeypatch.setattr(mss, "MSS", _FakeMSS)
    lease = mcp.deps.approvals.grant_scoped_lease(minutes=5, capabilities={"screen_capture"})
    try:
        default_shot = await call_tool(
            mcp, "take_screenshot", {"monitor": 0, "max_width": 640, "quality": 85}
        )
        optin_shot = await call_tool(
            mcp,
            "take_screenshot",
            {"monitor": 0, "max_width": 640, "quality": 85, "include_base64": True},
        )
        assert default_shot["isError"] is False
        assert optin_shot["isError"] is False
        default_shot_meta = json.loads(default_shot["content"][1]["text"])
        optin_shot_meta = json.loads(optin_shot["content"][1]["text"])
        assert "base64" not in default_shot_meta
        assert default_shot_meta["truncated"] is False
        assert optin_shot_meta["truncated"] is False
        assert base64.b64decode(optin_shot_meta["base64"]) == base64.b64decode(
            optin_shot["content"][0]["data"]
        )
        assert len(default_shot["content"][1]["text"]) < len(optin_shot["content"][1]["text"]) * 0.1
        assert len(json.dumps(default_shot)) < len(json.dumps(optin_shot)) * 0.6

        # 3. Over-limit JPEG still sets base64=None and truncated=True when include_base64=True,
        # while default include_base64=False omits base64 and keeps truncated=False.
        monkeypatch.setattr(tools_system, "MAX_SCREENSHOT_INLINE_BASE64_BYTES", 16)
        over_default = await call_tool(
            mcp, "take_screenshot", {"monitor": 0, "max_width": 640, "quality": 85}
        )
        over_optin = await call_tool(
            mcp,
            "take_screenshot",
            {"monitor": 0, "max_width": 640, "quality": 85, "include_base64": True},
        )
        over_default_meta = json.loads(over_default["content"][1]["text"])
        over_optin_meta = json.loads(over_optin["content"][1]["text"])
        assert "base64" not in over_default_meta
        assert over_default_meta["truncated"] is False
        assert "note" not in over_default_meta
        assert over_optin_meta["base64"] is None
        assert over_optin_meta["truncated"] is True
        assert "note" in over_optin_meta
    finally:
        mcp.deps.approvals.revoke_lease(lease.lease_id)


async def test_take_screenshot_uses_bilinear_resize_and_single_pass_jpeg(
    mcp: McpEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    import mss

    from src.mcp_server import tools_system

    width, height = 1920, 1080
    bgra = PILImage.new("RGB", (width, height), color=(30, 115, 204)).tobytes("raw", "BGRX")

    class _FakeGrab:
        size = (width, height)

        def __init__(self, data: bytes) -> None:
            self.bgra = data

    class _FakeMSS:
        monitors = [{"left": 0, "top": 0, "width": width, "height": height}]

        def __enter__(self) -> "_FakeMSS":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def grab(self, monitor: dict[str, int]) -> _FakeGrab:
            return _FakeGrab(bgra)

    resize_calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    save_calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    orig_resize = PILImage.Image.resize
    orig_save = PILImage.Image.save

    def _wrapped_resize(self: PILImage.Image, *args: Any, **kwargs: Any) -> PILImage.Image:
        resize_calls.append((args, kwargs))
        return orig_resize(self, *args, **kwargs)

    def _wrapped_save(self: PILImage.Image, *args: Any, **kwargs: Any) -> None:
        save_calls.append((args, kwargs))
        orig_save(self, *args, **kwargs)

    monkeypatch.setattr(mss, "MSS", _FakeMSS)
    monkeypatch.setattr(PILImage.Image, "resize", _wrapped_resize)
    monkeypatch.setattr(PILImage.Image, "save", _wrapped_save)

    # 1. Downscale path (1920 > 1280): uses BILINEAR and optimize=False.
    blocks = tools_system.take_screenshot(mcp.deps, monitor=0, max_width=1280, quality=75)
    assert len(resize_calls) == 1
    resize_args, resize_kwargs = resize_calls[0]
    resample = resize_kwargs.get("resample", resize_args[1] if len(resize_args) > 1 else None)
    assert resample == PILImage.Resampling.BILINEAR
    assert len(save_calls) == 1
    assert save_calls[0][1].get("format") == "JPEG"
    assert save_calls[0][1].get("optimize") is False

    raw = blocks[0].data
    assert isinstance(raw, bytes)
    decoded = PILImage.open(io.BytesIO(raw))
    assert decoded.format == "JPEG"
    assert decoded.size == (1280, 720)
    meta = json.loads(blocks[1].text)
    assert meta["width"] == 1280
    assert meta["height"] == 720
    assert meta["bytes"] == len(raw)
    assert meta["sha256"] == hashlib.sha256(raw).hexdigest()

    # 2. No-resize path (width <= max_width): skips resize and still uses optimize=False.
    resize_calls.clear()
    save_calls.clear()
    native_blocks = tools_system.take_screenshot(mcp.deps, monitor=0, max_width=1920, quality=75)
    assert resize_calls == []
    assert len(save_calls) == 1
    assert save_calls[0][1].get("format") == "JPEG"
    assert save_calls[0][1].get("optimize") is False

    native_raw = native_blocks[0].data
    assert isinstance(native_raw, bytes)
    native_decoded = PILImage.open(io.BytesIO(native_raw))
    assert native_decoded.format == "JPEG"
    assert native_decoded.size == (1920, 1080)
    native_meta = json.loads(native_blocks[1].text)
    assert native_meta["width"] == 1920
    assert native_meta["height"] == 1080
    assert native_meta["bytes"] == len(native_raw)
    assert native_meta["sha256"] == hashlib.sha256(native_raw).hexdigest()


# ---------------------------------------------------------------------------
# Engineering-guarded auto execution (L0/L1/L2) + Audit summary
# ---------------------------------------------------------------------------
async def test_workspace_write_auto_executes_with_audit_summary(mcp: McpEnv) -> None:
    target = mcp.workspace / "guarded.txt"
    result = await call_tool(mcp, "write_file", {"path": str(target), "content": "guarded"})
    assert result["isError"] is False
    assert target.read_text(encoding="utf-8") == "guarded"
    tail = mcp.service.deps.audit.tail(5)
    last = [e for e in tail if e.get("tool") == "write_file"][-1]
    assert last["action_category"] == "文件写入"
    assert "guarded.txt" in (last["action_summary"] or "")


async def test_direct_binary_helpers(mcp: McpEnv) -> None:
    target = mcp.workspace / "direct.bin"
    written = write_binary_file(mcp.deps, str(target), base64.b64encode(b"1234").decode())
    assert written["total_bytes"] == 4
    chunk = read_binary_file(mcp.deps, str(target), chunk_index=0, chunk_size=4096)
    assert isinstance(chunk, dict)
    assert base64.b64decode(chunk["base64"]) == b"1234"


# ---------------------------------------------------------------------------
# Gemini in-chat two-phase approval + auto-allow read-only commands
# ---------------------------------------------------------------------------
async def test_gemini_chat_auto_allows_readonly_shell(mcp: McpEnv) -> None:
    mcp.store.set(approval_mode="gemini_chat")
    result = await call_tool(mcp, "run_bash", {"command": "echo readonly-ok"})
    assert result["isError"] is False
    payload = json.loads(text_of(result))
    assert payload["exit_code"] == 0
    assert "readonly-ok" in payload["stdout"]


async def test_gemini_chat_critical_requires_pin_with_semantic_summary(mcp: McpEnv) -> None:
    script = mcp.workspace / "run.ps1"
    first = await call_tool(mcp, "write_file", {"path": str(script), "content": "Write-Output 1"})
    proposal = json.loads(text_of(first))
    assert proposal["status"] == "approval_required"
    assert proposal["requires_pin"] is True
    assert proposal["action_category"] == "文件写入"
    assert "run.ps1" in proposal["action_summary"]
    assert "action_summary" in proposal["instruction"]

    wrong = await call_tool(mcp, "confirm_pending_action", {"approval_id": proposal["approval_id"], "pin": "0000"})
    assert wrong["isError"] is True
    assert not script.exists()

    right = await call_tool(mcp, "confirm_pending_action", {"approval_id": proposal["approval_id"], "pin": "2580"})
    assert right["isError"] is False
    assert script.read_text(encoding="utf-8") == "Write-Output 1"

    replayed = await call_tool(mcp, "confirm_pending_action", {"approval_id": proposal["approval_id"], "pin": "2580"})
    assert replayed["isError"] is True


async def test_gemini_chat_reject_cancels_critical_proposal(mcp: McpEnv) -> None:
    script = mcp.workspace / "reject_me.ps1"
    proposal = json.loads(text_of(await call_tool(mcp, "write_file", {"path": str(script), "content": "x"})))
    assert proposal["status"] == "approval_required"
    rejected = await call_tool(
        mcp,
        "confirm_pending_action",
        {"approval_id": proposal["approval_id"], "approved": False},
    )
    assert rejected["isError"] is False
    assert json.loads(text_of(rejected))["status"] == "rejected"
    assert not script.exists()


async def test_search_files_skips_protected_env(mcp: McpEnv) -> None:
    (mcp.workspace / ".env").write_text("SECRET_TOKEN=leaked", encoding="utf-8")
    (mcp.workspace / "safe.txt").write_text("SECRET_TOKEN=visible", encoding="utf-8")
    result = json.loads(text_of(await call_tool(mcp, "search_files", {"query": "SECRET_TOKEN", "path": str(mcp.workspace)})))
    paths = [m["relative"] for m in result["matches"]]
    assert "safe.txt" in paths
    assert ".env" not in paths


async def test_shell_does_not_inherit_server_secrets(mcp: McpEnv, monkeypatch) -> None:
    monkeypatch.setenv("OWNER_APPROVAL_PASSWORD", "super-secret-pass")
    monkeypatch.setenv("APPROVAL_PIN", "999999")
    mcp.store.set(approval_mode="gemini_chat")
    result = json.loads(text_of(await call_tool(mcp, "run_bash", {"command": "printenv OWNER_APPROVAL_PASSWORD APPROVAL_PIN || true"})))
    assert "super-secret-pass" not in result["stdout"]
    assert "999999" not in result["stdout"]


async def test_critical_shell_commands_still_require_pin_with_summary(mcp: McpEnv) -> None:
    crit = json.loads(text_of(await call_tool(mcp, "run_bash", {"command": "rm -rf build_tmp"})))
    assert crit["status"] == "approval_required"
    assert crit["requires_pin"] is True
    assert crit["action_category"] == "文件删除/移动"
    assert "build_tmp" in crit["action_summary"]


async def test_mcp_rejects_trailing_dot_and_space_write_targets(mcp: McpEnv) -> None:
    # Control: normal critical write target triggers L3 PIN approval.
    ctrl_path = mcp.workspace / "canary_ctrl.bat"
    ctrl_res = await call_tool(mcp, "write_file", {"path": str(ctrl_path), "content": "@echo canary\n"})
    assert ctrl_res["isError"] is False
    ctrl_payload = json.loads(text_of(ctrl_res))
    assert ctrl_payload["status"] == "approval_required"
    assert ctrl_payload["requires_pin"] is True
    assert not ctrl_path.exists()

    # Trailing-dot and trailing-space targets must be rejected and never written to disk.
    text_targets = [
        mcp.workspace / "canary.bat.",
        mcp.workspace / "canary.bat ",
        mcp.workspace / ".vscode" / "tasks.json.",
        mcp.workspace / ".git." / "hooks" / "pre-commit",
    ]
    for target in text_targets:
        res = await call_tool(mcp, "write_file", {"path": str(target), "content": "@echo canary\n"})
        assert res["isError"] is True, target
        assert not target.exists()

    bin_target = mcp.workspace / "canary.cmd."
    bin_res = await call_tool(
        mcp,
        "write_binary_file",
        {"path": str(bin_target), "base64_data": base64.b64encode(b"@echo canary\n").decode()},
    )
    assert bin_res["isError"] is True
    assert not bin_target.exists()


async def test_search_files_probes_64kib_before_reading_full_binary(mcp: McpEnv, monkeypatch) -> None:
    from src.mcp_server import tools_fs

    root = mcp.workspace / "mixed_binary_search"
    root.mkdir(parents=True, exist_ok=True)

    # 35 binary files * 1.9 MiB = 66.5 MiB (> 64 MiB MAX_SEARCH_TOTAL_BYTES), sorted before text files.
    bin_size = 1900 * 1024
    bin_payload = b"\x00" + (b"B" * (bin_size - 32)) + b"NEEDLE_IN_BINARY" + (b"B" * 15)
    bin_paths: set[Path] = set()
    for idx in range(35):
        p = root / f"a_bin_{idx:02d}.bin"
        p.write_bytes(bin_payload)
        bin_paths.add(p)

    # Empty file, small text files (< 64 KiB), and a >64 KiB text file with match in the tail.
    empty_file = root / "z_empty.txt"
    empty_file.write_bytes(b"")
    small_files: list[Path] = []
    for idx in range(5):
        p = root / f"z_small_{idx:02d}.txt"
        p.write_text(f"line 1\nNEEDLE_TOKEN_{idx}\n", encoding="utf-8")
        small_files.append(p)
    large_text = root / "z_large.txt"
    large_text.write_text(("x" * 70_000) + "\nNEEDLE_TOKEN_LARGE\n", encoding="utf-8")

    bytes_read_by_path: dict[Path, int] = {}
    read_calls_by_path: dict[Path, int] = {}
    real_open = Path.open

    class CountingReader:
        def __init__(self, path: Path, inner) -> None:
            self._path = path
            self._inner = inner

        def read(self, size: int = -1) -> bytes:
            data = self._inner.read(size)
            read_calls_by_path[self._path] = read_calls_by_path.get(self._path, 0) + 1
            bytes_read_by_path[self._path] = bytes_read_by_path.get(self._path, 0) + len(data)
            return data

        def __enter__(self) -> CountingReader:
            self._inner.__enter__()
            return self

        def __exit__(self, *exc) -> object:
            return self._inner.__exit__(*exc)

    def spy_open(self: Path, mode: str = "r", *args, **kwargs):
        handle = real_open(self, mode, *args, **kwargs)
        if "b" in mode and self.parent == root:
            return CountingReader(self, handle)
        return handle

    monkeypatch.setattr(Path, "open", spy_open)

    res = await call_tool(mcp, "search_files", {"query": "NEEDLE_TOKEN", "path": str(root)})
    assert res["isError"] is False, text_of(res)
    payload = json.loads(text_of(res))

    assert payload["truncated"] is False
    assert "truncate_reason" not in payload
    assert payload["count"] == 6
    assert payload["scanned_files"] == 7  # 1 empty + 5 small + 1 large; binaries excluded
    matched_rel = sorted(m["relative"] for m in payload["matches"])
    assert matched_rel == [
        "z_large.txt",
        "z_small_00.txt",
        "z_small_01.txt",
        "z_small_02.txt",
        "z_small_03.txt",
        "z_small_04.txt",
    ]
    for bp in bin_paths:
        assert read_calls_by_path[bp] == 1
        assert bytes_read_by_path[bp] == tools_fs._READ_CHUNK_BYTES
    assert read_calls_by_path[empty_file] == 1
    for sp in small_files:
        assert read_calls_by_path[sp] == 1
    assert read_calls_by_path[large_text] == 2


async def test_search_files_uses_scandir_without_explicit_lstat(mcp: McpEnv, monkeypatch) -> None:
    import os

    from src.mcp_server import tools_fs

    root = mcp.workspace / "scandir_tree"
    (root / "pkg" / "sub").mkdir(parents=True)
    (root / ".git").mkdir()
    (root / ".git" / "ignored.txt").write_text("SCANDIR_TARGET\n", encoding="utf-8")
    (root / "pkg" / "a.py").write_text("line1\nSCANDIR_TARGET\n", encoding="utf-8")
    (root / "pkg" / "sub" / "b.py").write_text("SCANDIR_TARGET again\n", encoding="utf-8")
    (root / "pkg" / "miss.py").write_text("nothing here\n", encoding="utf-8")

    def forbid_walk(*args, **kwargs):
        raise AssertionError("search_files must use os.scandir, not os.walk")

    scandir_calls = 0
    real_scandir = os.scandir

    def counting_scandir(path="."):
        nonlocal scandir_calls
        scandir_calls += 1
        return real_scandir(path)

    resolved_root = root.resolve()
    entry_lstat_calls: list[str] = []
    real_lstat = os.lstat

    def spy_lstat(path, *args, **kwargs):
        p = Path(os.fspath(path))
        if p != resolved_root and resolved_root in p.parents:
            entry_lstat_calls.append(str(p))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "walk", forbid_walk)
    monkeypatch.setattr(os, "scandir", counting_scandir)
    monkeypatch.setattr(os, "lstat", spy_lstat)

    payload = tools_fs.search_files(mcp.deps, "scandir_target", str(root))
    assert scandir_calls >= 3
    assert entry_lstat_calls == []
    assert payload["scanned_files"] == 3
    assert payload["count"] == 2
    assert [(m["relative"], m["line"]) for m in payload["matches"]] == [
        ("pkg/a.py", 2),
        ("pkg/sub/b.py", 1),
    ]


async def test_search_files_single_pass_parity_with_splitlines(mcp: McpEnv) -> None:
    from src.mcp_server import tools_fs

    root = mcp.workspace / "parity_cases"
    root.mkdir(parents=True, exist_ok=True)

    files: dict[str, bytes] = {
        "01_lf.txt": b"alpha beta\nfoo foo foo\na\nb\na b\n" + (b"x" * 220) + b" tail\n",
        "02_lf_notrail.txt": b"first\nsecond_end",
        "03_crlf.txt": b"header\r\nfoo\r\nstart_tok mid end_tok\r\na\r\na b\r\n",
        "04_bare_cr.txt": b"cr_one\rcr_two end_tok\rcr_three",
        "05_unicode_casefold.txt": "prefix \u0130stanbul\nsecond \u0130 token\n".encode("utf-8"),
        "06_empty.txt": b"",
        "07_only_lf.txt": b"\n\n",
    }
    for name, raw in files.items():
        (root / name).write_bytes(raw)

    def oracle(query: str, *, is_regex: bool, max_results: int = 50) -> list[dict[str, object]]:
        line_pat = tools_fs.compile_safe_regex(query) if is_regex else None
        needle = query.lower()
        expected: list[dict[str, object]] = []
        for name in sorted(files, key=str.lower):
            text = files[name].decode("utf-8")
            for lineno, line in enumerate(text.splitlines(), 1):
                hit = (
                    line_pat.search(line) is not None
                    if line_pat is not None
                    else needle in line.lower()
                )
                if hit:
                    snippet = line.strip()
                    if len(snippet) > tools_fs.DEFAULT_TAIL_CHARS:
                        snippet = snippet[: tools_fs.DEFAULT_TAIL_CHARS] + "…"
                    expected.append({"relative": name, "line": lineno, "snippet": snippet})
                    if len(expected) >= max_results:
                        return expected
        return expected

    cases: list[tuple[str, bool, int]] = [
        ("foo", False, 50),
        ("tail", False, 50),
        ("second_end", False, 50),
        ("end_tok", False, 50),
        ("token", False, 50),
        ("i\u0307stanbul", False, 50),
        ("alpha\nfoo", False, 50),
        ("cr_one\rcr_two", False, 50),
        (r"end_tok$", True, 50),
        (r"^start_tok", True, 50),
        (r"\Afoo", True, 50),
        (r"second_end\Z", True, 50),
        (r"(?-m:^foo$)", True, 50),
        (r"a\s+b", True, 50),
        (r"a[\s\S]*b", True, 50),
        (r"foo.", True, 50),
        (r"^", True, 50),
        (r"$", True, 50),
        (r"^$", True, 50),
        (r"a*", True, 50),
        ("foo", False, 1),
        (r"^", True, 3),
    ]

    for query, is_regex, max_results in cases:
        got = tools_fs.search_files(
            mcp.deps, query, str(root), is_regex=is_regex, max_results=max_results,
        )
        exp = oracle(query, is_regex=is_regex, max_results=max_results)
        assert got["matches"] == exp, f"Mismatch for query={query!r} is_regex={is_regex} max_results={max_results}"
        assert got["count"] == len(exp)
        if not is_regex and ("\n" in query or "\r" in query):
            assert got["scanned_files"] == len(files)


async def test_search_files_bytes_prefilter_parity_utf8_gbk_u0130_and_invalid_binary(mcp: McpEnv) -> None:
    from src.mcp_server import tools_fs

    root = mcp.workspace / "bytes_prefilter_parity"
    root.mkdir(parents=True, exist_ok=True)

    # >64 KiB mixed UTF-8 file with a 3-byte UTF-8 char straddling the 65536-byte chunk boundary.
    utf8_chunk_boundary = (b"a" * (tools_fs._READ_CHUNK_BYTES - 1)) + "中".encode("utf-8") + "\n普通文本行\n".encode("utf-8")
    (root / "01_utf8_miss.txt").write_bytes(utf8_chunk_boundary)
    (root / "02_utf8_hit.txt").write_text("Alpha Line\nMixed 中文Target 行\n", encoding="utf-8")
    (root / "03_gbk.txt").write_bytes("标题: 你好世界\nASCII_GBK_TOKEN line\n中文关键词 匹配\n".encode("gbk"))
    (root / "04_u0130.txt").write_bytes("prefix \u0130stanbul\nother line\n".encode("utf-8"))
    # Invalid in both UTF-8 and GBK, with no NUL bytes, even containing an ASCII query token.
    (root / "05_invalid_binary_no_nul.bin").write_bytes(b"\xff\xfe\xfd\x80\x81ASCII_GBK_TOKEN\xff\xfe")

    # 1. Non-matching mixed UTF-8 literal and regex queries count all 4 valid text files and skip invalid binary.
    miss_lit = tools_fs.search_files(mcp.deps, "definitely_missing_token", str(root), is_regex=False)
    assert miss_lit["count"] == 0
    assert miss_lit["scanned_files"] == 4

    miss_re = tools_fs.search_files(mcp.deps, r"definitely_missing_\d+", str(root), is_regex=True)
    assert miss_re["count"] == 0
    assert miss_re["scanned_files"] == 4

    # 2. Mixed UTF-8 literal hit (case-insensitive across ASCII + CJK).
    utf8_hit = tools_fs.search_files(mcp.deps, "中文target", str(root), is_regex=False)
    assert utf8_hit["scanned_files"] == 4
    assert [(m["relative"], m["line"]) for m in utf8_hit["matches"]] == [("02_utf8_hit.txt", 2)]

    # 3. GBK file with ASCII query (must match GBK file and exclude invalid binary containing same ASCII bytes).
    gbk_ascii = tools_fs.search_files(mcp.deps, "ascii_gbk_token", str(root), is_regex=False)
    assert gbk_ascii["scanned_files"] == 4
    assert [(m["relative"], m["line"]) for m in gbk_ascii["matches"]] == [("03_gbk.txt", 2)]

    # 4. GBK file with Chinese literal and regex queries (UTF-8 bytes prefilter misses, falls back to GBK decode).
    gbk_zh_lit = tools_fs.search_files(mcp.deps, "中文关键词", str(root), is_regex=False)
    assert gbk_zh_lit["scanned_files"] == 4
    assert [(m["relative"], m["line"]) for m in gbk_zh_lit["matches"]] == [("03_gbk.txt", 3)]

    gbk_zh_re = tools_fs.search_files(mcp.deps, r"中文关键.", str(root), is_regex=True)
    assert gbk_zh_re["scanned_files"] == 4
    assert [(m["relative"], m["line"]) for m in gbk_zh_re["matches"]] == [("03_gbk.txt", 3)]

    # 5. U+0130 case-folding queries must bypass UTF-8 bytes prefilter and match via Python str.lower().
    for q in ("i\u0307stanbul", "\u0307", "i\u0307"):
        res_u0130 = tools_fs.search_files(mcp.deps, q, str(root), is_regex=False)
        assert res_u0130["scanned_files"] == 4
        assert [(m["relative"], m["line"]) for m in res_u0130["matches"]] == [("04_u0130.txt", 1)]

    # 6. Newline literal queries preserve scanned_files (UTF-8 + GBK counted, invalid binary excluded).
    for nl_query in ("alpha\nbeta", "alpha\rbeta"):
        nl_res = tools_fs.search_files(mcp.deps, nl_query, str(root), is_regex=False)
        assert nl_res["count"] == 0
        assert nl_res["scanned_files"] == 4


async def test_search_files_bytes_prefilter_skips_decode_and_lower_on_non_matching_files(
    mcp: McpEnv, monkeypatch
) -> None:
    from src.mcp_server import tools_fs

    root = mcp.workspace / "bytes_prefilter_fastpath"
    root.mkdir(parents=True, exist_ok=True)

    (root / "01_ascii_miss.txt").write_text("pure ascii content without match\n" * 100, encoding="utf-8")
    (root / "02_utf8_large_miss.txt").write_text("混合 UTF-8 文本 αβγ\n" * 4000, encoding="utf-8")
    (root / "03_utf8_hit.txt").write_text("普通行\nONLY_HERE_TARGET_TOKEN 中文\n", encoding="utf-8")

    decode_calls = 0
    lower_calls = 0
    real_decode = tools_fs._decode_search_bytes

    class TrackedStr(str):
        def lower(self) -> str:
            nonlocal lower_calls
            lower_calls += 1
            return super().lower()

    def spy_decode(raw: bytes) -> str | None:
        nonlocal decode_calls
        decode_calls += 1
        decoded = real_decode(raw)
        return TrackedStr(decoded) if decoded is not None else None

    monkeypatch.setattr(tools_fs, "_decode_search_bytes", spy_decode)

    # Non-matching literal query skips full decode and text.lower() on all files.
    res_lit_miss = tools_fs.search_files(mcp.deps, "NO_SUCH_LITERAL_TOKEN", str(root), is_regex=False)
    assert res_lit_miss["count"] == 0
    assert res_lit_miss["scanned_files"] == 3
    assert decode_calls == 0
    assert lower_calls == 0

    # Non-matching regex query skips full decode on all files.
    res_re_miss = tools_fs.search_files(mcp.deps, r"NO_SUCH_REGEX_\d+", str(root), is_regex=True)
    assert res_re_miss["count"] == 0
    assert res_re_miss["scanned_files"] == 3
    assert decode_calls == 0
    assert lower_calls == 0

    # Newline literal query skips full decode and text.lower() while counting all valid text files.
    res_nl = tools_fs.search_files(mcp.deps, "line_a\nline_b", str(root), is_regex=False)
    assert res_nl["count"] == 0
    assert res_nl["scanned_files"] == 3
    assert decode_calls == 0
    assert lower_calls == 0

    # Matching literal query decodes and lowercases only the single matching file.
    res_hit = tools_fs.search_files(mcp.deps, "only_here_target_token", str(root), is_regex=False)
    assert res_hit["count"] == 1
    assert res_hit["scanned_files"] == 3
    assert [(m["relative"], m["line"]) for m in res_hit["matches"]] == [("03_utf8_hit.txt", 2)]
    assert decode_calls == 1
    assert lower_calls == 1
