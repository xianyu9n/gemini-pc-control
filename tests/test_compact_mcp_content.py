"""Unit and regression tests for compact MCP TextContent responses."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
from typing import Any, AsyncIterator, get_type_hints
from unittest.mock import patch

import httpx
import pytest
from mcp.server.mcpserver import Audio, Image
from mcp.types import TextContent
from PIL import Image as PILImage

from src.config import Settings, StateStore
from src.main_server import DualPortServer
from src.mcp_server.common import compact_json_text, compact_tool_result
from src.mcp_server.server import MCPService, build_service


def _assert_compact_json_text(text: str) -> Any:
    """Assert *text* is valid UTF-8 JSON with compact separators and no indentation."""
    parsed = json.loads(text)
    expected = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
    assert text == expected
    return parsed


def _mint_access_token(service: MCPService, settings: Settings) -> str:
    store = service.oauth_store
    code = store.issue_authorization_code(
        client_id="pytest-compact-client",
        scopes=["mcp"],
        code_challenge="unused-challenge",
        redirect_uri=settings.public_base_url + "/callback",
        redirect_uri_provided_explicitly=True,
        resource=settings.resource_url,
        subject="owner",
    )
    loaded = store.load_authorization_code("pytest-compact-client", code)
    assert loaded is not None
    tokens = store.exchange_authorization_code(loaded)
    return tokens.access_token


def _decode_rpc(response: httpx.Response) -> dict[str, Any]:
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
        raise AssertionError("No JSON-RPC payload in SSE response: " + response.text[:300])
    return response.json()


class _CompactMcpEnv:
    def __init__(
        self,
        settings: Settings,
        store: StateStore,
        service: MCPService,
        token: str,
        client: httpx.AsyncClient,
    ) -> None:
        self.settings = settings
        self.store = store
        self.service = service
        self.token = token
        self.client = client

    @property
    def workspace(self) -> Path:
        return Path(self.settings.default_workspaces[0])

    async def rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        resp = await self.client.post(
            "/mcp",
            headers={
                "Authorization": "Bearer " + self.token,
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
                "MCP-Protocol-Version": "2025-06-18",
            },
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
        )
        assert resp.status_code == 200, resp.text[:400]
        return _decode_rpc(resp)

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = await self.rpc("tools/call", {"name": name, "arguments": arguments or {}})
        return payload["result"]


@pytest.fixture
async def compact_mcp(settings: Settings, store: StateStore) -> AsyncIterator[_CompactMcpEnv]:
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
    token = _mint_access_token(service, settings)
    async with httpx.AsyncClient(base_url=settings.public_base_url, timeout=60.0, trust_env=False) as client:
        yield _CompactMcpEnv(settings, store, service, token, client)
    await service.deps.tasks.stop_all()
    await server.stop()


# ---------------------------------------------------------------------------
# Unit tests for compact_json_text / compact_tool_result
# ---------------------------------------------------------------------------
def test_compact_json_text_serializes_utf8_compact_and_fallback_str() -> None:
    sample_path = Path("workspace/demo")
    payload = {"中文": "测试", "path": sample_path, "items": [1, 2, {"k": "v"}]}
    block = compact_json_text(payload)
    assert isinstance(block, TextContent)
    assert block.type == "text"
    assert "\n" not in block.text
    assert ": " not in block.text
    assert ", " not in block.text
    assert "中文" in block.text
    parsed = _assert_compact_json_text(block.text)
    assert parsed == {"中文": "测试", "path": str(sample_path), "items": [1, 2, {"k": "v"}]}


def test_compact_tool_result_passes_content_blocks_unchanged() -> None:
    text_block = TextContent(type="text", text='{"ok":true}')
    img = Image(data=b"\x89PNG", format="png")
    aud = Audio(data=b"RIFF", format="wav")
    block_list = [img, text_block]

    assert compact_tool_result(text_block) is text_block
    assert compact_tool_result(img) is img
    assert compact_tool_result(aud) is aud
    assert compact_tool_result(block_list) is block_list


def test_compact_tool_result_serializes_dicts_and_json_lists() -> None:
    dict_block = compact_tool_result({"a": 1, "b": [2, 3]})
    assert isinstance(dict_block, TextContent)
    assert dict_block.text == '{"a":1,"b":[2,3]}'

    list_block = compact_tool_result([{"x": 1}, {"y": 2}])
    assert isinstance(list_block, TextContent)
    assert list_block.text == '[{"x":1},{"y":2}]'


# ---------------------------------------------------------------------------
# Regression tests for tool registration & wire responses
# ---------------------------------------------------------------------------
async def test_registered_tools_have_no_raw_dict_wrappers_or_generic_output_schema(
    compact_mcp: _CompactMcpEnv,
) -> None:
    """Fail if any registered MCP tool wrapper returns a raw dict or advertises a generic outputSchema."""
    tools_resp = await compact_mcp.rpc("tools/list")
    tools = tools_resp["result"]["tools"]
    assert len(tools) == 21
    for tool in tools:
        assert "outputSchema" not in tool, f"Tool {tool['name']} unexpectedly advertised outputSchema"

    for name, registered in compact_mcp.service.server._tool_manager._tools.items():
        hints = get_type_hints(registered.fn)
        ret = hints.get("return")
        assert ret is not dict, f"Tool wrapper {name} still returns raw dict"
        assert getattr(ret, "__origin__", None) is not dict, f"Tool wrapper {name} still returns dict[...]"
        assert registered.output_schema is None, f"Tool {name} unexpectedly has output_schema"


async def test_mcp_tool_calls_return_compact_json_without_structured_content(
    compact_mcp: _CompactMcpEnv,
) -> None:
    sample = compact_mcp.workspace / "hello.txt"
    sample.write_text("alpha\nbeta\ngamma\n", encoding="utf-8")

    for tool_name, args in [
        ("list_directory", {"path": str(compact_mcp.workspace)}),
        ("read_file", {"path": str(sample)}),
        ("search_files", {"query": "beta", "path": str(compact_mcp.workspace)}),
        ("get_system_status", {}),
        ("get_task_status", {}),
        (
            "request_work_lease",
            {"workspace": str(compact_mcp.workspace), "capabilities": ["workspace_write"], "minutes": 10},
        ),
    ]:
        result = await compact_mcp.call_tool(tool_name, args)
        assert not result.get("isError"), f"{tool_name} returned error: {result}"
        assert "structuredContent" not in result, f"{tool_name} unexpectedly included structuredContent"
        content = result["content"]
        assert len(content) == 1
        assert content[0]["type"] == "text"
        _assert_compact_json_text(content[0]["text"])


async def test_previously_annotated_dict_any_tools_omit_structured_content(
    compact_mcp: _CompactMcpEnv,
) -> None:
    async def fake_sandbox(*_a: Any, **_kw: Any) -> dict[str, Any]:
        return {
            "exit_code": 0,
            "stdout": "x" * 1024,
            "stderr": "",
            "duration_ms": 5,
            "distro": "none",
            "timed_out": False,
        }

    with patch("src.mcp_server.tools_sandbox.run_linux_sandbox", side_effect=fake_sandbox):
        sandbox_res = await compact_mcp.call_tool("run_linux_sandbox", {"command": "echo hi"})
    assert "structuredContent" not in sandbox_res
    parsed_sandbox = _assert_compact_json_text(sandbox_res["content"][0]["text"])
    assert parsed_sandbox["exit_code"] == 0
    assert len(parsed_sandbox["stdout"]) == 1024

    async def fake_ro_script(*_a: Any, **_kw: Any) -> dict[str, Any]:
        return {"ok": True, "stdout": "ro", "result": {"files": 3}}

    with patch("src.mcp_server.tools_codemode.run_readonly_workspace_script", side_effect=fake_ro_script):
        ro_res = await compact_mcp.call_tool(
            "run_readonly_workspace_script",
            {"workspace_root": str(compact_mcp.workspace), "intent_summary": "test", "script": "print(1)"},
        )
    assert "structuredContent" not in ro_res
    assert _assert_compact_json_text(ro_res["content"][0]["text"])["ok"] is True

    async def fake_rw_script(*_a: Any, **_kw: Any) -> dict[str, Any]:
        return {"status": "approval_required", "approval_id": "apr_test"}

    with patch("src.mcp_server.tools_codemode.run_workspace_script", side_effect=fake_rw_script):
        rw_res = await compact_mcp.call_tool(
            "run_workspace_script",
            {
                "workspace_root": str(compact_mcp.workspace),
                "access_mode": "read_write",
                "intent_summary": "test",
                "script": "print(1)",
            },
        )
    assert "structuredContent" not in rw_res
    assert _assert_compact_json_text(rw_res["content"][0]["text"])["status"] == "approval_required"


async def test_image_and_polymorphic_tools_return_compact_json(
    compact_mcp: _CompactMcpEnv,
) -> None:
    # 1. Non-image binary file returns compact TextContent
    bin_file = compact_mcp.workspace / "chunk.bin"
    bin_file.write_bytes(b"\x00\x01\x02\x03\x04")
    bin_res = await compact_mcp.call_tool("read_binary_file", {"path": str(bin_file)})
    assert "structuredContent" not in bin_res
    assert len(bin_res["content"]) == 1
    parsed_bin = _assert_compact_json_text(bin_res["content"][0]["text"])
    assert base64.b64decode(parsed_bin["base64"]) == b"\x00\x01\x02\x03\x04"

    # 2. Image binary file returns [ImageContent, compact TextContent]
    img_buf = io.BytesIO()
    PILImage.new("RGB", (4, 4), color=(10, 20, 30)).save(img_buf, format="PNG")
    img_file = compact_mcp.workspace / "tiny.png"
    img_file.write_bytes(img_buf.getvalue())
    img_res = await compact_mcp.call_tool("read_binary_file", {"path": str(img_file)})
    assert "structuredContent" not in img_res
    assert len(img_res["content"]) == 2
    assert img_res["content"][0]["type"] == "image"
    assert img_res["content"][1]["type"] == "text"
    parsed_meta = _assert_compact_json_text(img_res["content"][1]["text"])
    assert parsed_meta["mime_type"] == "image/png"

    # 3. take_screenshot pending proposal (dict path) returns compact TextContent
    shot_proposal = await compact_mcp.call_tool("take_screenshot", {})
    assert "structuredContent" not in shot_proposal
    parsed_prop = _assert_compact_json_text(shot_proposal["content"][0]["text"])
    assert parsed_prop["status"] == "approval_required"
    approval_id = parsed_prop["approval_id"]

    # 4. confirm_pending_action reject (dict path) returns compact TextContent
    reject_res = await compact_mcp.call_tool(
        "confirm_pending_action",
        {"approval_id": approval_id, "approved": False},
    )
    assert "structuredContent" not in reject_res
    parsed_reject = _assert_compact_json_text(reject_res["content"][0]["text"])
    assert parsed_reject["status"] == "rejected"
