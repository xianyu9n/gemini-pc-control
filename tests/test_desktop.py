"""Milestone 5 acceptance: panel API, SSE, tunnel control, single-instance focus."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
import pytest

from src.config import Settings, StateStore
from src.desktop.ui_routes import build_admin_routes
from src.main_desktop import focus_existing_instance
from src.main_server import DualPortServer
from src.mcp_server.server import MCPService, build_service
from src.mcp_server.tools_shell import start_background_task
from src.tunnel.base import CliResult, TunnelController, TunnelProvider, TunnelState
from src.tunnel.ngrok import NgrokTunnel
from src.tunnel.tailscale import TailscaleTunnel


class FakeTunnel(TunnelProvider):
    name = "fake"

    async def start(self) -> TunnelState:
        return self._set("online", "fake tunnel online")

    async def stop(self) -> TunnelState:
        return self._set("offline", "fake tunnel offline")


class DesktopEnv:
    def __init__(self, settings: Settings, store: StateStore, service: MCPService,
                 tunnel: TunnelController, focus_calls: list[int],
                 public: httpx.AsyncClient, admin: httpx.AsyncClient, token: str) -> None:
        self.settings = settings
        self.store = store
        self.service = service
        self.tunnel = tunnel
        self.focus_calls = focus_calls
        self.public = public
        self.admin = admin
        self.token = token
        self.workspace = Path(settings.default_workspaces[0])

    @property
    def deps(self) -> Any:
        return self.service.deps

    def admin_url(self) -> str:
        return "http://127.0.0.1:" + str(self.settings.admin_port)


def mint_token(service: MCPService, settings: Settings) -> str:
    store = service.oauth_store
    code = store.issue_authorization_code(
        "pytest-desktop", ["mcp"], "chal", settings.public_base_url + "/cb", True,
        settings.resource_url, subject="owner",
    )
    loaded = store.load_authorization_code("pytest-desktop", code)
    tokens = store.exchange_authorization_code(loaded)
    return tokens.access_token


@pytest.fixture
async def desktop(settings: Settings, store: StateStore) -> AsyncIterator[DesktopEnv]:
    store.set(approval_mode="auto")
    service = build_service(settings, store)
    tunnel = TunnelController(FakeTunnel(settings), store)
    focus_calls: list[int] = []

    def focus() -> bool:
        focus_calls.append(1)
        return True

    routes = build_admin_routes(settings, store, service.deps, tunnel, service, focus=focus)
    server = DualPortServer.from_settings(
        settings,
        store,
        mcp_app=service.mcp_app,
        extra_public_routes=service.extra_routes,
        extra_admin_routes=routes,
        public_middleware=service.middleware,
    )
    await server.start()
    token = mint_token(service, settings)
    public = httpx.AsyncClient(base_url=settings.public_base_url, timeout=30.0, trust_env=False)
    admin = httpx.AsyncClient(
        base_url="http://127.0.0.1:" + str(settings.admin_port),
        headers={"X-Admin-Token": settings.admin_token_value},
        timeout=15.0,
        trust_env=False,
    )
    try:
        yield DesktopEnv(settings, store, service, tunnel, focus_calls, public, admin, token)
    finally:
        await public.aclose()
        await admin.aclose()
        await service.deps.tasks.stop_all()
        await server.stop()


async def call_tool(env: DesktopEnv, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    response = await env.public.post(
        "/mcp",
        headers={
            "Authorization": "Bearer " + env.token,
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "MCP-Protocol-Version": "2025-06-18",
        },
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
    )
    assert response.status_code == 200
    for line in response.text.splitlines():
        if line.startswith("data:"):
            try:
                payload = json.loads(line[5:].strip())
            except json.JSONDecodeError:
                continue
            if "result" in payload:
                return payload["result"]
    raise AssertionError("没有 JSON-RPC result: " + response.text[:400])


# ---------------------------------------------------------------------------
# Panel HTML + state API
# ---------------------------------------------------------------------------
async def test_panel_html_served(desktop: DesktopEnv) -> None:
    response = await desktop.admin.get("/ui")
    assert response.status_code == 200
    html = response.text
    assert "16 个工具开关" in html
    assert "急停" in html
    assert "审批" in html
    assert "approval-overlay" in html
    assert "EventSource" in html
    # A "none" tunnel must explain itself instead of pretending to start.
    assert "当前 TUNNEL_PROVIDER=none（本地模式）" in html


async def test_patch_state_hot_switch(desktop: DesktopEnv) -> None:
    response = await desktop.admin.patch("/api/state", json={"sandbox_mode": "full_disk"})
    assert response.status_code == 200
    assert response.json()["state"]["sandbox_mode"] == "full_disk"
    assert desktop.store.get("sandbox_mode") == "full_disk"

    bad = await desktop.admin.patch("/api/state", json={"sandbox_mode": "everything"})
    assert bad.status_code == 400

    unknown = await desktop.admin.patch("/api/state", json={"no_such_field": 1})
    assert unknown.status_code == 400

    switches = dict(desktop.store.get("tool_switches"))
    switches["read_file"] = False
    ok = await desktop.admin.patch("/api/state", json={"tool_switches": switches})
    assert ok.status_code == 200
    assert desktop.store.get("tool_switches")["read_file"] is False


async def test_emergency_stop_endpoint(desktop: DesktopEnv) -> None:
    response = await desktop.admin.post("/api/emergency-stop", json={"active": True})
    assert response.status_code == 200
    assert response.json()["emergency_stop"] is True
    assert desktop.store.get("emergency_stop") is True
    await desktop.admin.post("/api/emergency-stop", json={"active": False})
    assert desktop.store.get("emergency_stop") is False
    audit = await desktop.admin.get("/api/audit?limit=20")
    events = [entry.get("event") for entry in audit.json()["entries"]]
    assert "emergency_stop" in events


async def test_state_api_config_fields(desktop: DesktopEnv) -> None:
    payload = (await desktop.admin.get("/api/state")).json()
    assert payload["config"]["mcp_url"] == desktop.settings.mcp_url
    assert payload["config"]["tunnel_provider"] == "none"
    assert len(payload["tools"]) == 16


# ---------------------------------------------------------------------------
# Approval bridge
# ---------------------------------------------------------------------------
async def test_approval_through_panel_api(desktop: DesktopEnv) -> None:
    desktop.store.set(approval_mode="high_risk")
    target = desktop.workspace / "panel-approved.txt"
    task = asyncio.create_task(call_tool(desktop, "write_file", {"path": str(target), "content": "ok"}))
    approval_id = None
    for _ in range(60):
        listing = (await desktop.admin.get("/api/approvals")).json()["approvals"]
        if listing:
            approval_id = listing[0]["id"]
            assert listing[0]["tool"] == "write_file"
            break
        await asyncio.sleep(0.05)
    assert approval_id
    response = await desktop.admin.post("/api/approvals/" + approval_id, json={"approved": True})
    assert response.status_code == 200
    result = await asyncio.wait_for(task, 10)
    assert result["isError"] is False
    assert target.read_text(encoding="utf-8") == "ok"

    audit = (await desktop.admin.get("/api/audit?limit=50")).json()["entries"]
    approval_entries = [entry for entry in audit if entry.get("event") == "approval"]
    assert approval_entries and approval_entries[-1]["approval"] == "approved"


async def test_unknown_approval_returns_404(desktop: DesktopEnv) -> None:
    response = await desktop.admin.post("/api/approvals/not-real", json={"approved": True})
    assert response.status_code == 404


# ---------------------------------------------------------------------------
# Tasks / system / audit / clients
# ---------------------------------------------------------------------------
async def test_tasks_api(desktop: DesktopEnv) -> None:
    started = await start_background_task(desktop.deps, "sleep 30")
    task_id = started["task_id"]
    listing = (await desktop.admin.get("/api/tasks")).json()
    assert any(task["task_id"] == task_id for task in listing["tasks"])
    detail = (await desktop.admin.get("/api/tasks/" + task_id + "?tail_lines=10")).json()
    assert detail["status"] == "running"
    stopped = await desktop.admin.post("/api/tasks/" + task_id + "/stop")
    assert stopped.status_code == 200
    assert stopped.json()["status"] == "stopped"
    missing = await desktop.admin.get("/api/tasks/nope")
    assert missing.status_code == 404


async def test_system_audit_clients_endpoints(desktop: DesktopEnv) -> None:
    system = (await desktop.admin.get("/api/system")).json()
    assert system["cpu"]["percent"] >= 0
    assert system["memory"]["total_gb"] > 0
    audit = (await desktop.admin.get("/api/audit")).json()
    assert isinstance(audit["entries"], list)
    clients = (await desktop.admin.get("/api/clients")).json()
    assert isinstance(clients["clients"], list)


# ---------------------------------------------------------------------------
# Tunnel control (fake provider)
# ---------------------------------------------------------------------------
async def test_tunnel_control_api(desktop: DesktopEnv) -> None:
    initial = (await desktop.admin.get("/api/tunnel")).json()["tunnel"]
    assert initial["provider"] == "fake"
    started = await desktop.admin.post("/api/tunnel/start")
    assert started.status_code == 200
    assert started.json()["tunnel"]["status"] == "online"
    assert desktop.store.tunnel_status == "online"
    stopped = await desktop.admin.post("/api/tunnel/stop")
    assert stopped.status_code == 200
    assert stopped.json()["tunnel"]["status"] == "offline"
    assert desktop.store.tunnel_status == "offline"


async def test_focus_endpoint_invokes_callback(desktop: DesktopEnv) -> None:
    response = await desktop.admin.post("/api/focus")
    assert response.status_code == 200
    assert response.json()["ok"] is True
    assert desktop.focus_calls


async def test_focus_existing_instance_detects_running_server(desktop: DesktopEnv) -> None:
    assert await focus_existing_instance(desktop.settings) is True
    assert desktop.focus_calls


def test_focus_window_uses_win32_only(monkeypatch) -> None:
    """focus_window 由服务器线程调用，绝不能再碰 pywebview 的窗口对象。

    回归: window.on_top 走 winforms.set_on_top -> Form.TopMost，跨线程赋值
    会顶死 WinForms 消息循环，整机表现为「未响应」(AppHangB1)。
    """
    from src import main_desktop

    class ExplodingWindow:
        def __getattr__(self, name: str):  # pragma: no cover - must never run
            raise AssertionError("focus_window 跨线程调用了 pywebview: " + name)

    activated: list[int] = []
    monkeypatch.setattr(main_desktop, "find_app_window", lambda *a, **k: 4242)
    monkeypatch.setattr(main_desktop, "activate_window", lambda hwnd: activated.append(hwnd) or True)

    runtime = main_desktop.DesktopRuntime.__new__(main_desktop.DesktopRuntime)
    runtime.window = ExplodingWindow()
    assert runtime.focus_window() is True
    assert activated == [4242]


def test_focus_window_without_gui_is_noop(monkeypatch) -> None:
    from src import main_desktop

    runtime = main_desktop.DesktopRuntime.__new__(main_desktop.DesktopRuntime)
    runtime.window = None
    looked_up: list[int] = []
    monkeypatch.setattr(main_desktop, "find_app_window", lambda *a, **k: looked_up.append(1) or 1)
    assert runtime.focus_window() is False
    assert looked_up == []


# ---------------------------------------------------------------------------
# SSE
# ---------------------------------------------------------------------------
async def test_sse_stream_delivers_state_change(desktop: DesktopEnv) -> None:
    desktop.store.set(approval_mode="high_risk")
    got_state = asyncio.Event()
    ready = asyncio.Event()

    async with httpx.AsyncClient(
        base_url=desktop.admin_url(),
        headers={"X-Admin-Token": desktop.settings.admin_token_value},
        timeout=httpx.Timeout(10.0, read=10.0),
        trust_env=False,
    ) as stream_client:
        async with stream_client.stream("GET", "/api/events") as response:
            assert response.status_code == 200
            assert response.headers["content-type"].startswith("text/event-stream")

            async def reader() -> None:
                async for line in response.aiter_lines():
                    if line.strip() == "event: hello":
                        ready.set()
                    if line.strip() == "event: state":
                        got_state.set()
                        return

            task = asyncio.create_task(reader())
            try:
                await asyncio.wait_for(ready.wait(), 5)
                assert (await desktop.admin.patch("/api/state", json={"approval_mode": "auto"})).status_code == 200
                await asyncio.wait_for(got_state.wait(), 5)
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)


# ---------------------------------------------------------------------------
# Tailscale / ngrok providers
# ---------------------------------------------------------------------------
async def test_tailscale_start_stop_with_stubbed_cli(settings: Settings, monkeypatch) -> None:
    calls: list[list[str]] = []

    async def fake_run(args, timeout=30.0):
        calls.append(list(args))
        if "status" in args:
            return CliResult(
                code=0,
                stdout="# Funnel on:\nhttps://" + urlsplit_host(settings) + " (Funnel on)\n|-- / proxy http://127.0.0.1:" + str(settings.public_port),
            )
        return CliResult(code=0, stdout="Funnel started and running in the background.")

    monkeypatch.setattr("src.tunnel.tailscale.run_cli", fake_run)
    provider = TailscaleTunnel(settings)
    state = await provider.start()
    assert state.status == "online"
    assert any("--bg" in call for call in calls)
    stopped = await provider.stop()
    assert stopped.status == "offline"
    assert any("--https=443" in call for call in calls)


async def test_tailscale_error_path(settings: Settings, monkeypatch) -> None:
    async def fake_run(args, timeout=30.0):
        return CliResult(code=1, stderr="funnel is not enabled on your tailnet")

    monkeypatch.setattr("src.tunnel.tailscale.run_cli", fake_run)
    state = await TailscaleTunnel(settings).start()
    assert state.status == "error"
    assert "not enabled" in state.message


async def test_ngrok_reports_missing_binary(settings: Settings) -> None:
    # ngrok is not installed on this machine: the backup provider must fail clearly.
    state = await NgrokTunnel(settings).start()
    assert state.status == "error"
    assert "ngrok" in state.message.lower()


def urlsplit_host(settings: Settings) -> str:
    from urllib.parse import urlsplit

    return urlsplit(settings.public_base_url).netloc

async def test_sse_stream_delivers_approval_request(desktop: DesktopEnv) -> None:
    desktop.store.set(approval_mode="high_risk")
    target = desktop.workspace / "sse-approved.txt"
    ready = asyncio.Event()
    approval_event: asyncio.Future[dict] = asyncio.get_running_loop().create_future()
    task = asyncio.create_task(call_tool(desktop, "write_file", {"path": str(target), "content": "sse"}))

    async with httpx.AsyncClient(
        base_url=desktop.admin_url(),
        headers={"X-Admin-Token": desktop.settings.admin_token_value},
        timeout=httpx.Timeout(10.0, read=10.0),
        trust_env=False,
    ) as stream_client:
        async with stream_client.stream("GET", "/api/events") as response:
            async def reader() -> None:
                current_event = ""
                async for line in response.aiter_lines():
                    stripped = line.strip()
                    if stripped == "event: hello":
                        ready.set()
                    elif stripped.startswith("event: "):
                        current_event = stripped[7:]
                    elif stripped.startswith("data: ") and current_event == "approval":
                        payload = json.loads(stripped[6:])
                        if payload.get("type") == "approval_request" and not approval_event.done():
                            approval_event.set_result(payload)
                            return

            reader_task = asyncio.create_task(reader())
            try:
                await asyncio.wait_for(ready.wait(), 5)
                payload = await asyncio.wait_for(approval_event, 10)
                approval = payload["approval"]
                assert approval["tool"] == "write_file"
                resolved = await desktop.admin.post("/api/approvals/" + approval["id"], json={"approved": True})
                assert resolved.status_code == 200
                result = await asyncio.wait_for(task, 10)
                assert result["isError"] is False
            finally:
                reader_task.cancel()
                await asyncio.gather(reader_task, return_exceptions=True)
