"""Milestone 5 acceptance: panel API, SSE, tunnel control, single-instance focus."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
import pytest

from src.config import TOOL_NAMES, Settings, StateStore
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
    store.set(approval_mode="gemini_chat")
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
    assert "17 个工具开关" in html
    assert "急停" in html
    assert "approval-overlay" not in html
    assert "pill-approvals" not in html
    assert "EventSource" in html
    assert "btn-reload" in html
    assert "btn-reload-pull" in html
    assert "reload-modal" in html
    assert "btn-reload-force" in html
    assert "pendingReloadGitPull" in html
    # A "none" tunnel must explain itself instead of pretending to start.
    assert "当前 TUNNEL_PROVIDER=none（本地模式）" in html
    assert "token-stats-card" in html
    assert "/audit/stats" in html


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
    assert payload["tools"] == list(TOOL_NAMES)


# ---------------------------------------------------------------------------
# Desktop approval endpoints removed + audit summary exposure
# ---------------------------------------------------------------------------
async def test_desktop_approval_endpoints_removed(desktop: DesktopEnv) -> None:
    assert (await desktop.admin.get("/api/approvals")).status_code == 404
    assert (await desktop.admin.post("/api/approvals/not-real", json={"approved": True})).status_code == 404


async def test_audit_api_exposes_action_summary(desktop: DesktopEnv) -> None:
    target = desktop.workspace / "audited.txt"
    result = await call_tool(desktop, "write_file", {"path": str(target), "content": "ok"})
    assert result["isError"] is False
    assert target.read_text(encoding="utf-8") == "ok"

    audit = (await desktop.admin.get("/api/audit?limit=20")).json()["entries"]
    write_entries = [entry for entry in audit if entry.get("tool") == "write_file"]
    assert write_entries
    assert write_entries[-1]["action_category"] == "文件写入"
    assert "audited.txt" in (write_entries[-1]["action_summary"] or "")


# ---------------------------------------------------------------------------
# Tasks / system / audit / clients
# ---------------------------------------------------------------------------
async def test_desktop_task_detail_decodes_off_loop(desktop: DesktopEnv, monkeypatch) -> None:
    import threading
    from types import SimpleNamespace

    from src.mcp_server import tasks

    rec = tasks.TaskRecord("worker", "emit", "python", None, SimpleNamespace(pid=1), status="exited")
    rec.append_line("后台输出".encode("gbk"))
    monkeypatch.setitem(desktop.deps.tasks._tasks, rec.id, rec)
    loop_thread = threading.get_ident()
    loop = asyncio.get_running_loop()
    appended = threading.Event()
    observed = []
    real_decode = tasks.decode_console

    def append_during_decode():
        rec.append_line(b"new")
        appended.set()

    def observe(raw, **kwargs):
        observed.append(threading.get_ident())
        loop.call_soon_threadsafe(append_during_decode)
        assert appended.wait(5), "output pump blocked by decoder"
        return real_decode(raw, **kwargs)

    monkeypatch.setattr(tasks, "decode_console", observe)
    response = await desktop.admin.get("/api/tasks/worker?tail_lines=500")
    assert response.status_code == 200
    assert response.json()["tail"] == "后台输出"
    assert response.json()["output_lines"] == 1 and rec.summary()["output_lines"] == 2
    assert len(observed) == 1 and observed[0] != loop_thread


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
    assert "policy" in system

    compact = (await desktop.admin.get("/api/system?include_policy=0")).json()
    assert compact["cpu"]["percent"] >= 0
    assert compact["memory"]["total_gb"] > 0
    assert "os" in compact
    assert "disks" in compact
    assert "top_processes" in compact
    assert "process_count" in compact
    assert "policy" not in compact

    compact_false = (await desktop.admin.get("/api/system?include_policy=false")).json()
    assert "policy" not in compact_false

    html = (await desktop.admin.get("/ui")).text
    assert "/system?include_policy=0" in html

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


async def test_tunnel_watchdog_reopens_after_drop(settings: Settings, store: StateStore) -> None:
    """Funnel 配置被外部清掉（tailscale funnel status -> No serve config）时，看门狗要自动重开并同步状态。"""
    from src import main_desktop

    class FlakyTunnel(TunnelProvider):
        name = "flaky"

        def __init__(self, settings: Settings) -> None:
            super().__init__(settings)
            self.online = True
            self.start_calls = 0

        async def start(self) -> TunnelState:
            self.start_calls += 1
            self.online = True
            return self._set("online", "reopened")

        async def stop(self) -> TunnelState:
            self.online = False
            return self._set("offline", "stopped")

        async def refresh(self) -> TunnelState:
            if self.online:
                return self._set("online", "still online")
            return self._set("offline", "funnel gone")

    class FakeSupervisor:
        def __init__(self) -> None:
            self.synced: list[str] = []

        async def sync_tunnel_status(self, status: str) -> None:
            self.synced.append(status)

    async def wait_for(predicate, timeout: float = 2.0) -> bool:
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            if predicate():
                return True
            await asyncio.sleep(0.02)
        return predicate()

    provider = FlakyTunnel(settings)
    controller = TunnelController(provider, store)
    supervisor = FakeSupervisor()
    runtime = main_desktop.DesktopRuntime.__new__(main_desktop.DesktopRuntime)
    runtime.settings = settings
    runtime.store = store
    runtime.tunnel = controller
    runtime.supervisor = supervisor
    runtime.stop_event = asyncio.Event()

    task = asyncio.create_task(runtime._watch_tunnel(interval=0.05))
    try:
        await asyncio.sleep(0.12)
        assert provider.start_calls == 0  # 在线时不重开

        provider.online = False  # Funnel 掉了
        assert await wait_for(lambda: provider.start_calls == 1 and store.tunnel_status == "online")
        assert supervisor.synced and supervisor.synced[-1] == "online"

        await controller.stop()  # 面板手动关闭后，看门狗不能把它重新打开
        await asyncio.sleep(0.15)
        assert provider.start_calls == 1
        assert store.tunnel_status == "offline"
    finally:
        runtime.stop_event.set()
        await asyncio.wait_for(task, 2)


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
                assert (await desktop.admin.patch("/api/state", json={"sandbox_mode": "full_disk"})).status_code == 200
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

    monkeypatch.setattr("src.tunnel.tailscale.find_tailscale", lambda: "tailscale.exe")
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

    monkeypatch.setattr("src.tunnel.tailscale.find_tailscale", lambda: "tailscale.exe")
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


async def test_access_log_quiets_admin_polls_but_keeps_writes_and_errors(caplog: pytest.LogCaptureFixture) -> None:
    import logging

    from src.main_server import AccessLogMiddleware

    status_to_send = 200

    async def _app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": status_to_send, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    admin_mw = AccessLogMiddleware(_app, label="proxy-admin")
    public_mw = AccessLogMiddleware(_app, label="proxy-public")

    async def _call(mw: AccessLogMiddleware, method: str, path: str, status: int) -> None:
        nonlocal status_to_send
        status_to_send = status

        async def _receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(_msg: dict[str, Any]) -> None:
            pass

        await mw({"type": "http", "method": method, "path": path, "client": ("127.0.0.1", 1)}, _receive, _send)

    caplog.set_level(logging.DEBUG, logger="src.server")
    await _call(admin_mw, "GET", "/api/tasks", 200)
    await _call(admin_mw, "GET", "/api/system", 200)
    await _call(admin_mw, "GET", "/api/tasks", 500)
    await _call(admin_mw, "POST", "/api/reload", 200)
    await _call(admin_mw, "PATCH", "/api/state", 200)
    await _call(public_mw, "GET", "/api/tasks", 200)

    records = [(r.levelno, r.getMessage()) for r in caplog.records if r.name == "src.server"]
    assert any(lvl == logging.DEBUG and "[proxy-admin] GET /api/tasks -> 200" in msg for lvl, msg in records)
    assert any(lvl == logging.DEBUG and "[proxy-admin] GET /api/system -> 200" in msg for lvl, msg in records)
    assert any(lvl == logging.INFO and "[proxy-admin] GET /api/tasks -> 500" in msg for lvl, msg in records)
    assert any(lvl == logging.INFO and "[proxy-admin] POST /api/reload -> 200" in msg for lvl, msg in records)
    assert any(lvl == logging.INFO and "[proxy-admin] PATCH /api/state -> 200" in msg for lvl, msg in records)
    assert any(lvl == logging.INFO and "[proxy-public] GET /api/tasks -> 200" in msg for lvl, msg in records)


async def test_audit_token_stats_endpoint(desktop: DesktopEnv) -> None:
    target = desktop.workspace / "tok_sample.txt"
    r1 = await call_tool(desktop, "write_file", {"path": str(target), "content": "hello token stats"})
    assert r1["isError"] is False
    r2 = await call_tool(desktop, "read_file", {"path": str(target)})
    assert r2["isError"] is False

    resp = await desktop.admin.get("/api/audit/stats?recent=20")
    assert resp.status_code == 200
    data = resp.json()
    assert data["estimator"] == "cjk_json_heuristic_v1"
    totals = data["session"]["totals"]
    assert totals["calls"] >= 2
    assert totals["request_bytes"] > 0
    assert totals["response_bytes"] > 0
    assert totals["est_total_tokens"] == totals["est_request_tokens"] + totals["est_response_tokens"]
    by_tool = {item["tool"]: item for item in data["session"]["by_tool"]}
    assert "write_file" in by_tool
    assert "read_file" in by_tool
    assert len(data["recent"]) >= 2


async def test_headless_stop_file_triggers_graceful_shutdown(tmp_path: Path) -> None:
    import socket

    from src.main_desktop import DesktopRuntime, headless_stop_file

    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    settings = Settings(
        data_dir=data_dir,
        log_dir=tmp_path / "logs",
        public_port=_free_port(),
        admin_port=_free_port(),
        tunnel_provider="none",
        default_workspaces=[str(tmp_path)],
    )
    store = StateStore.create(data_dir / "state.json", [str(tmp_path)])
    stop_file = headless_stop_file(settings)
    assert stop_file == tmp_path / ".runtime" / "headless.stop"

    # Pre-existing stale stop file must be cleaned on startup rather than stopping immediately.
    stop_file.parent.mkdir(parents=True, exist_ok=True)
    stop_file.write_text("stale", encoding="utf-8")

    runtime = DesktopRuntime(
        settings,
        store,
        start_tunnel=False,
        hot_reload=False,
        stop_file=stop_file,
    )
    run_task = asyncio.create_task(runtime.run())
    try:
        # Wait briefly so startup clears the stale stop file and starts watching.
        for _ in range(30):
            if runtime.stop_event is not None and not stop_file.exists():
                break
            await asyncio.sleep(0.05)
        assert not run_task.done()
        assert not stop_file.exists()

        stop_file.write_text("stop", encoding="utf-8")
        await asyncio.wait_for(run_task, timeout=5.0)
        assert not stop_file.exists()
    finally:
        if not run_task.done():
            runtime.request_stop()
            await asyncio.wait_for(run_task, timeout=5.0)


async def test_list_undo_runs_off_event_loop_thread(desktop: DesktopEnv, monkeypatch) -> None:
    import threading

    loop_thread_id = threading.get_ident()
    observed_threads: list[int] = []
    real_list_entries = desktop.service.deps.undo.list_entries

    def wrapped_list_entries(limit: int = 30):
        observed_threads.append(threading.get_ident())
        return real_list_entries(limit)

    monkeypatch.setattr(desktop.service.deps.undo, "list_entries", wrapped_list_entries)
    response = await desktop.admin.get("/api/undo")
    assert response.status_code == 200
    assert observed_threads and all(tid != loop_thread_id for tid in observed_threads)


async def test_audit_stats_runs_off_event_loop_thread(desktop: DesktopEnv, monkeypatch) -> None:
    import threading

    loop_thread_id = threading.get_ident()
    observed_threads: list[int] = []
    real_token_stats = desktop.service.deps.audit.token_stats

    def wrapped_token_stats(recent_limit: int = 40):
        observed_threads.append(threading.get_ident())
        return real_token_stats(recent_limit=recent_limit)

    monkeypatch.setattr(desktop.service.deps.audit, "token_stats", wrapped_token_stats)
    response = await desktop.admin.get("/api/audit/stats?recent=20")
    assert response.status_code == 200
    assert observed_threads and all(tid != loop_thread_id for tid in observed_threads)


async def test_panel_polling_guards_and_adaptive_schedule(desktop: DesktopEnv) -> None:
    import re

    response = await desktop.admin.get("/ui")
    assert response.status_code == 200
    html = response.text

    # No unguarded setInterval polling loops may exist in the control panel.
    assert "setInterval(" not in html

    # All polled/refreshed endpoints must enforce per-endpoint in-flight guards.
    for key in ("system", "tasks", "leases", "tunnel", "undo", "reload", "token_stats"):
        assert f"runGuarded('{key}'" in html, f"missing in-flight guard for {key}"

    # SSE audit and approval listeners must gate refreshes on !document.hidden and consume pushed lease payloads.
    assert "entry.event === 'tool_call' && !document.hidden) scheduleTokenStatsRefresh();" in html
    assert "!document.hidden && shouldRefreshUndoForAudit(entry)) scheduleUndoRefresh();" in html
    assert "applyLeases(payload.leases);" in html
    assert "API + '/undo?limit=8'" in html

    # Hidden tabs must clear pending debounce/countdown timers on visibilitychange and skip hidden refreshes.
    assert "clearTimeout(tokenStatsTimer);" in html
    assert "clearTimeout(undoRefreshTimer);" in html
    assert "clearLeaseCountdown();" in html
    assert "if (!force && document.hidden) return Promise.resolve();" in html

    # fetchJson must preserve HTTP status so 404 on /api/reload/status stops polling permanently.
    assert "err.status = response.status;" in html
    assert "err.status === 404" in html
    assert "reloadUnsupported = true;" in html
    assert "if (!reloadUnsupported) pollers.reload.run(" in html

    # SSE hello must skip initial duplicate refreshState / refreshReload and only resync on reconnect.
    assert "sseHelloSeen" in html

    # Leases and undo must not run periodic background HTTP pollers.
    assert "POLL_LEASES_ACTIVE_MS" not in html
    assert "POLL_UNDO_MS" not in html
    assert "createPoller('leases'" not in html
    assert "createPoller('undo'" not in html

    # Idle steady-state poll intervals must keep total idle traffic <= 18 req/min and below 30s keepalive.
    def _ms(name: str) -> int:
        match = re.search(rf"var\s+{name}\s*=\s*(\d+)\s*;", html)
        assert match is not None, f"missing poll constant {name}"
        return int(match.group(1))

    poll_system = _ms("POLL_SYSTEM_MS")
    poll_tasks_idle = _ms("POLL_TASKS_IDLE_MS")
    poll_tasks_active = _ms("POLL_TASKS_ACTIVE_MS")
    poll_tunnel = _ms("POLL_TUNNEL_MS")
    poll_reload = _ms("POLL_RELOAD_MS")

    assert poll_tasks_active < poll_tasks_idle
    for interval in (poll_system, poll_tasks_idle, poll_tunnel, poll_reload):
        assert 5000 <= interval < 30000

    # Leases and undo do not poll (0 req/min); supervisor idle rate is sum of the remaining 4 pollers (18.0 req/min).
    idle_rpm_supervisor = sum(60000.0 / ms for ms in (poll_system, poll_tasks_idle, poll_tunnel, poll_reload))
    assert idle_rpm_supervisor <= 18.0


async def test_list_undo_limit_query_param(desktop: DesktopEnv) -> None:
    ws = desktop.workspace
    for idx in range(32):
        target = ws / f"undo_sample_{idx:02d}.txt"
        target.write_text(f"before-{idx}\n", encoding="utf-8")
        entry = desktop.service.deps.undo.snapshot_before_write(target, tool="write_file")
        assert entry is not None

    default_resp = await desktop.admin.get("/api/undo")
    assert default_resp.status_code == 200
    default_entries = default_resp.json()["entries"]
    assert len(default_entries) == 30

    for mode in ("boot", "resume"):
        snapshot = await desktop.admin.get(f"/api/dashboard?mode={mode}&include_system=0")
        assert snapshot.status_code == 200
        assert snapshot.json()["undo"]["entries"] == default_entries[:8]

    bounded_resp = await desktop.admin.get("/api/undo?limit=8")
    assert bounded_resp.status_code == 200
    bounded_entries = bounded_resp.json()["entries"]
    assert len(bounded_entries) == 8
    assert [e["id"] for e in bounded_entries] == [e["id"] for e in default_entries[:8]]
    assert len(bounded_resp.content) < len(default_resp.content) * 0.35

    for bad_query in ("?limit=abc", "?limit=0", "?limit=-5", "?limit="):
        resp = await desktop.admin.get(f"/api/undo{bad_query}")
        assert resp.status_code == 200
        assert len(resp.json()["entries"]) == 30


async def test_dashboard_auto_returns_before_busy_host_loader_finishes(desktop: DesktopEnv, monkeypatch) -> None:
    import threading

    from src.mcp_server import tools_system

    cache = tools_system.SystemStatusCache(ttl_seconds=60)
    monkeypatch.setattr(desktop.deps, "system_status_cache", cache)
    started, release, timed_out = threading.Event(), threading.Event(), threading.Event()

    def load_host():
        started.set()
        if not release.wait(5):
            timed_out.set()
        return tools_system._load_static_host()

    loader = asyncio.create_task(asyncio.to_thread(cache.get_static_host, load_host))
    try:
        assert await asyncio.to_thread(started.wait, 5)
        response = await desktop.admin.get("/api/dashboard?mode=boot&include_system=auto")
        assert response.status_code == 200
        assert response.json()["system_pending"] is True and response.json()["system"] is None
        assert (await desktop.admin.get("/api/ping")).status_code == 200
        assert not timed_out.is_set() and not loader.done(), "auto waited for the static loader"
    finally:
        release.set()
        await loader

    forced = await desktop.admin.get("/api/dashboard?include_system=1")
    assert forced.status_code == 200 and forced.json()["system_pending"] is False
    assert forced.json()["system"]["cpu"]["percent"] >= 0
    hot = await desktop.admin.get("/api/dashboard?include_system=auto")
    assert hot.status_code == 200 and hot.json()["system_pending"] is False
    assert hot.json()["system"] == forced.json()["system"]


async def test_dashboard_resume_returns_before_blocked_system_probe_finishes(
    desktop: DesktopEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading

    from src.desktop import ui_routes
    from src.mcp_server import tools_system

    cache = tools_system.SystemStatusCache(ttl_seconds=60)
    monkeypatch.setattr(desktop.deps, "system_status_cache", cache)
    started, release, timed_out = threading.Event(), threading.Event(), threading.Event()
    orig_collect = tools_system._collect_telemetry
    orig_get_system_status = ui_routes.get_system_status
    direct_calls = 0

    def blocked_collect(target_cache: tools_system.SystemStatusCache) -> dict[str, Any]:
        started.set()
        if not release.wait(5):
            timed_out.set()
        return orig_collect(target_cache)

    def tracked_get_system_status(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal direct_calls
        direct_calls += 1
        return orig_get_system_status(*args, **kwargs)

    monkeypatch.setattr(tools_system, "_collect_telemetry", blocked_collect)
    monkeypatch.setattr(ui_routes, "get_system_status", tracked_get_system_status)

    probe = asyncio.create_task(desktop.admin.get("/api/system?include_policy=0"))
    try:
        assert await asyncio.to_thread(started.wait, 5)
        resume_resp = await asyncio.wait_for(desktop.admin.get("/api/dashboard?mode=resume"), timeout=1.0)
        assert resume_resp.status_code == 200
        resume = resume_resp.json()
        assert resume["mode"] == "resume"
        assert resume["system"] is None
        assert resume["system_pending"] is True
        assert isinstance(resume["tasks"]["tasks"], list)
        assert isinstance(resume["leases"]["leases"], list)
        assert isinstance(resume["undo"]["entries"], list)
        assert "session" in resume["audit_stats"]
        assert direct_calls == 1, "resume must not invoke get_system_status on cold cache"
        assert not timed_out.is_set() and not probe.done(), "resume waited for the blocked host probe"
    finally:
        release.set()
        probe_resp = await probe
    assert probe_resp.status_code == 200


async def test_dashboard_snapshot_single_process_boot_and_resume(
    desktop: DesktopEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from src.desktop import ui_routes

    if desktop.deps.system_status_cache is not None:
        desktop.deps.system_status_cache.clear(include_static=False)

    # Cold cache boot: system is deferred via system_pending=True.
    boot_cold = await desktop.admin.get("/api/dashboard?mode=boot&audit_limit=10&recent=15")
    assert boot_cold.status_code == 200
    assert boot_cold.headers["cache-control"] == "no-store"
    cold = boot_cold.json()
    assert cold["mode"] == "boot"
    assert cold["reload"] is None
    assert cold["system"] is None
    assert cold["system_pending"] is True
    assert cold["tunnel"] == desktop.tunnel.snapshot()
    assert cold["state"]["config"]["mcp_url"] == desktop.settings.mcp_url
    assert cold["state"]["tools"] == list(TOOL_NAMES)
    assert cold["state"]["undo_tools"] == ["write_file", "edit_file", "run_workspace_script"]
    assert isinstance(cold["tasks"]["tasks"], list)
    assert isinstance(cold["leases"]["leases"], list)
    assert isinstance(cold["undo"]["entries"], list)
    assert isinstance(cold["audit"]["entries"], list)
    assert "session" in cold["audit_stats"]

    # Warm telemetry cache, then boot returns system inline with system_pending=False.
    sys_resp = await desktop.admin.get("/api/system?include_policy=0")
    assert sys_resp.status_code == 200
    boot_warm = await desktop.admin.get("/api/dashboard?mode=boot")
    assert boot_warm.status_code == 200
    warm = boot_warm.json()
    assert warm["system_pending"] is False
    assert warm["system"] is not None
    assert "policy" not in warm["system"]
    assert warm["system"]["cpu"]["percent"] >= 0

    # Explicit include_system=0 omits system without marking pending.
    boot_nosys = await desktop.admin.get("/api/dashboard?mode=boot&include_system=0")
    assert boot_nosys.status_code == 200
    nosys = boot_nosys.json()
    assert nosys["system"] is None
    assert nosys["system_pending"] is False

    # Explicit include_system=1 collects telemetry even on a cold cache.
    if desktop.deps.system_status_cache is not None:
        desktop.deps.system_status_cache.clear(include_static=False)
    boot_forced = await desktop.admin.get("/api/dashboard?mode=boot&include_system=1")
    assert boot_forced.status_code == 200
    forced = boot_forced.json()
    assert forced["system"] is not None
    assert forced["system_pending"] is False

    # Cold cache resume: omits boot-only fields and defers system without invoking get_system_status.
    if desktop.deps.system_status_cache is not None:
        desktop.deps.system_status_cache.clear(include_static=False)
    orig_get_system_status = ui_routes.get_system_status
    system_calls = 0

    def tracked_get_system_status(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal system_calls
        system_calls += 1
        return orig_get_system_status(*args, **kwargs)

    monkeypatch.setattr(ui_routes, "get_system_status", tracked_get_system_status)

    resume_cold_resp = await desktop.admin.get("/api/dashboard?mode=resume")
    assert resume_cold_resp.status_code == 200
    assert resume_cold_resp.headers["cache-control"] == "no-store"
    resume_cold = resume_cold_resp.json()
    assert resume_cold["mode"] == "resume"
    assert "state" not in resume_cold
    assert "tunnel" not in resume_cold
    assert "audit" not in resume_cold
    assert resume_cold["reload"] is None
    assert resume_cold["system"] is None
    assert resume_cold["system_pending"] is True
    assert system_calls == 0
    assert isinstance(resume_cold["tasks"]["tasks"], list)
    assert isinstance(resume_cold["leases"]["leases"], list)
    assert isinstance(resume_cold["undo"]["entries"], list)
    assert "session" in resume_cold["audit_stats"]

    # Explicit include_system=1 on cold resume collects telemetry inline.
    resume_forced_resp = await desktop.admin.get("/api/dashboard?mode=resume&include_system=1")
    assert resume_forced_resp.status_code == 200
    resume_forced = resume_forced_resp.json()
    assert resume_forced["mode"] == "resume"
    assert resume_forced["system"] is not None
    assert "policy" not in resume_forced["system"]
    assert resume_forced["system_pending"] is False
    assert system_calls == 1

    # Warm cache resume returns cached system inline with system_pending=False.
    resume_warm_resp = await desktop.admin.get("/api/dashboard?mode=resume")
    assert resume_warm_resp.status_code == 200
    resume_warm = resume_warm_resp.json()
    assert resume_warm["mode"] == "resume"
    assert "state" not in resume_warm
    assert "tunnel" not in resume_warm
    assert "audit" not in resume_warm
    assert resume_warm["reload"] is None
    assert resume_warm["system"] is not None
    assert "policy" not in resume_warm["system"]
    assert resume_warm["system_pending"] is False
    assert system_calls == 1

    # Explicit include_system=0 on warm resume omits system without marking pending.
    resume_nosys_resp = await desktop.admin.get("/api/dashboard?mode=resume&include_system=0")
    assert resume_nosys_resp.status_code == 200
    resume_nosys = resume_nosys_resp.json()
    assert resume_nosys["system"] is None
    assert resume_nosys["system_pending"] is False


async def test_panel_uses_batched_dashboard_snapshot(desktop: DesktopEnv) -> None:
    html = (await desktop.admin.get("/ui")).text
    assert "/dashboard?mode=" in html
    assert "refreshDashboard('boot', true)" in html
    assert "refreshDashboard('resume', false)" in html
    assert "applyReloadUnsupported(true)" in html
